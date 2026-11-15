"""Multiscope tracking engine, process bridge, timing metrics, and diagnostics."""

from __future__ import annotations

import base64
from bisect import bisect_left, insort_right
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import multiprocessing as mp
import os
from pathlib import Path
import queue
import re
import threading
import time
import traceback
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
import uuid

import requests
import requests.exceptions as _rq_exc

from app_version import APP_FOOTER
from events import (
    EVENTS,
    EVENT_ASSET_PREFILTERS,
    build_event_payload,
    event_webhook_targets,
    iter_event_matches,
)
from log_handle_cache import LogHandleCache, open_shared_log
from log_utils import (
    LogMatch,
    R_CONN_FAILED,
    R_CONN_LOST,
    R_DISC_CLIENT,
    R_DISC_NOTIFY,
    R_DISC_REASON,
    R_DISC_SENDING,
    RobloxLogIndex,
    find_log_for_username,
)
from webhook_delivery import WebhookDeliveryPool, WebhookError, post_webhook, safe_rate_limit_event


TIMING_LABELS = {
    'source_to_detection': 'Log timestamp → detection',
    'detection_to_queue': 'Detection → queued',
    'queue_wait': 'Initial send queue wait',
    'http_attempt': 'HTTP attempt (includes failures)',
    'retry_wait': 'Wait between retry attempts',
    'queue_to_ack': 'Queued → HTTP acknowledged',
    'detection_to_ack': 'Detection → HTTP acknowledged',
    'reader_cycle': 'Reader cycle',
    'reader_discovery': 'Log discovery / index refresh',
    'reader_resolve': 'Log resolution / cold state seed',
    'reader_metadata': 'Log file metadata checks',
    'reader_file_read': 'Log file I/O total',
    'reader_file_open': 'Log file open',
    'reader_file_seek': 'Log file seek',
    'reader_file_read_call': 'Log file read',
    'reader_file_close': 'Log file close',
    'reader_parse': 'Log parsing / event dispatch',
    'reader_tail_queue_wait': 'Tail worker queue wait',
    'reader_batch_wait': 'Wait for tail workers (overlaps work)',
    'reader_scope_lock_wait': 'Contended server-state lock wait',
    'statistics_write': 'Statistics file write',
}
TIMING_FIELDS = ('last_ms', 'p50_ms', 'p95_ms', 'max_ms', 'samples', 'total_samples')
TIMING_DESCRIPTIONS = {
    'reader_cycle': 'Wall time for one complete reader cycle. Other reader stages can overlap and should not be added together.',
    'reader_discovery': 'Per index poll: directory/username discovery and refresh of attached-file metadata.',
    'reader_resolve': 'Per resolution pass: resolve usernames to current logs, including cold state seeding when needed.',
    'reader_metadata': 'Per metadata check: path existence/size checks and handle identity/size verification. Handle verification overlaps Log file I/O total; path checks are outside it.',
    'reader_file_read': 'Per live tail chunk: acquire/reuse a handle, verify its identity, seek and read. Includes cache/timing overhead and any eviction/error cleanup. Excludes parsing, discovery and cold state seeding. Do not add percentile rows; concurrent Last values can refer to different chunks.',
    'reader_file_open': 'Only actual live tail open attempts are sampled, including failures. Cache hits do not add open samples. Part of Log file I/O total; excludes discovery, resume validation and cold state seeding.',
    'reader_file_seek': 'Per attempted live tail seek: time positioning the unbuffered file handle at the saved byte offset, including failed seeks. Part of Log file I/O total.',
    'reader_file_read_call': 'Per attempted live tail read: time in read(chunk_size), including failed reads. The OS cache affects this call; it is not physical disk latency alone. Part of Log file I/O total.',
    'reader_file_close': 'Only actual cached-handle closes are sampled: eviction, detachment, replacement/truncation, I/O failure, import or shutdown. Successful tail reads keep handles open. Close samples need not occur in a reader chunk; includes failed closes.',
    'reader_parse': 'Per log chunk: decode/frame records, parse and dispatch events. Includes synchronous callbacks and any lock waits inside dispatch.',
    'reader_tail_queue_wait': 'Per submitted tail job: time from submission until its worker starts. Excludes the job itself.',
    'reader_batch_wait': 'Per nonempty batch: wall time the main reader waits for tail futures. Overlaps file I/O, parsing and queue waits; it is not additional processing time.',
    'reader_scope_lock_wait': 'Only contended server-state lock acquisitions are sampled. Overlaps parsing/dispatch. No samples means no observed contention.',
}


class RollingTimings:
    def __init__(self, capacity=512):
        self.capacity = capacity
        self._lock = threading.Lock()
        self._values = {}
        self._totals = {}

    @contextmanager
    def measure(self, stage):
        began = time.monotonic()
        try:
            yield
        finally:
            self.record(stage, (time.monotonic()-began)*1000)

    @contextmanager
    def wait_for(self, lock, stage):
        if not lock.acquire(blocking=False):
            began = time.monotonic()
            lock.acquire()
            self.record(stage, (time.monotonic()-began)*1000)
        try:
            yield
        finally:
            lock.release()

    def record(self, stage, milliseconds):
        if stage not in TIMING_LABELS:
            return
        try:
            value = float(milliseconds)
        except (ValueError, TypeError, OverflowError):
            return
        if not math.isfinite(value) or value < 0:
            return
        with self._lock:
            self._values.setdefault(stage, deque(maxlen=self.capacity)).append(value)
            self._totals[stage] = self._totals.get(stage, 0) + 1

    def snapshot(self):
        with self._lock:
            values = {key: (list(samples), self._totals[key]) for key, samples in self._values.items()}
        result = {}
        for key, (samples, total) in values.items():
            ordered = sorted(samples)
            result[key] = dict(last_ms=samples[-1], p50_ms=ordered[math.ceil(len(ordered)*.50)-1],
                               p95_ms=ordered[math.ceil(len(ordered)*.95)-1], max_ms=ordered[-1],
                               samples=len(samples), total_samples=total)
        return result

# multiscope.py - MultiScopeEngine with strict switching + live cache refresh
# Strict mapping only: username markers are required; fallback is always explicit.
# Filesystem events enqueue index refreshes; metadata polling is the fallback.
# Affected paths are re-resolved independently from GUI status ticks.
# One-second metadata fallback; every changed attached generation is tailed fairly.
# Generation selection is ranked by the filename session timestamp.
# Biome detection from [BloxstrapRPC] JSON (largeImage.hoverText)
# Merchant detection independent of biomes
# Embeds: 4 rows (Account / Detected by / Time / Private Server)
# Biome Started includes PS link; Biome Ended shows PS label only
# Handoff: previous biome Ended carried donor -> spare


_ACCESS_ENV_NAME = "".join(chr(c) for c in (74, 65, 82, 65, 77, 95, 85, 78, 76, 79, 67, 75))
_ACCESS_MARKER_NAME = "".join(chr(c) for c in (74, 65, 82, 65, 77, 46, 98, 105, 117))
_DEV_ONLY_PACKAGE = "dev_only"

# Optional biomes metadata (color, thumbnail). Fallbacks if missing.
try:
    from biomes import load_biomes_catalog, biome_meta, biome_names
    load_biomes_catalog()
except Exception:
    def biome_meta(name: str) -> Tuple[int, str]:
        return int(0x3BA55D), ""     # default color, empty thumbnail
    def biome_names() -> list[str]:
        return ["NORMAL"]
HARD_EVERYONE_BIOMES = {"GLITCHED", "DREAMSPACE", "CYBERSPACE"}
# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------

def _post_webhook(url: str, payload: dict):
    return post_webhook(url, payload)

def _normalize_role_ping_id(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    mention_match = re.search(r"<@&\s*(\d+)\s*>", text)
    if mention_match:
        return mention_match.group(1)
    id_match = re.search(r"\d+", text)
    return id_match.group(0) if id_match else ""

def _normalize_user_filter_mode(value: object) -> str:
    text = str(value or "").strip().lower()
    if text in {"blacklist", "blocklist", "exclude", "denylist", "deny"}:
        return "blacklist"
    return "whitelist"

# Parse [BloxstrapRPC] JSON blobs strictly
_LOG_TS_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")
_STANDALONE_CR_RE = re.compile(rb"\r(?!\n)")
_CORE_LOG_LINE_MARKERS = (
    b"[bloxstraprpc]", b"disconnect", b"connection lost", b"failed to connect to server",
    b"rbxassetid://", b"[merchant",
)
_R_RPC_MARK = "[BloxstrapRPC]"
_R_JSON_START = re.compile(r"\{")
_CURSOR_ANCHOR_BYTES = 256


class _StaleLogHandle(Exception):
    pass


def _generation_identity_without_revision(generation_id: object) -> str:
    """Return the stable path/filesystem-identity portion of a generation ID."""
    value = str(generation_id or "")
    head, separator, revision = value.rpartition(":")
    if separator and revision.isdigit() and "|" in head:
        return head
    return value


def _cursor_anchor(path: object, pos: object, *, length: int = _CURSOR_ANCHOR_BYTES) -> tuple[int, str]:
    """Hash a bounded byte window immediately before a saved cursor."""
    path_s = str(path or "")
    pos_i = max(0, int(pos or 0))
    take = min(max(0, int(length)), pos_i)
    if not path_s or take <= 0:
        return 0, ""
    with open(path_s, "rb") as handle:
        handle.seek(pos_i - take)
        data = handle.read(take)
    if len(data) != take:
        return 0, ""
    return take, hashlib.sha256(data).hexdigest()

def _parse_log_ts_epoch(ts_text: str) -> Optional[float]:
    try:
        return float(datetime.fromisoformat(str(ts_text or "").replace("Z", "+00:00")).timestamp())
    except Exception:
        return None


def _first_line_timestamps(text: str) -> Iterable[str]:
    position = 0
    while True:
        match = _LOG_TS_RE.search(text, position)
        if match is None:
            return
        yield match.group(0)
        newline = text.find("\n", match.end())
        if newline < 0:
            return
        position = newline + 1


def _latest_complete_line_timestamp(text: str) -> Optional[float]:
    """Find the newest first-on-line timestamp, parsing normally once per block."""
    newest = None
    newest_key = None
    for stamp in _first_line_timestamps(text):
        key = stamp[:19] + stamp[20:-1].ljust(6, "0")
        if newest_key is None or key > newest_key:
            newest, newest_key = stamp, key
    if newest is None:
        return None
    parsed = _parse_log_ts_epoch(newest)
    if parsed is not None:
        return parsed
    # A malformed date must not hide an earlier valid date in this block.
    latest = None
    for stamp in _first_line_timestamps(text):
        parsed = _parse_log_ts_epoch(stamp)
        if parsed is not None:
            latest = parsed if latest is None else max(latest, parsed)
    return latest

def _extract_log_ts_epoch_before(text: str, marker_index: int) -> Optional[float]:
    try:
        line_start = text.rfind("\n", 0, max(0, int(marker_index))) + 1
        prefix = text[line_start:max(0, int(marker_index))]
        m = _LOG_TS_RE.search(prefix)
        if not m:
            return None
        return _parse_log_ts_epoch(m.group(0))
    except Exception:
        return None

def _extract_rpc_entries_from_text(
    text: str,
    *,
    timestamp_hint: Optional[float] = None,
    extract_timestamp: bool = True,
) -> List[Tuple[dict, Optional[float]]]:
    out: List[Tuple[dict, Optional[float]]] = []
    decoder = json.JSONDecoder()
    start = 0
    while True:
        i = text.find(_R_RPC_MARK, start)
        if i == -1:
            break
        m = _R_JSON_START.search(text, i + len(_R_RPC_MARK))
        if not m:
            start = i + len(_R_RPC_MARK)
            continue
        j = m.start()
        try:
            rpc, consumed = decoder.raw_decode(text[j:])
        except Exception:
            start = i + len(_R_RPC_MARK)
            continue
        if isinstance(rpc, dict):
            ts_epoch = _extract_log_ts_epoch_before(text, i) if extract_timestamp else timestamp_hint
            out.append((rpc, ts_epoch))
        start = j + max(1, int(consumed))
    return out

def _extract_rpc_jsons_from_text(text: str) -> List[dict]:
    return [rpc for rpc, _ts in _extract_rpc_entries_from_text(text)]

def _extract_biome_from_rpc(rpc: dict) -> Optional[str]:
    """STRICT: use data.largeImage.hoverText only."""
    if not isinstance(rpc, dict):
        return None
    data = rpc.get("data")
    if not isinstance(data, dict):
        return None
    li = data.get("largeImage")
    if not isinstance(li, dict):
        return None
    biome = li.get("hoverText")
    if isinstance(biome, str):
        biome = biome.strip()
    return biome or None


def _extract_in_menu_from_rpc(rpc: dict) -> Optional[bool]:
    """
    Return True if RPC state mentions the main menu, False if state exists and
    is not the main menu, None if state missing.
    """
    if not isinstance(rpc, dict):
        return None
    data = rpc.get("data")
    if not isinstance(data, dict):
        return None
    texts: List[str] = []

    # Bloxstrap schemas can differ; try both "state" and "details".
    for k in ("state", "details"):
        try:
            v = data.get(k)
        except Exception:
            continue
        if isinstance(v, str) and v.strip():
            texts.append(v.strip())
            continue
        if isinstance(v, dict):
            for kk in ("text", "value", "name", "label", "title"):
                try:
                    vv = v.get(kk)
                except Exception:
                    continue
                if isinstance(vv, str) and vv.strip():
                    texts.append(vv.strip())
                    break

    if not texts:
        return None

    s = " ".join(texts).strip().lower()
    if not s:
        return None

    # Treat common variants as "in menu".
    if ("in main menu" in s) or ("main menu" in s) or ("in menu" in s) or (s in {"menu", "mainmenu"}):
        return True
    return False


# Merchant detection modes.
MERCHANT_MODE_ASSET_ID = "asset_id"
MERCHANT_MODE_LEGACY_CHAT = "legacy_chat"

MERCHANT_ASSET_IDS = {
    "18247420806": "Jester",
    "18247165978": "Mari",
    "97148159887178": "Rin",
}

# Legacy merchant chat lines - tolerant to optional colon after [Merchant]
# and variable ms precision.
MERCHANT_RE = re.compile(
    r"^(?P<full_line>"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{0,6})?Z),"  # allow 0-6 ms digits
    r"[^\n]*?\[(?:Merchant|Merchants)\]:?\s*"                               # optional colon after [Merchant]
    r"(?P<merchant_name>Jester|Mari|Rin)\b"
    r"[^\n]*?\b(arrived|spawn(?:ed|ing)?|appeared)\b"
    r"[^\n]*"
    r")$",
    re.IGNORECASE | re.MULTILINE
)

# Merchant asset-id lines - only the animation asset ID matters; the
# Workspace.Map.* segment is intentionally ignored because it is random.
MERCHANT_ASSET_RE = re.compile(
    r"^(?P<full_line>"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{0,6})?Z),"
    r"[^\n]*?rbxassetid://(?P<asset_id>97148159887178|18247420806|18247165978)"
    r"[^\n]*"
    r")$",
    re.IGNORECASE | re.MULTILINE
)

MERCHANT_ASSET_PREFILTERS = tuple(f"rbxassetid://{asset_id}".lower() for asset_id in MERCHANT_ASSET_IDS)
MERCHANT_LEGACY_PREFILTERS = ("[merchant]", "[merchants]")


def _normalize_merchant_detection_mode(mode: object) -> str:
    raw = str(mode or "").strip().lower()
    if raw in {"legacy", "chat", "merchant", "merchant_chat", MERCHANT_MODE_LEGACY_CHAT}:
        return MERCHANT_MODE_LEGACY_CHAT
    return MERCHANT_MODE_ASSET_ID


def _merchant_prefilters_for_mode(mode: object) -> tuple[str, ...]:
    if _normalize_merchant_detection_mode(mode) == MERCHANT_MODE_LEGACY_CHAT:
        return MERCHANT_LEGACY_PREFILTERS
    return MERCHANT_ASSET_PREFILTERS


def _iter_merchant_matches(text: str, mode: object) -> List[dict]:
    normalized_mode = _normalize_merchant_detection_mode(mode)
    if normalized_mode == MERCHANT_MODE_LEGACY_CHAT:
        return [
            {
                "full_line": m.group("full_line"),
                "timestamp": m.group("timestamp"),
                "merchant_name": m.group("merchant_name").title(),
            }
            for m in MERCHANT_RE.finditer(text)
        ]

    out: List[dict] = []
    for m in MERCHANT_ASSET_RE.finditer(text):
        asset_id = str(m.group("asset_id") or "").strip()
        who = MERCHANT_ASSET_IDS.get(asset_id)
        if not who:
            continue
        out.append(
            {
                "full_line": m.group("full_line"),
                "timestamp": m.group("timestamp"),
                "merchant_name": who,
            }
        )
    return out

# Biome RPC lines - anchor timestamp exactly like merchants
BIOME_RPC_RE = re.compile(
    r"^(?P<full_line>"
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z)"
    r".*?\[BloxstrapRPC\]\s*(?P<json>\{.*?\})"
    r")$",
    re.IGNORECASE | re.MULTILINE
)


# ------------------------------------------------------------------------------
# Data
# ------------------------------------------------------------------------------


@dataclass
class ServerScope:
    key: str
    users: Set[str] = field(default_factory=set)
    last_biome: Optional[str] = None
    last_biome_ts: float = 0.0
    last_merchant: Optional[str] = None
    last_merchant_ts: float = 0.0
    in_menu: Optional[bool] = None  # unknown until proven otherwise
    last_menu_ts: float = 0.0
    in_menu_by_uid: Dict[str, Optional[bool]] = field(default_factory=dict)
    last_menu_ts_by_uid: Dict[str, float] = field(default_factory=dict)
    events: int = 0

@dataclass
class Cursor:
    path: Optional[str] = None
    pos: int = 0
    carry: bytes = b""
    generation_id: str = ""
    session_started_at: float = 0.0
    observed_size: int = 0
    last_event_ts: float = 0.0
    dropping_oversized: bool = False
    anchor_tail: bytes = b""
    anchor_pos: int = 0

    def remember_read(self, data: bytes, start: int) -> None:
        """Keep the resume proof from bytes already read; snapshotting needs no I/O."""
        previous = self.anchor_tail if self.anchor_pos == start else b""
        self.anchor_tail = (data[-_CURSOR_ANCHOR_BYTES:] if len(data) >= _CURSOR_ANCHOR_BYTES
                            else (previous + data)[-_CURSOR_ANCHOR_BYTES:])
        self.anchor_pos = start + len(data)

# ------------------------------------------------------------------------------
# Engine
# ------------------------------------------------------------------------------

class MultiScopeEngine:
    def _normalized_server_key(self, uid: str) -> str:
        label = (self._get_server_label(uid) or "").strip()
        u = label.upper()
        if u.startswith("DISCONNECTED") or u.startswith("OFFLINE"):
            return "Disconnected"  # single, friendly pool name
        if u.startswith("PUBLIC:"):
            return f"{label} #{uid}"
        return label or f"Unknown #{uid}"

    def __init__(
        self,
        *,
        get_username: Callable[[str], str],
        get_server_label: Callable[[str], str],
        get_ps_link_for_user: Optional[Callable[[str], str]] = None,
        get_server_owner_for_user: Optional[Callable[[str], str]] = None,  # supplied by GUI
        get_cookie_for_user,            # NEW
        stats_path: Optional[str] = None,
        log_fn: Optional[Callable[[str], None]] = None,
        member_lookup: Optional[Callable] = None,
        service_notify: Optional[Callable] = None,
    ):
        self._get_username = get_username
        self._get_server_label = get_server_label
        self._get_ps_link = get_ps_link_for_user or (lambda uid: "")
        self._get_owner = get_server_owner_for_user or (lambda uid: "")
        self._get_cookie_for_user = get_cookie_for_user   # NEW
        self._log = log_fn or (lambda _msg: None)
        self._development_service_notify = service_notify

        self._cur: Dict[str, Cursor] = {}
        self._tracked_uids: Set[str] = set()
        # A configured account is not necessarily running. Once status (or a
        # disconnect record) proves that an account is inactive, do not let
        # autonomous discovery attach it to another stale log generation.
        # Existing cursors are allowed to consume a final post-exit flush.
        self._log_resolution_suspended_uids: Set[str] = set()
        self._scopes: Dict[str, ServerScope] = {}
        self._log_index = RobloxLogIndex(enable_watcher=True)
        self._ever_attached_uids: Set[str] = set()
        self._retired_generations_by_uid: Dict[str, Set[str]] = {}
        self._next_path_resolve_mono = 0.0
        self._tail_rotation = 0
        self._reader_stats = {
            "bytes_read": 0,
            "lines_read": 0,
            "decode_errors": 0,
            "oversized_lines": 0,
            "read_failures": 0,
            "truncations": 0,
            "tail_cycles": 0,
            "last_cycle_tailed_users": 0,
            "backlog_users": 0,
        }
        self._reader_stats_lock = threading.Lock()
        self._timings = RollingTimings()

        # Handoff: donor_uid - spare_uid
        self._handoffs: Dict[str, str] = {}
        # Carry donor's last biome into spare to emit Ended
        self._handoff_prev_biome_for_spare: Dict[str, str] = {}

        # Biome cadence per server
        self._biome_min_interval = 2.0
        self._last_biome_post_by_scope: Dict[str, float] = {}

        # Merchant cadence
        self._merchant_rate_limit = 15.0
        self._last_merchant_post = 0.0
        self._merchant_hook: str = ""
        self._merchant_filters = {"Jester": True, "Mari": True, "Rin": True}
        self._ping_map = {"Jester": "", "Mari": "", "Rin": ""}
        self._merchant_detection_mode = MERCHANT_MODE_ASSET_ID
        self._disable_log_based_merchant_detection = False

        self._first_merchant_scan_done: Set[str] = set()
                
        # Merchant last-post timestamp per scope - merchant - epoch seconds
        self._last_merchant_ts_by_scope: Dict[str, Dict[str, float]] = {}

        # Webhooks
        self._biome_webhooks: List[dict] = []
        self._event_webhooks: List[dict] = []
        self._disabled_log_events: Set[str] = set()
        self._last_event_ts_by_scope: Dict[str, Dict[str, float]] = {}
        self._skip_webhook_unknown_context = False

        self._lock = threading.Lock()
        # Events (thread-safe): GUI will drain these and act (e.g., recycle on disconnect)
        self._event_lock = threading.Lock()
        self._events: list[tuple[str, str, str]] = []   # (kind, uid, payload)

        # Disconnect dedupe: uid -> (normpath, absolute_end_offset)
        self._last_disconnect_sig_by_uid: Dict[str, Tuple[str, int]] = {}
        self._seen_event_ranges: Dict[Tuple[str, int, int, str], None] = {}
        self._seen_event_range_limit = 8192
        self._event_claim_lock = threading.RLock()

        # Status snapshot for lookback gates (set in tick()).
        self._status_snapshot: Dict[str, dict] = {}
        self._status_snapshot_ts: float = 0.0

        # Persistent "found" counters (biomes + merchants)
        self._stats_path = str(stats_path or "").strip()
        self._stats_lock = threading.Lock()
        self._found_stats: dict = self._default_found_stats()
        self._stats_dirty = False
        self._stats_next_save_mono = 0.0
        self._stats_save_interval_seconds = 1.0
        self._stats_revision = 0
        self._stats_wake = threading.Event()
        self._stats_stop = threading.Event()
        self._stats_writer = None
        self._stats_last_error_log = 0.0
        self._stats_save_failures = 0
        self._stats_last_error_type = ''
        self._stats_last_saved_mono = 0.0
        self._load_found_stats()
        self._ensure_found_stats_catalog()

        # Tail log files concurrently. A narrow per-scope lock preserves the
        # ordering of biome/merchant/disconnect records for users which share a
        # server without serializing ordinary log parsing.
        # At 100 active logs, 64 workers trims the normal small-append cycle
        # without materially changing the heavier parsing case.  Jobs are
        # still bounded here so a large account list cannot create a thread
        # per user.
        self._tail_workers = 64
        self._tail_executor = ThreadPoolExecutor(
            max_workers=self._tail_workers,
            thread_name_prefix="ms-tail",
        )
        self._log_handles = LogHandleCache(256, close_handle=self._close_tail_handle)
        self._tail_scope_locks: Dict[str, threading.RLock] = {}
        self._tail_scope_locks_lock = threading.Lock()

        # Webhook delivery remains off the reader pool.
        self._send_executor = WebhookDeliveryPool(
            max_workers=16, max_pending=1024, thread_name_prefix="ms-send", overflow_log=self._log,
        )

        self._per_read_cap = 256 * 1024
        self._global_read_cap = 4 * 1024 * 1024
        self._max_line_bytes = 1024 * 1024
        
        self._menu_unknown_log_by_uid: Dict[str, str] = {}
        # Disconnect fallback: if in_menu stays unknown too long, recycle that user.
        self._menu_none_since_by_uid: Dict[str, float] = {}
        self._menu_none_timeout_since_by_uid: Dict[str, float] = {}
        self._menu_none_disconnect_fired_by_uid: Set[str] = set()
        self._in_menu_none_timeout_seconds = 120.0
        # Latest live-process creation time observed for each account.  This is
        # deliberately runtime-only: a resumed/new process must prove its own
        # menu state instead of inheriting it from a snapshot or prior log.
        self._process_generation_by_uid: Dict[str, float] = {}
        
        # NEW: per-biome notifier modes (biome -> "None" | "Message" | "Everyone")
        self._biome_modes: Dict[str, str] = {}
        # Raw user-provided biome modes (without enforced overrides).
        self._biome_modes_user: Dict[str, str] = {}
        # Latch relaxed state once found; avoid flapping back to locked.
        self._bm_relaxed: bool = False
        # Require confirmation before forcing locked mode.
        self._bm_lock_confirmed: bool = False
        # Track which biomes were forced to Everyone due to lock enforcement.
        self._lock_forced_biomes: Set[str] = set()

        from bes_event_holds import BESEventHoldController
        self._bes_event_holds = BESEventHoldController(self, service_notify)
        self._development_runtime = None
        try:
            from dev_only.runtime import DevelopmentRuntime
            self._development_runtime = DevelopmentRuntime(
                self, member_lookup or (lambda *args: {"ok": False})
            )
        except ImportError:
            pass

    # -- Config ----------------------------------------------------------------

    def configure_webhooks(
        self,
        biome_webhooks: List[dict],
        merchant_hook: str = "",
        enable_jester: bool = True,
        enable_mari: bool = True,
        enable_rin: bool = True,
        jester_ping: str = "",
        mari_ping: str = "",
        rin_ping: str = "",
        merchant_detection_mode: str = MERCHANT_MODE_ASSET_ID,
        disable_log_based_merchant_detection: bool = False,
        merchant_rate_limit: float = 15.0,   # kept for backward-compat; ignored
        biome_min_interval: float = 2.0,
        # NEW:
        biome_modes: Optional[Dict[str, str]] = None,
        skip_webhook_unknown_context: bool = False,
        in_menu_none_timeout_seconds: float = 120.0,
        event_webhooks: Optional[List[dict]] = None,
        disabled_log_events: Optional[List[str]] = None,
    ) -> None:
        lock_enforced = self._is_bm_lock_enforced()
        lock_disabled = not lock_enforced
        base_modes_raw: Dict[str, str] = {str(k).upper(): str(v) for k, v in (biome_modes or {}).items()}
        base_modes: Dict[str, str] = dict(base_modes_raw)
        forced_biomes: Set[str] = set()
        if lock_enforced:
            for hard in HARD_EVERYONE_BIOMES:
                base_modes[hard] = "Everyone"
                forced_biomes.add(hard)

        normalized_hooks: List[dict] = []
        for wh in (biome_webhooks or []):
            if not isinstance(wh, dict):
                continue
            url = (wh.get("url") or "").strip()
            if not url:
                continue
            allowed_biomes = [
                str(b).upper() for b in (wh.get("biomes") or []) if str(b).strip()
            ]
            modes = {str(k).upper(): str(v) for k, v in (wh.get("biome_modes") or {}).items()}
            if not allowed_biomes and modes:
                allowed_biomes = [k for k, v in modes.items() if str(v).lower() in ("message", "everyone")]
            if not lock_disabled:
                for hard in HARD_EVERYONE_BIOMES:
                    if modes.get(hard) != "Everyone":
                        modes[hard] = "Everyone"
            role_pings: Dict[str, str] = {}
            raw_role_pings = wh.get("biome_role_pings") or wh.get("role_pings") or {}
            if isinstance(raw_role_pings, dict):
                for k, v in raw_role_pings.items():
                    bkey = str(k).strip().upper()
                    if not bkey or bkey in HARD_EVERYONE_BIOMES:
                        continue
                    role_id = _normalize_role_ping_id(v)
                    if role_id:
                        role_pings[bkey] = role_id
            # NEW: user routing
            raw_users = wh.get("users", None)
            users_explicit = bool(wh.get("users_explicit", False))
            users: Optional[List[str]]
            if users_explicit and isinstance(raw_users, (list, tuple, set)):
                users = [str(u).strip() for u in raw_users if str(u).strip()]
            else:
                # None -> no user filter (all users allowed)
                users = None
            user_filter_mode = _normalize_user_filter_mode(wh.get("user_filter_mode", "whitelist"))

            nh = {
                "url": url,
                "name": wh.get("name", ""),
                "biomes": allowed_biomes,
                "biome_modes": modes,
                "biome_role_pings": role_pings,
                "users": users,
                "user_filter_mode": user_filter_mode,
            }
            if users is not None:
                nh["_user_lower"] = {u.lower() for u in users}
            normalized_hooks.append(nh)

        self._biome_webhooks = normalized_hooks
        self._event_webhooks = list(event_webhooks or [])
        self._disabled_log_events = set(disabled_log_events or [])
        self._merchant_hook = (merchant_hook or "").strip()
        self._merchant_filters = {
            "Jester": bool(enable_jester),
            "Mari": bool(enable_mari),
            "Rin": bool(enable_rin),
        }
        self._ping_map = {"Jester": jester_ping or "", "Mari": mari_ping or "", "Rin": rin_ping or ""}
        self._merchant_detection_mode = _normalize_merchant_detection_mode(merchant_detection_mode)
        self._disable_log_based_merchant_detection = bool(disable_log_based_merchant_detection)
        # --- ignore merchant_rate_limit entirely (no cooldown)
        self._biome_min_interval = float(biome_min_interval or 2.0)
        self._biome_modes = base_modes
        self._biome_modes_user = base_modes_raw
        self._bm_relaxed = lock_disabled
        self._bm_lock_confirmed = not lock_disabled
        self._lock_forced_biomes = forced_biomes
        self._skip_webhook_unknown_context = bool(skip_webhook_unknown_context)
        try:
            self._in_menu_none_timeout_seconds = max(
                1.0,
                min(86_400.0, float(in_menu_none_timeout_seconds)),
            )
        except (TypeError, ValueError, OverflowError):
            self._in_menu_none_timeout_seconds = 120.0


    # -- Persistent "found" counters -------------------------------------------

    def _default_found_stats(self) -> dict:
        return {
            "schema": 2,
            "biomes_total": {},       # biome -> count (ALL TIME)
            "merchants_total": {},    # merchant -> count (ALL TIME)
            "biome_events": [],       # [{ts: float, biome: str}] (rolling, for 24h/week/month)
            "merchant_events": [],    # [{ts: float, merchant: str}] (rolling, for 24h/week/month)
        }

    def _ensure_found_stats_catalog(self) -> None:
        """
        Ensure the persisted stats file always contains:
        - Every biome from biomes.json (excluding NORMAL) with at least a 0 count
        - The canonical merchants (Jester/Mari/Rin) with at least a 0 count
        """
        path = getattr(self, "_stats_path", "") or ""
        if not path:
            return

        try:
            file_exists = os.path.isfile(path)
        except Exception:
            file_exists = False

        try:
            biomes = [b for b in biome_names() if str(b).strip().upper() != "NORMAL"]
        except Exception:
            biomes = []
        biomes = [str(b).strip().upper() for b in biomes if str(b).strip()]

        with self._stats_lock:
            changed = False

            if self._found_stats.get("schema") != 2:
                self._found_stats["schema"] = 2
                changed = True

            bt = self._found_stats.setdefault("biomes_total", {})
            if not isinstance(bt, dict):
                bt = {}
                self._found_stats["biomes_total"] = bt
                changed = True
            if "NORMAL" in bt:
                try:
                    bt.pop("NORMAL", None)
                    changed = True
                except Exception:
                    pass
            for b in biomes:
                if b not in bt:
                    bt[b] = 0
                    changed = True

            mt = self._found_stats.setdefault("merchants_total", {})
            if not isinstance(mt, dict):
                mt = {}
                self._found_stats["merchants_total"] = mt
                changed = True
            for merch in ("Jester", "Mari", "Rin"):
                if merch not in mt:
                    mt[merch] = 0
                    changed = True

            if not isinstance(self._found_stats.get("biome_events"), list):
                self._found_stats["biome_events"] = []
                changed = True
            if not isinstance(self._found_stats.get("merchant_events"), list):
                self._found_stats["merchant_events"] = []
                changed = True

            self._prune_found_events_locked(now_ts=time.time())

            if changed or not file_exists:
                self._save_found_stats_locked()

    def _prune_found_events_locked(self, *, now_ts: Optional[float] = None) -> None:
        try:
            events = self._found_stats.get("biome_events")
            if not isinstance(events, list):
                self._found_stats["biome_events"] = []
                events = []

            now_v = float(now_ts if now_ts is not None else time.time())
            # Keep ~31 days so "month" (30d) always has coverage.
            cutoff = now_v - (31 * 24 * 3600)

            kept = []
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                ts_raw = ev.get("ts")
                biome_raw = ev.get("biome")
                try:
                    ts_f = float(ts_raw)
                except Exception:
                    continue
                if ts_f < cutoff:
                    continue
                if not isinstance(biome_raw, str):
                    continue
                b = biome_raw.strip().upper()
                if not b or b == "NORMAL":
                    continue
                kept.append({"ts": ts_f, "biome": b})

            kept.sort(key=lambda d: d.get("ts", 0.0))
            MAX_EVENTS = 20_000
            if len(kept) > MAX_EVENTS:
                kept = kept[-MAX_EVENTS:]

            self._found_stats["biome_events"] = kept
        except Exception:
            self._found_stats["biome_events"] = []

        try:
            events = self._found_stats.get("merchant_events")
            if not isinstance(events, list):
                self._found_stats["merchant_events"] = []
                events = []

            now_v = float(now_ts if now_ts is not None else time.time())
            cutoff = now_v - (31 * 24 * 3600)

            kept = []
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                ts_raw = ev.get("ts")
                merch_raw = ev.get("merchant")
                try:
                    ts_f = float(ts_raw)
                except Exception:
                    continue
                if ts_f < cutoff:
                    continue
                if not isinstance(merch_raw, str):
                    continue
                m = merch_raw.strip().title()
                if not m:
                    continue
                kept.append({"ts": ts_f, "merchant": m})

            kept.sort(key=lambda d: d.get("ts", 0.0))
            MAX_EVENTS = 20_000
            if len(kept) > MAX_EVENTS:
                kept = kept[-MAX_EVENTS:]

            self._found_stats["merchant_events"] = kept
        except Exception:
            self._found_stats["merchant_events"] = []

    def _load_found_stats(self) -> None:
        path = getattr(self, "_stats_path", "") or ""
        if not path:
            return
        try:
            if not os.path.isfile(path):
                return
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                raw = json.load(f)
        except Exception:
            return
        if not isinstance(raw, dict):
            return

        stats = self._default_found_stats()

        bt = raw.get("biomes_total")
        if isinstance(bt, dict):
            for k, v in bt.items():
                if not isinstance(k, str):
                    continue
                b = k.strip().upper()
                if not b:
                    continue
                try:
                    stats["biomes_total"][b] = int(v)
                except Exception:
                    continue

        mt = raw.get("merchants_total")
        if isinstance(mt, dict):
            for k, v in mt.items():
                if not isinstance(k, str):
                    continue
                m = k.strip().title()
                if not m:
                    continue
                try:
                    stats["merchants_total"][m] = int(v)
                except Exception:
                    continue

        evs = raw.get("biome_events")
        if isinstance(evs, list):
            stats["biome_events"] = evs
        mevs = raw.get("merchant_events")
        if isinstance(mevs, list):
            stats["merchant_events"] = mevs

        with self._stats_lock:
            self._found_stats = stats
            self._prune_found_events_locked(now_ts=time.time())

    def _save_found_stats_locked(self) -> None:
        """Request a coalesced save; callers hold the statistics lock."""
        self._stats_revision += 1
        if not self._stats_path:
            self._stats_dirty = False
            return
        self._stats_dirty = True
        if self._stats_writer is None:
            self._stats_writer = threading.Thread(
                target=self._run_stats_writer, name="ms-statistics", daemon=True,
            )
            self._stats_writer.start()
        self._stats_wake.set()

    def _run_stats_writer(self) -> None:
        while True:
            self._stats_wake.wait()
            self._stats_wake.clear()
            delay = max(0.0, self._stats_next_save_mono - time.monotonic())
            self._stats_stop.wait(delay)
            with self._stats_lock:
                revision = self._stats_revision
                dirty = self._stats_dirty
                # Events are immutable after insertion; copy containers only.
                snapshot = {key: (dict(value) if isinstance(value, dict) else
                                  list(value) if isinstance(value, list) else value)
                            for key, value in self._found_stats.items()} if dirty else None
            if snapshot is not None:
                save_began = time.monotonic()
                try:
                    self._write_found_stats_snapshot(snapshot)
                except Exception as exc:
                    with self._stats_lock:
                        self._stats_save_failures += 1
                        self._stats_last_error_type = type(exc).__name__
                    now = time.monotonic()
                    if now >= self._stats_last_error_log:
                        self._stats_last_error_log = now + 30.0
                        self._log("[MultiScope] Statistics save failed; pending changes retained for retry.")
                else:
                    with self._stats_lock:
                        self._stats_last_saved_mono = time.monotonic()
                        self._stats_last_error_type = ''
                        if self._stats_revision == revision:
                            self._stats_dirty = False
                finally:
                    self._timings.record('statistics_write', (time.monotonic()-save_began)*1000)
                self._stats_next_save_mono = time.monotonic() + self._stats_save_interval_seconds
            with self._stats_lock:
                dirty = self._stats_dirty
                newer = self._stats_revision != revision
            if self._stats_stop.is_set():
                # At shutdown producers have stopped. One final attempt above
                # flushes the latest snapshot without an infinite disk retry.
                if dirty and newer:
                    self._stats_wake.set()
                    continue
                return
            if dirty:
                self._stats_wake.set()

    def _write_found_stats_snapshot(self, snapshot: dict) -> None:
        """Serialize and atomically replace on the dedicated writer thread."""
        path = getattr(self, "_stats_path", "") or ""
        dirpath = os.path.dirname(path)
        if dirpath:
            os.makedirs(dirpath, exist_ok=True)
        tmp = f"{path}.tmp"
        try:
            serialized = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(serialized)
            os.replace(tmp, path)
        except Exception:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except Exception:
                pass
            raise

    def _flush_found_stats_locked(self) -> None:
        if self._stats_dirty:
            self._stats_wake.set()

    def _record_found_event_locked(self, kind: str, value: str, ts: float) -> None:
        totals = self._found_stats.setdefault(f"{kind}s_total", {})
        try:
            totals[value] = int(totals.get(value, 0)) + 1
        except Exception:
            totals[value] = 1
        events = self._found_stats.setdefault(f"{kind}_events", [])
        # Logs from different accounts can arrive out of timestamp order.
        # Most events append; bisect also handles delayed events without
        # rebuilding and sorting the entire month's history per detection.
        insort_right(events, {"ts": ts, kind: value}, key=lambda ev: ev["ts"])
        cutoff = time.time() - (31 * 24 * 3600)
        expired = bisect_left(events, cutoff, key=lambda ev: ev["ts"])
        remove_count = max(expired, len(events) - 20_000)
        if remove_count > 0:
            del events[:remove_count]
        self._stats_dirty = True
        self._save_found_stats_locked()

    def _record_found_biome(self, biome: str, *, ts_epoch: Optional[float] = None) -> None:
        b = str(biome or "").strip().upper()
        if not b or b == "NORMAL":
            return
        try:
            ts = float(ts_epoch if ts_epoch is not None else time.time())
        except Exception:
            ts = time.time()

        with self._stats_lock:
            self._record_found_event_locked("biome", b, ts)

    def _record_found_merchant(self, merchant: str, *, ts_epoch: Optional[float] = None) -> None:
        m = str(merchant or "").strip().title()
        if not m:
            return
        try:
            ts = float(ts_epoch if ts_epoch is not None else time.time())
        except Exception:
            ts = time.time()
        with self._stats_lock:
            self._record_found_event_locked("merchant", m, ts)

    def get_found_stats_snapshot(self) -> dict:
        with self._stats_lock:
            bt = dict(self._found_stats.get("biomes_total") or {})
            mt = dict(self._found_stats.get("merchants_total") or {})
        try:
            biome_total = sum(int(v) for v in bt.values())
        except Exception:
            biome_total = 0
        try:
            merchant_total = sum(int(v) for v in mt.values())
        except Exception:
            merchant_total = 0

        return {
            "biomes_total": bt,
            "merchants_total": mt,
            "biomes_total_count": biome_total,
            "merchants_total_count": merchant_total,
        }

    def get_biomes_found_counts(self, window_seconds: float) -> dict:
        try:
            window = float(window_seconds)
        except Exception:
            window = 0.0
        if window <= 0:
            return {"counts": {}, "total": 0, "window_seconds": window_seconds}

        now_ts = time.time()
        cutoff = now_ts - window
        counts: Dict[str, int] = {}

        with self._stats_lock:
            events = list(self._found_stats.get("biome_events") or [])

        for ev in events:
            if not isinstance(ev, dict):
                continue
            try:
                ts = float(ev.get("ts", 0))
            except Exception:
                continue
            if ts < cutoff:
                continue
            biome = ev.get("biome")
            if not isinstance(biome, str):
                continue
            b = biome.strip().upper()
            if not b or b == "NORMAL":
                continue
            counts[b] = counts.get(b, 0) + 1

        total = sum(counts.values())
        return {"counts": counts, "total": total, "window_seconds": window_seconds}

    def get_merchants_found_counts(self, window_seconds: float) -> dict:
        try:
            window = float(window_seconds)
        except Exception:
            window = 0.0
        if window <= 0:
            return {"counts": {}, "total": 0, "window_seconds": window_seconds}

        now_ts = time.time()
        cutoff = now_ts - window
        counts: Dict[str, int] = {}

        with self._stats_lock:
            events = list(self._found_stats.get("merchant_events") or [])

        for ev in events:
            if not isinstance(ev, dict):
                continue
            try:
                ts = float(ev.get("ts", 0))
            except Exception:
                continue
            if ts < cutoff:
                continue
            merch = ev.get("merchant")
            if not isinstance(merch, str):
                continue
            m = merch.strip().title()
            if not m:
                continue
            counts[m] = counts.get(m, 0) + 1

        total = sum(counts.values())
        return {"counts": counts, "total": total, "window_seconds": window_seconds}


    # -- User mapping / logs ---------------------------------------------------

    def update_users(
        self,
        user_ids: List[str],
        refresh_user_ids: Optional[Set[str]] = None,
        *,
        resume_state: Optional[dict] = None,
    ) -> None:
        user_ids_set = {str(uid) for uid in (user_ids or [])}
        previous_uids = set(self._tracked_uids)
        added_uids = user_ids_set - previous_uids
        refresh_uids = {
            str(uid) for uid in (refresh_user_ids or set()) if str(uid) in user_ids_set
        }
        resolve_uids = added_uids | refresh_uids
        # Discovery and username resolution are expensive. Existing users keep
        # their cursor; only new/renamed users need to be resolved again.
        self._tracked_uids = set(user_ids_set)
        with self._lock:
            # remove stale only
            stale_uids = {
                str(uid)
                for uid in (
                    set(self._cur.keys())
                    | previous_uids
                    | set(self._status_snapshot)
                    | set(self._first_merchant_scan_done)
                    | set(self._menu_none_disconnect_fired_by_uid)
                    | set(self._retired_generations_by_uid.keys())
                    | set(self._menu_unknown_log_by_uid.keys())
                    | set(self._menu_none_since_by_uid.keys())
                    | set(self._menu_none_timeout_since_by_uid.keys())
                    | set(self._process_generation_by_uid.keys())
                    | set(self._last_disconnect_sig_by_uid.keys())
                    | set(self._log_resolution_suspended_uids)
                    | {
                        str(scope_uid)
                        for scope in self._scopes.values()
                        for scope_uid in scope.users
                    }
                )
                if str(uid) not in user_ids_set
            }
            for uid in stale_uids:
                self._bes_event_holds.release(uid)
                stale_cur = self._cur.pop(uid, None)
                if stale_cur and stale_cur.generation_id:
                    self._log_index.unpin(stale_cur.generation_id)
                self._retired_generations_by_uid.pop(uid, None)
                self._ever_attached_uids.discard(uid)
                self._menu_unknown_log_by_uid.pop(uid, None)
                self._menu_none_since_by_uid.pop(uid, None)
                self._menu_none_timeout_since_by_uid.pop(uid, None)
                self._process_generation_by_uid.pop(uid, None)
                self._last_disconnect_sig_by_uid.pop(uid, None)
                self._log_resolution_suspended_uids.discard(uid)
                self._menu_none_disconnect_fired_by_uid.discard(uid)
                self._first_merchant_scan_done.discard(uid)
                self._status_snapshot.pop(uid, None)
                self._handoff_prev_biome_for_spare.pop(uid, None)
            self._handoffs = {
                donor: spare for donor, spare in self._handoffs.items()
                if donor in user_ids_set and spare in user_ids_set
            }
            with self._event_lock:
                self._events = [event for event in self._events if str(event[1]) in user_ids_set]

        for uid in stale_uids:
            self._log_handles.discard_user(uid)

        # Resume saved attachments before any directory scan or multi-megabyte
        # cold-tail seed. The full import below still validates cursor offsets,
        # partial lines, generation revisions and deduplication state.
        restored = set()
        validated = {}
        resume_reasons = {'missing_cursor': 0, 'username_changed_or_missing': 0,
                          'validation_failed': 0}
        if isinstance(resume_state, dict) and resume_state.get('version') == 2:
            cursors = resume_state.get('cursors') or {}
            if isinstance(cursors, dict):
                pending = {}
                for uid in sorted(resolve_uids):
                    raw = cursors.get(uid)
                    if not isinstance(raw, dict) or uid in self._cur:
                        resume_reasons['missing_cursor'] += 1
                        continue
                    username = str(self._get_username(uid) or '').strip().lower()
                    if username != str(raw.get('username') or '').strip().lower():
                        resume_reasons['username_changed_or_missing'] += 1
                        continue
                    pending[uid] = self._tail_executor.submit(self._log_index.restore_match,
                        username, raw.get('path'), generation_id=raw.get('generation_id'),
                        position=raw.get('pos'), anchor_size=raw.get('anchor_size'),
                        anchor_sha256=raw.get('anchor_sha256'),
                    )
                # File validation runs on the existing bounded I/O pool. Apply
                # the results on the owner thread before any tail jobs start.
                for uid, future in pending.items():
                    try:
                        match = future.result()
                    except Exception:
                        match = None
                    if match is None:
                        resume_reasons['validation_failed'] += 1
                        continue
                    self._cur[uid] = Cursor(path=match.path, pos=int(match.size), carry=b'',
                                            generation_id=match.generation_id,
                                            session_started_at=match.session_started_at,
                                            observed_size=int(match.size))
                    self._ever_attached_uids.add(uid)
                    restored.add(uid)
                    validated[uid] = match
        discovery_uids = resolve_uids-restored
        if discovery_uids:
            with self._timings.measure('reader_discovery'):
                self._log_index.poll(force=True)
        # Do resolves + watcher setup without holding the engine lock
        if discovery_uids:
            with self._timings.measure('reader_resolve'):
                warmstart_jobs = []
                for uid in sorted(discovery_uids):
                    self._resolve_current_log(uid, force=True, refresh_index=False,
                                              _warmstart_jobs=warmstart_jobs)
                    cur = self._cur.get(uid)
                    if cur and cur.path:
                        self._log_index.mark_dirty(cur.path)
                self._warmstart_users(warmstart_jobs)

        # A tracked account should be visible even before a log is resolved or
        # the first GUI status tick supplies its final server label.
        with self._lock:
            for scope in self._scopes.values():
                for uid in stale_uids:
                    uid_s = str(uid)
                    scope.users.discard(uid_s)
                    scope.in_menu_by_uid.pop(uid_s, None)
                    scope.last_menu_ts_by_uid.pop(uid_s, None)
                self._recompute_scope_menu(scope)
            self._sync_user_scope_memberships(user_ids_set)
            for key, scope in list(self._scopes.items()):
                if not scope.users:
                    self._scopes.pop(key, None)
            self._prune_scope_caches()
        if isinstance(resume_state, dict) and user_ids_set:
            self.import_state(resume_state, _validated_cursors=validated)
            self._resume_diagnostics = dict(restored=len(restored), discovery=len(discovery_uids),
                                            **resume_reasons)
            self._log(f'[MultiScope] Restored {len(restored)} saved log attachments; '
                      f'{len(discovery_uids)} require discovery. '
                      f'Missing cursors: {resume_reasons["missing_cursor"]}; '
                      f'username unavailable/changed: {resume_reasons["username_changed_or_missing"]}; '
                      f'validation failed: {resume_reasons["validation_failed"]}.')

    def _prune_scope_caches(self) -> None:
        """Called between tail batches, after retiring empty server scopes."""
        live_keys = set(self._scopes)
        with self._event_claim_lock:
            for mapping in (self._last_biome_post_by_scope, self._last_merchant_ts_by_scope, self._last_event_ts_by_scope):
                for key in list(mapping):
                    if key not in live_keys:
                        mapping.pop(key, None)
        with self._tail_scope_locks_lock:
            for key in list(self._tail_scope_locks):
                if key not in live_keys:
                    self._tail_scope_locks.pop(key, None)

    def _retire_generation(self, uid: str, generation_id: str) -> None:
        generation = str(generation_id or "")
        if not generation:
            return
        uid_s = str(uid)
        retired = self._retired_generations_by_uid.setdefault(uid_s, set())
        retired.add(generation)
        if len(retired) > 8:
            self._retired_generations_by_uid[uid_s] = set(sorted(retired)[-8:])

    def _drop_user_log_tracking(self, uid: str) -> None:
        uid_s = str(uid)
        self._bes_event_holds.release(uid_s)
        cur = self._cur.pop(uid_s, None)
        self._log_handles.discard_user(uid_s)

        try:
            if cur and cur.generation_id:
                self._log_index.unpin(cur.generation_id)
                self._retire_generation(uid_s, cur.generation_id)
        except Exception:
            pass

    def _resolve_current_log(
        self,
        uid: str,
        *,
        force: bool = False,
        refresh_index: bool = True,
        _warmstart_jobs: Optional[list] = None,
    ) -> None:
        uid = str(uid)
        if uid in self._log_resolution_suspended_uids:
            return
        uname = (self._get_username(uid) or "").strip().lower()
        if not uname:
            return
        not_before = None
        try:
            process_started = self._process_created_at_for_disconnect(uid)
            if process_started is not None:
                not_before = float(process_started) - 15.0
        except Exception:
            not_before = None
        try:
            lookup = self._log_index.lookup(
                uname,
                not_before=not_before,
                refresh_index=refresh_index,
            )
        except Exception:
            return
        match = lookup.match
        if match is None:
            cur = self._cur.get(uid)
            if cur is not None and cur.generation_id and not self._log_index.has_generation(cur.generation_id):
                self._log_index.unpin(cur.generation_id)
                self._retire_generation(uid, cur.generation_id)
                self._cur.pop(uid, None)
                self._log_handles.discard_user(uid)
                self._mark_menu_unknown(uid)
                return
            if (
                not_before is not None
                and cur is not None
                and float(cur.session_started_at or 0.0) < float(not_before)
            ):
                if cur.generation_id:
                    self._log_index.unpin(cur.generation_id)
                    self._retire_generation(uid, cur.generation_id)
                self._cur.pop(uid, None)
                self._log_handles.discard_user(uid)
                self._mark_menu_unknown(uid)
            return
        if match.generation_id in self._retired_generations_by_uid.get(uid, set()):
            return
        cur = self._cur.get(uid)
        if cur and cur.generation_id == match.generation_id:
            self._log_index.pin(match)
            cur.path = match.path
            cur.session_started_at = match.session_started_at
            cur.observed_size = int(match.size)
            return
        cold_attach = uid not in self._ever_attached_uids
        self._log_handles.discard_user(uid)
        if cur and cur.generation_id:
            self._log_index.unpin(cur.generation_id)
            self._retire_generation(uid, cur.generation_id)
            self._mark_menu_unknown(uid)
        next_cursor = Cursor(
            path=match.path,
            pos=int(match.size if cold_attach else 0),
            carry=b"",
            generation_id=match.generation_id,
            session_started_at=float(match.session_started_at),
            observed_size=int(match.size),
        )
        self._cur[uid] = next_cursor
        self._log_index.pin(match)
        self._ever_attached_uids.add(uid)
        self._log_index.mark_dirty(match.path)
        self._log(f"[MultiScope] switched log for {uname} - {os.path.basename(match.path)}")
        if cold_attach:
            if _warmstart_jobs is None:
                self._warmstart_user_tail(uid)
            else:
                _warmstart_jobs.append(uid)

    def _warmstart_users(self, user_ids: list) -> None:
        # Old/cursorless transfers still need a cold state seed. Bound decoded
        # tails to eight at a time; shared scope state stays on the owner thread.
        for start in range(0, len(user_ids), 8):
            pending = [(uid, self._tail_executor.submit(self._read_warmstart_tail, uid))
                       for uid in user_ids[start:start+8]]
            for uid, future in pending:
                prepared = future.result()
                if prepared is not None:
                    self._warmstart_user_tail(uid, _prepared=prepared)

    def _read_warmstart_tail(self, uid: str):
        cur = self._cur.get(uid)
        if not cur or not cur.path or not os.path.isfile(cur.path):
            return
        try:
            size_now = os.path.getsize(cur.path)
            with open(cur.path, "rb") as f:
                window = 8 * 1024 * 1024
                base_offset = max(0, int(size_now - window))
                f.seek(base_offset)
                raw = f.read(int(size_now)-base_offset)
            if len(raw) == int(size_now) - base_offset:
                cur.remember_read(raw, base_offset)
            if base_offset and b"\n" in raw:
                skipped = raw.find(b"\n") + 1
                base_offset += skipped
                raw = raw[skipped:]
            chunk = raw.decode("utf-8", errors="replace")
        except Exception:
            return
        return cur, size_now, chunk

    def _warmstart_user_tail(self, uid: str, *, _prepared=None) -> None:
        prepared = _prepared if _prepared is not None else self._read_warmstart_tail(uid)
        if prepared is None:
            return
        cur, size_now, chunk = prepared
        if self._cur.get(uid) is not cur:
            return
        if self._development_runtime:
            for line in chunk.splitlines():
                self._development_runtime.observe(uid, line, path=cur.path, generation_id=cur.generation_id)
        # Cold attachment is a state seed only: never replay historical disconnects.
        disconnect_hit = False

        # merchant seed (no notify) +' seed *scope* timestamps to avoid retro spam across users
        if not self._disable_log_based_merchant_detection:
            matches = _iter_merchant_matches(chunk, self._merchant_detection_mode)
            if matches:
                scope_key = self._server_key_for(uid)
                self._last_merchant_ts_by_scope.setdefault(scope_key, {})
                for m in matches:
                    try:
                        ts = datetime.fromisoformat(str(m.get("timestamp") or "").replace("Z", "+00:00"))
                    except Exception:
                        continue
                    name = str(m.get("merchant_name") or "").title()
                    if not name:
                        continue
                    self._last_merchant_ts_by_scope[scope_key][name] = ts.timestamp()

        for match in iter_event_matches(chunk):
            try:
                event_ts = datetime.fromisoformat(match["timestamp"].replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
            scope_events = self._last_event_ts_by_scope.setdefault(self._server_key_for(uid), {})
            event_id = match["event_id"]
            scope_events[event_id] = max(scope_events.get(event_id, 0.0), event_ts)

        # mark this user as warmstarted so its first live read doesn't post old lines
        self._first_merchant_scan_done.add(uid)

        # Seed the current biome/menu without notifying; an unchanged live RPC must
        # not turn startup history into a fresh alert.
        rpc_entries = _extract_rpc_entries_from_text(chunk)
        if rpc_entries:
            latest_biome = None
            latest_biome_ts = None
            for rpc, ts_epoch in reversed(rpc_entries):
                latest_biome = _extract_biome_from_rpc(rpc)
                if latest_biome:
                    latest_biome_ts = ts_epoch
                    break
            key = self._server_key_for(uid)
            scope = self._scope(key)
            scope.users.add(uid)
            if latest_biome:
                scope.last_biome = str(latest_biome).upper()
                if latest_biome_ts is not None:
                    scope.last_biome_ts = float(latest_biome_ts)
                    self._last_biome_post_by_scope[key] = float(latest_biome_ts)
            latest_state = None
            latest_menu_ts: Optional[float] = None
            for rpc, ts_epoch in rpc_entries:
                st = _extract_in_menu_from_rpc(rpc)
                if st is not None and ts_epoch is not None:
                    if latest_menu_ts is None or float(ts_epoch) >= float(latest_menu_ts):
                        latest_state = st
                        latest_menu_ts = float(ts_epoch)
                elif st is not None and latest_menu_ts is None:
                    latest_state = st
            if (not disconnect_hit) and latest_state is not None and latest_menu_ts is not None:
                scope.in_menu = latest_state
                scope.last_menu_ts = float(latest_menu_ts)
                scope.in_menu_by_uid[str(uid)] = latest_state
                scope.last_menu_ts_by_uid[str(uid)] = float(scope.last_menu_ts or 0.0)
        cur.pos = int(size_now)
        cur.carry = b""

    def _emit_event(self, kind: str, uid: str, payload: str = "") -> None:
        with self._event_lock:
            self._events.append((kind, uid, payload))

    def drain_events(self):
        with self._event_lock:
            ev = self._events[:]
            self._events.clear()
        return ev

    @staticmethod
    def _recompute_scope_menu(scope: ServerScope) -> None:
        known = []
        for scope_uid in scope.users:
            uid_s = str(scope_uid)
            value = (scope.in_menu_by_uid or {}).get(uid_s, None)
            if value is None:
                continue
            try:
                event_ts = float((scope.last_menu_ts_by_uid or {}).get(uid_s, 0.0) or 0.0)
            except Exception:
                event_ts = 0.0
            known.append((event_ts, uid_s, bool(value)))
        if known:
            event_ts, _uid, value = max(known)
            scope.in_menu = value
            scope.last_menu_ts = event_ts
        else:
            scope.in_menu = None
            scope.last_menu_ts = 0.0

    def _mark_menu_unknown(self, uid: str) -> None:
        try:
            key = self._server_key_for(uid)
            scope = self._scope(key)
            scope.in_menu_by_uid[str(uid)] = None
            scope.last_menu_ts_by_uid[str(uid)] = 0.0
            scope.users.add(uid)
            self._recompute_scope_menu(scope)
        except Exception:
            pass

        try:
            cur = self._cur.get(uid)
            if cur and cur.path:
                self._menu_unknown_log_by_uid[str(uid)] = os.path.abspath(cur.path)
        except Exception:
            pass

    def _clear_menu_unknown(self, uid: str) -> None:
        try:
            self._menu_unknown_log_by_uid.pop(str(uid), None)
        except Exception:
            pass

    def recover_user_log_tracking(
        self,
        uid: str,
        process_created_at: Optional[float] = None,
    ) -> bool:
        """
        Best-effort recovery path for a live user whose strict username->log match
        has reappeared after a disconnect. This clears stale detach state and
        immediately re-resolves/warmstarts the user's current log.
        """
        uid_s = str(uid or "").strip()
        if not uid_s:
            return False
        self._tracked_uids.add(uid_s)

        # Recovery can run over RPC before the next status tick arrives. Seed
        # the new PID time immediately so its warmstart cannot act on a
        # disconnect from the process that was just replaced.
        try:
            created_at = float(process_created_at or 0.0)
        except Exception:
            created_at = 0.0
        if created_at > 0.0:
            try:
                snapshot = dict(self._status_snapshot or {})
                current_status = dict(snapshot.get(uid_s) or {})
                current_status["process_created_at"] = created_at
                snapshot[uid_s] = current_status
                self._status_snapshot = snapshot
                self._process_generation_by_uid[uid_s] = created_at
            except Exception:
                pass

        # This method is called only after the manager has found a strict log
        # for a live launch, so it is authoritative evidence that discovery
        # may resume even if the last status tick still said inactive.
        self._log_resolution_suspended_uids.discard(uid_s)

        try:
            self._menu_none_since_by_uid.pop(uid_s, None)
        except Exception:
            pass
        try:
            self._menu_none_timeout_since_by_uid.pop(uid_s, None)
        except Exception:
            pass
        try:
            self._menu_none_disconnect_fired_by_uid.discard(uid_s)
        except Exception:
            pass
        try:
            self._last_disconnect_sig_by_uid.pop(uid_s, None)
        except Exception:
            pass
        try:
            self._clear_menu_unknown(uid_s)
        except Exception:
            pass

        target_generation = ""
        try:
            uname = str(self._get_username(uid_s) or "").strip().lower()
        except Exception:
            uname = ""
        if uname:
            try:
                lookup = self._log_index.lookup(
                    uname,
                    not_before=(created_at - 15.0) if created_at > 0 else None,
                )
                target_generation = lookup.match.generation_id if lookup.match else ""
            except Exception:
                target_generation = ""

        cur = None
        try:
            cur = self._cur.get(uid_s)
        except Exception:
            cur = None
        already_attached = bool(
            target_generation
            and cur
            and cur.generation_id == target_generation
            and cur.path
            and os.path.isfile(cur.path)
        )
        if already_attached:
            try:
                self._log_index.mark_dirty(cur.path)
            except Exception:
                pass
            return True

        try:
            self._resolve_current_log(uid_s, force=True)
        except Exception:
            return False

        try:
            cur = self._cur.get(uid_s)
            if not (cur and cur.path and os.path.isfile(cur.path)):
                return False
        except Exception:
            return False

        return True

    def _claim_event_range(
        self,
        generation_id: str,
        start: int,
        end: int,
        event_kind: str,
    ) -> bool:
        key = (str(generation_id or ""), max(0, int(start)), max(0, int(end)), str(event_kind))
        with self._event_claim_lock:
            if key in self._seen_event_ranges:
                return False
            self._seen_event_ranges[key] = None
            while len(self._seen_event_ranges) > self._seen_event_range_limit:
                self._seen_event_ranges.pop(next(iter(self._seen_event_ranges)))
            return True

    def _scan_disconnect_in_text(
        self,
        uid: str,
        text: str,
        *,
        path: Optional[str] = None,
        base_offset: int = 0,
        absolute_end: Optional[int] = None,
        absolute_start: Optional[int] = None,
        generation_id: str = "",
        timestamp_hint: Optional[float] = None,
    ) -> bool:
        """Scan `text` for disconnect signals; emits at most once per log position."""
        if not text:
            return False

        # Fast negative check before doing full finditers (keeps behavior close to the old scanner).
        try:
            if not (R_DISC_REASON.search(text) or
                    R_DISC_NOTIFY.search(text) or
                    R_DISC_SENDING.search(text) or
                    R_DISC_CLIENT.search(text) or
                    R_CONN_LOST.search(text) or
                    R_CONN_FAILED.search(text)):
                return False
        except Exception:
            pass

        last_start: Optional[int] = None
        last_end: Optional[int] = None
        last_payload = "detected in log"

        def _consider(match, payload: str) -> None:
            nonlocal last_start, last_end, last_payload
            try:
                start = int(match.start())
                end = int(match.end())
            except Exception:
                return
            if last_end is None or end >= last_end:
                last_start = start
                last_end = end
                last_payload = payload

        try:
            for m in R_DISC_REASON.finditer(text):
                _consider(m, f"reason={m.group(1)}")
        except Exception:
            pass
        try:
            for m in R_DISC_NOTIFY.finditer(text):
                _consider(m, f"reason={m.group(1)}")
        except Exception:
            pass
        try:
            for m in R_DISC_SENDING.finditer(text):
                _consider(m, f"reason={m.group(1)}")
        except Exception:
            pass
        try:
            for m in R_CONN_LOST.finditer(text):
                _consider(m, "connection lost")
        except Exception:
            pass
        try:
            for m in R_DISC_CLIENT.finditer(text):
                _consider(m, f"reason={m.group(1).strip()}")
        except Exception:
            pass
        try:
            for m in R_CONN_FAILED.finditer(text):
                code = re.search(r"\bDisconnect code:\s*(\d+)\b", m.group(0), re.I)
                _consider(m, f"reason={code.group(1)}" if code else "reason=connection failed")
        except Exception:
            pass

        if last_start is None or last_end is None:
            return False

        norm_path = ""
        if path:
            try:
                norm_path = os.path.normcase(os.path.abspath(path))
            except Exception:
                norm_path = str(path)

        if absolute_end is not None:
            abs_end = max(0, int(absolute_end))
        else:
            try:
                abs_end = max(0, int(base_offset)) + int(last_end)
            except Exception:
                abs_end = int(last_end)

        prev = self._last_disconnect_sig_by_uid.get(str(uid))
        if prev and prev[0] == norm_path and abs_end <= int(prev[1]):
            return False

        # A warmstart can include a disconnect left in the log by the previous
        # Roblox process. Only let a timestamped line affect the process that
        # was alive when (or before) that line was written.
        disconnect_ts = timestamp_hint
        if disconnect_ts is None:
            disconnect_ts = _extract_log_ts_epoch_before(text, last_start)
        process_created_at = self._process_created_at_for_disconnect(uid)
        if (
            disconnect_ts is not None
            and process_created_at is not None
            and disconnect_ts < process_created_at
        ):
            self._last_disconnect_sig_by_uid[str(uid)] = (norm_path, abs_end)
            return False

        self._last_disconnect_sig_by_uid[str(uid)] = (norm_path, abs_end)
        self._mark_menu_unknown(uid)
        self._log_resolution_suspended_uids.add(str(uid))
        self._drop_user_log_tracking(uid)
        range_start = max(0, int(absolute_start if absolute_start is not None else base_offset))
        if self._claim_event_range(generation_id or norm_path, range_start, abs_end, "disconnect"):
            self._emit_event("disconnect", uid, last_payload)
        return True

    def _scan_disconnect_in_chunk(self, uid: str, chunk: str) -> bool:
        """Check a just-read log chunk for Roblox disconnect signals."""
        return self._scan_disconnect_in_text(uid, chunk)

    def begin_handoff(self, donor_uid: str, spare_uid: str) -> None:
        with self._lock:
            self._handoffs[donor_uid] = spare_uid
            donor_key = self._server_key_for(donor_uid)
            prev = (self._scopes.get(donor_key) or ServerScope(donor_key)).last_biome
            if prev:
                self._handoff_prev_biome_for_spare[spare_uid] = prev
            self._scope(donor_key).users.update({donor_uid, spare_uid})

    def complete_handoff(self, donor_uid: str) -> None:
        with self._lock:
            self._handoffs.pop(donor_uid, None)

    # -- Scope/owner helpers ---------------------------------------------------

    def _server_key_for(self, uid: str) -> str:
        label = (self._get_server_label(uid) or "").strip()
        if not label or label.upper() == "UNKNOWN":
            return f"Unknown #{uid}"
        upper = label.upper()
        if upper.startswith("DISCONNECTED") or upper.startswith("OFFLINE"):
            return "Disconnected"
        if upper.startswith("PUBLIC:"):
            return f"{label} #{uid}"
        return label

    def _display_server_label(self, server_key: str) -> str:
        if not server_key:
            return "Unknown"
        upper = server_key.upper()
        if (upper.startswith("PUBLIC:") or upper.startswith("UNKNOWN #")) and " #" in server_key:
            return server_key.split(" #", 1)[0]
        return server_key

    def _scope(self, key: str) -> ServerScope:
        return self._scopes.setdefault(key, ServerScope(key))

    @staticmethod
    def _is_unresolved_scope_key(key: str) -> bool:
        upper = str(key or "").strip().upper()
        return upper == "UNKNOWN" or upper.startswith("UNKNOWN #")

    def _merge_resolved_scope_state(
        self,
        source_key: str,
        source: ServerScope,
        target_key: str,
        target: ServerScope,
    ) -> None:
        """Move warm-start state only from a UID-isolated unresolved scope."""
        if (
            not self._is_unresolved_scope_key(source_key)
            or self._is_unresolved_scope_key(target_key)
            or str(target_key).strip().lower() == "disconnected"
        ):
            return

        if source.last_biome and float(source.last_biome_ts or 0.0) >= float(target.last_biome_ts or 0.0):
            target.last_biome = source.last_biome
            target.last_biome_ts = float(source.last_biome_ts or 0.0)
        if source.last_merchant and float(source.last_merchant_ts or 0.0) >= float(target.last_merchant_ts or 0.0):
            target.last_merchant = source.last_merchant
            target.last_merchant_ts = float(source.last_merchant_ts or 0.0)

        source_biome_post = self._last_biome_post_by_scope.pop(source_key, None)
        if source_biome_post is not None:
            self._last_biome_post_by_scope[target_key] = max(
                float(self._last_biome_post_by_scope.get(target_key, 0.0) or 0.0),
                float(source_biome_post or 0.0),
            )

        source_merchants = self._last_merchant_ts_by_scope.pop(source_key, {}) or {}
        if source_merchants:
            target_merchants = self._last_merchant_ts_by_scope.setdefault(target_key, {})
            for merchant, event_ts in source_merchants.items():
                target_merchants[str(merchant)] = max(
                    float(target_merchants.get(str(merchant), 0.0) or 0.0),
                    float(event_ts or 0.0),
                )

        source_events = self._last_event_ts_by_scope.pop(source_key, {})
        target_events = self._last_event_ts_by_scope.setdefault(target_key, {})
        for event_id, event_ts in source_events.items():
            target_events[event_id] = max(target_events.get(event_id, 0.0), event_ts)

        target.events += int(source.events or 0)
        source.events = 0

    def _sync_user_scope_memberships(self, user_ids: Iterable[str]) -> None:
        """Move per-user state when process context changes its server scope."""
        desired: Dict[str, str] = {}
        for raw_uid in user_ids:
            uid = str(raw_uid)
            try:
                desired[uid] = self._server_key_for(uid)
            except Exception:
                desired[uid] = f"Unknown #{uid}"

        affected_scopes: Set[str] = set()
        migrated_sources: Set[str] = set()
        ambiguous_legacy_unknown = {
            key
            for key, scope in self._scopes.items()
            if str(key).strip().upper() == "UNKNOWN" and len(scope.users) > 1
        }
        for old_key, old_scope in list(self._scopes.items()):
            for uid in list(old_scope.users):
                new_key = desired.get(str(uid))
                if not new_key or new_key == old_key:
                    continue

                target = self._scope(new_key)
                uid_s = str(uid)
                if old_key not in migrated_sources and old_key not in ambiguous_legacy_unknown:
                    self._merge_resolved_scope_state(old_key, old_scope, new_key, target)
                    migrated_sources.add(old_key)

                if uid_s in (old_scope.in_menu_by_uid or {}):
                    value = old_scope.in_menu_by_uid.pop(uid_s, None)
                    try:
                        menu_ts = float(old_scope.last_menu_ts_by_uid.pop(uid_s, 0.0) or 0.0)
                    except Exception:
                        menu_ts = 0.0

                    try:
                        target_ts = float((target.last_menu_ts_by_uid or {}).get(uid_s, 0.0) or 0.0)
                    except Exception:
                        target_ts = 0.0
                    if uid_s not in target.in_menu_by_uid or menu_ts >= target_ts:
                        target.in_menu_by_uid[uid_s] = value
                        target.last_menu_ts_by_uid[uid_s] = menu_ts
                else:
                    target.in_menu_by_uid.setdefault(uid_s, None)
                    target.last_menu_ts_by_uid.setdefault(uid_s, 0.0)

                old_scope.users.discard(uid)
                target.users.add(uid_s)
                affected_scopes.update({old_key, new_key})

        # An aggregate menu value must not remain owned by a user that moved away.
        for uid, key in desired.items():
            scope = self._scope(key)
            scope.users.add(uid)
            scope.in_menu_by_uid.setdefault(uid, None)
            scope.last_menu_ts_by_uid.setdefault(uid, 0.0)
            affected_scopes.add(key)

        for key in affected_scopes:
            scope = self._scopes.get(key)
            if scope is not None:
                self._recompute_scope_menu(scope)

        # Resolved transient scopes have no independent server identity and
        # should not linger in snapshots or the MultiScope table.
        for key in list(affected_scopes):
            scope = self._scopes.get(key)
            if scope is not None and not scope.users and self._is_unresolved_scope_key(key):
                self._last_biome_post_by_scope.pop(key, None)
                self._last_merchant_ts_by_scope.pop(key, None)
                self._last_event_ts_by_scope.pop(key, None)
                self._scopes.pop(key, None)

    def _resolve_owner(self, uid: str, server_label: str) -> str:
        """
        Prefer explicit owner callback; otherwise fall back to detector username.
        Kept simple so we don't disturb existing logic elsewhere.
        """
        owner = (self._get_owner(uid) or "").strip()
        if owner:
            return owner
        # fallback: current detecting user
        return (self._get_username(uid) or "Unknown").strip()

    def _should_skip_webhook(self, owner_raw: str, server_label: str, ps_link: str) -> bool:
        if not self._skip_webhook_unknown_context:
            return False
        server_unknown = (not server_label) or server_label.strip().lower() == "unknown"
        owner_unknown = (not owner_raw) or owner_raw.strip().lower() == "unknown"
        ps_unknown = not bool(ps_link)
        if server_unknown or owner_unknown or ps_unknown:
            self._log("[MultiScope] Skipping webhook; owner or private server unknown.")
            return True
        return False

    def configure_development(self, config: dict) -> None:
        runtime = self._development_runtime
        if runtime:
            runtime.configure(config)

    def configure_bes_event_holds(self, config: dict) -> None:
        self._bes_event_holds.configure(config)

    def _event_window_trigger(self, uid: str, trigger: str, event_ts: float) -> None:
        self._bes_event_holds.trigger(uid, trigger, event_ts)
        runtime = self._development_runtime
        if runtime:
            runtime.trigger(uid, trigger, event_ts)

    # -- Embeds ----------------------------------------------------------------

    def _build_biome_embed(
        self,
        *,
        event_type: str,      # "start" | "end"
        biome: str,
        owner_name: str,      # PS owner
        detected_by: str,
        server_label: str,
        ps_link: str,
        include_ps_link: bool,
        ts_epoch: Optional[float] = None,   # NEW: anchor to log time
    ) -> dict:
        title = f"🌍 {biome} Biome Started" if event_type == "start" else f"🌍 {biome} Biome Ended"
        color_int, thumb = biome_meta(biome)

        import time as _time
        import datetime as _dt
        unix = int((ts_epoch if ts_epoch is not None else _time.time()))
        iso  = _dt.datetime.fromtimestamp(unix, tz=_dt.timezone.utc).isoformat()

        if include_ps_link and ps_link:
            ps_line = f"**Private Server:** [Private Server Link]({ps_link})"
        else:
            ps_line = f"**Private Server:** `{server_label}`"

        # Long date + exact time WITH seconds
        ts_full = f"<t:{unix}:D> • <t:{unix}:T>"
        ts_rel = f"<t:{unix}:R>"

        description = (
            f"**Owner:** `{owner_name}`\n"
            f"**Detected by:** `{detected_by}`\n"
            f"**Time:** {ts_full}({ts_rel})\n"  # seconds included
            f"{ps_line}"
        )

        embed = {
            "title": title,
            "description": description,
            "color": color_int,
            "timestamp": iso,
        }
        if thumb:
            embed["thumbnail"] = {"url": thumb}

        # Copy merchant's footer style, include server label
        embed["footer"] = {"text": f"{APP_FOOTER}  •  {server_label}"}
        return embed

    def _is_bm_relaxed(self) -> bool:
        try:
            if getattr(self, "_bm_relaxed", False):
                return True
            if os.environ.get(_ACCESS_ENV_NAME, "").strip() == "1":
                return True

            candidates = [
                Path(_ACCESS_MARKER_NAME),
                Path(_DEV_ONLY_PACKAGE) / _ACCESS_MARKER_NAME,
            ]
            try:
                source_dir = Path(__file__).resolve().parent
                candidates.append(source_dir / _ACCESS_MARKER_NAME)
                candidates.append(source_dir / _DEV_ONLY_PACKAGE / _ACCESS_MARKER_NAME)
            except Exception:
                pass
            try:
                import sys as _sys
                meipass = getattr(_sys, "_MEIPASS", None)
                if meipass:
                    bundle_dir = Path(meipass)
                    candidates.append(bundle_dir / _ACCESS_MARKER_NAME)
                    candidates.append(bundle_dir / _DEV_ONLY_PACKAGE / _ACCESS_MARKER_NAME)
            except Exception:
                pass

            for p in candidates:
                try:
                    if p.exists():
                        return True
                except Exception:
                    continue
        except Exception:
            pass
        return False

    def _is_bm_lock_enforced(self) -> bool:
        """
        Returns True when the biome lock should be enforced (force Everyone on hard biomes).
        We double-check before locking to avoid accidental flips during startup/path changes.
        """
        try:
            if self._is_bm_relaxed():
                # If we were previously locked, clear the confirmation so we can relax.
                if getattr(self, "_bm_lock_confirmed", False):
                    self._bm_lock_confirmed = False
                return False

            if getattr(self, "_bm_lock_confirmed", False):
                return True

            # Second pass before enforcing lock to avoid flapping on transient misses.
            if self._is_bm_relaxed():
                self._bm_lock_confirmed = False
                return False

            self._bm_lock_confirmed = True
            return True
        except Exception:
            # Fail closed if anything unexpected happens.
            return True


    def _emit_biome_event(self, uid: str, server_key: str, biome: str, *, event_type: str, ts_epoch: Optional[float] = None) -> None:
        detected_mono = self._note_detection(ts_epoch if event_type == 'start' else None)
        detector     = self._get_username(uid) or uid
        server_label = self._display_server_label(server_key)
        owner_raw    = (self._get_owner(uid) or "").strip()
        owner        = owner_raw or (self._get_username(uid) or "Unknown").strip()
        ps_link      = self._get_ps_link(uid) or ""
        scope        = self._scope(server_key)
        if self._should_skip_webhook(owner_raw, server_label, ps_link):
            return

        b = (biome or "").upper()
        if str(event_type).lower() == "start":
            try:
                self._record_found_biome(b, ts_epoch=ts_epoch)
            except Exception:
                pass
        base_modes = getattr(self, "_biome_modes", {}) or {}
        base_modes_user = getattr(self, "_biome_modes_user", {}) or {}
        lock_disabled = not self._is_bm_lock_enforced()
        forced_biomes = getattr(self, "_lock_forced_biomes", set())

        def _mode_for_hook(hook_modes: Optional[Dict[str, str]]) -> str:
            mode = None
            if isinstance(hook_modes, dict):
                mode = hook_modes.get(b)
            if mode is None:
                mode = base_modes.get(b)
            # If we previously forced Everyone due to lock, drop it once relaxed.
            if lock_disabled and b in forced_biomes:
                if mode is None or str(mode).lower() == "everyone":
                    mode = base_modes_user.get(b)
            if not lock_disabled and b in HARD_EVERYONE_BIOMES:
                return "Everyone"
            if mode is None:
                if lock_disabled and b in HARD_EVERYONE_BIOMES:
                    return "None"
                if b == "NORMAL":
                    return "None"
                return "Message"
            return str(mode).capitalize()

        embed = None

        # Build a set of all known users on this server so that
        # "Assign Users" works per-server, not just for the one
        # account whose log produced this event.
        try:
            server_users = {str(u) for u in getattr(scope, "users", set())}
        except Exception:
            server_users = set()
        server_users.add(str(uid))

        posted_any = False
        for wh in self._biome_webhooks:
            mode = _mode_for_hook(wh.get("biome_modes"))
            if mode == "None":
                continue
            url = (wh.get("url") or "").strip()
            if not url:
                continue
            allowed = wh.get("biomes") or []
            if allowed and b not in allowed:
                continue
            allowed_users = wh.get("users", None)
            # None => no user filter (all users on the server allowed).
            # []   => no users for whitelist, no blocked users for blacklist.
            if allowed_users is not None:
                user_filter_mode = _normalize_user_filter_mode(wh.get("user_filter_mode", "whitelist"))
                if user_filter_mode == "whitelist" and not allowed_users:
                    # Explicitly disabled for all users.
                    continue
                allowed_set = {str(u) for u in allowed_users}
                lower_users = wh.get("_user_lower") or {u.lower() for u in allowed_set}
                uid_str     = str(uid)
                detector_s  = str(detector)
                detector_l  = detector_s.lower()

                # 1) Direct matches: current uid or detector name
                direct_match = (
                    uid_str in allowed_set
                    or detector_s in allowed_set
                    or detector_l in lower_users
                )

                # 2) Server-level matches: any uid on this server
                server_match = any(su in allowed_set for su in server_users)

                user_match = direct_match or server_match
                if user_filter_mode == "blacklist":
                    if user_match:
                        continue
                elif not user_match:
                    continue
            if embed is None:
                embed = self._build_biome_embed(
                    event_type=event_type,
                    biome=b,
                    owner_name=owner,
                    detected_by=detector,
                    server_label=server_label,
                    ps_link=ps_link,
                    include_ps_link=(event_type == "start"),
                    ts_epoch=ts_epoch,  # anchor to log line's timestamp
                )
            content = ""
            if event_type == "start":
                if mode == "Everyone":
                    content = "@everyone"
                else:
                    role_id = _normalize_role_ping_id((wh.get("biome_role_pings") or {}).get(b, ""))
                    if role_id:
                        content = f"<@&{role_id}>"
            payload = {"content": content, "embeds": [embed]}
            if self._queue_webhook(url, payload, f"Biome {b} {event_type}", detected_mono=detected_mono):
                posted_any = True

        if posted_any:
            self._log(
                f"[MultiScope] BIOME {event_type.upper()} queued | biome={b} | server={server_key} | "
                f"by={detector} | ts={int(ts_epoch) if ts_epoch else '-'}"
            )
        if posted_any:
            scope.events += 1


    def _note_detection(self, source_epoch=None) -> float:
        began = time.monotonic()
        if source_epoch is not None:
            try:
                self._timings.record('source_to_detection', (time.time()-float(source_epoch))*1000)
            except (TypeError, ValueError, OverflowError):
                pass
        return began

    def _queue_webhook(self, url: str, payload: dict, label: str, *, detected_mono=None) -> bool:
        try:
            future = self._send_executor.submit(_post_webhook, url, payload)
        except Exception:
            self._log(f"[Webhook] {label}: could not queue delivery.")
            return False
        if future is None:
            return False
        if detected_mono is not None:
            self._timings.record('detection_to_queue', (time.monotonic()-detected_mono)*1000)

        def completed(result):
            if result.cancelled():
                self._log(f"[Webhook] {label}: cancelled before delivery.")
                return
            error = result.exception()
            if error is not None:
                detail = str(error) if isinstance(error, WebhookError) else "unexpected sender error"
                self._log(f"[Webhook] {label}: {detail}.")
            elif detected_mono is not None:
                self._timings.record('detection_to_ack', (time.monotonic()-detected_mono)*1000)

        future.add_done_callback(completed)
        return True

    def _emit_merchant(self, uid: str, who: str, event_time_utc: datetime, full_line: str) -> None:
        if self._disable_log_based_merchant_detection:
            return
        detected_mono = self._note_detection(event_time_utc.timestamp())
        try:
            self._record_found_merchant(who, ts_epoch=event_time_utc.timestamp())
        except Exception:
            pass

        server_key   = self._server_key_for(uid)
        scope = self._scopes.setdefault(server_key, ServerScope(server_key))
        scope.last_merchant = who
        try:
            scope.last_merchant_ts = float(event_time_utc.timestamp())
        except Exception:
            scope.last_merchant_ts = time.time()
        scope.users.add(uid)
        self._emit_event("merchant", str(uid), str(who))
        self._event_window_trigger(str(uid), f"Merchant:{who}", event_time_utc.timestamp())

        if not self._merchant_hook:
            return
        if not self._merchant_filters.get(who, True):
            return
        server_label = self._display_server_label(server_key)
        detector     = self._get_username(uid) or uid
        owner_raw    = (self._get_owner(uid) or "").strip()
        owner        = owner_raw or (self._get_username(uid) or "Unknown").strip()
        ps_link      = self._get_ps_link(uid) or ""
        if self._should_skip_webhook(owner_raw, server_label, ps_link):
            return

        emojis = {"Jester": "🃏", "Mari": "🛍️", "Rin": "🦊"}
        colors = {"Jester": 0xA352FF, "Mari": 0xFF82AB, "Rin": 0xFF9F1C}
        title  = f"{emojis.get(who,'📣')} {who} Has Arrived!"
        ts     = int(event_time_utc.timestamp())
        ts_full = f"<t:{ts}:D> • <t:{ts}:T>"
        ts_rel  = f"<t:{ts}:R>"

        desc = (
            f"**Owner:** `{owner}`\n"
            f"**Detected by:** `{detector}`\n"
            f"**Detected At:** {ts_full} ({ts_rel})\n"
            f"**Private Server:** " + (f"[Private Server Link]({ps_link})" if ps_link else "`N/A`")
        )

        payload = {"content": (self._ping_map.get(who, "") or ""), "embeds": [{
            "title": title,
            "description": desc,
            "color": colors.get(who, 0x7289DA),
            "timestamp": event_time_utc.isoformat(),
            "footer": {"text": f"{APP_FOOTER}  •  {server_label}"}
        }]}

        if self._queue_webhook(self._merchant_hook, payload, f"Merchant {who}", detected_mono=detected_mono):
            scope.events += 1

    def _emit_game_event(self, uid: str, event_id: str, detected_at: datetime) -> None:
        detected_mono = self._note_detection(detected_at.timestamp())
        self._bes_event_holds.trigger(str(uid), f"Event:{event_id}", detected_at.timestamp())
        scope_key = self._server_key_for(uid)
        scope = self._scopes.setdefault(scope_key, ServerScope(scope_key))
        scope.users.add(uid)
        server_label = self._display_server_label(scope_key)
        detector = self._get_username(uid) or uid
        owner_raw = (self._get_owner(uid) or "").strip()
        ps_link = self._get_ps_link(uid) or ""
        if self._should_skip_webhook(owner_raw, server_label, ps_link):
            return
        for url, content in event_webhook_targets(self._event_webhooks, event_id):
            payload = build_event_payload(
                event_id, owner=owner_raw or detector, detector=detector,
                server_label=server_label, ps_link=ps_link, detected_at=detected_at,
                footer=APP_FOOTER, content=content,
            )
            if self._queue_webhook(url, payload, f"Event {EVENTS[event_id]['name']}", detected_mono=detected_mono):
                scope.events += 1

    def record_ocr_event(self, uid: str, event_id: str, event_ts: float) -> None:
        """Apply event holds using the OCR detection time, without reposting webhooks."""
        uid = str(uid or "").strip()
        if uid and event_id in EVENTS:
            self._bes_event_holds.trigger(uid, f"Event:{event_id}", float(event_ts))

    def record_ocr_merchant(self, uid: str, merchant: str) -> None:
        """
        Update the per-scope "last merchant" tracker from an OCR detection.

        This does not emit/ping webhooks (OCR already does that); it only updates
        MultiScope's last_merchant/age and scope-level dedupe timestamp so the
        MultiScope table + scheduler reflect OCR-found merchants.
        """
        uid = str(uid or "").strip()
        if not uid:
            return

        m = str(merchant or "").strip().lower()
        if m not in ("jester", "mari", "rin"):
            return
        who = m.title()
  
        now_ts = time.time()
        with self._lock:
            scope_key = self._server_key_for(uid)
            scope = self._scope(scope_key)
            try:
                if self._scope_dedupe_merchant_ts(scope_key, who, float(now_ts), window=10.0):
                    return
            except Exception:
                pass
            try:
                self._record_found_merchant(who, ts_epoch=now_ts)
            except Exception:
                pass
            scope.last_merchant = who
            scope.last_merchant_ts = now_ts
            scope.users.add(uid)
            try:
                self._last_merchant_ts_by_scope.setdefault(scope_key, {})[who] = float(now_ts)
            except Exception:
                pass
            self._emit_event("merchant", uid, who)
            self._event_window_trigger(uid, f"Merchant:{who}", now_ts)

    def _dispatch_log_line(
        self,
        uid: str,
        line: str,
        *,
        path: str,
        generation_id: str,
        byte_start: int,
        byte_end: int,
        disconnect_already: bool = False,
    ) -> bool:
        lower = line.lower()
        needs_scope_order = bool(
            "[BloxstrapRPC]" in line
            or any(token in lower for token in EVENT_ASSET_PREFILTERS)
            or "disconnect" in lower
            or "connection lost" in lower
            or "failed to connect to server" in lower
            or (
                ("rbxassetid://" in lower or "[merchant" in lower)
                and any(token in lower for token in _merchant_prefilters_for_mode(self._merchant_detection_mode))
            )
        )
        if not needs_scope_order:
            # Most Roblox output is unrelated to detection. Preserve consumers
            # and cursor timestamps without running event parsers or rebuilding
            # server membership for each warning/stack-trace line.
            runtime = self._development_runtime
            if runtime:
                runtime.observe(uid, line, path=path, generation_id=generation_id)
            cur = self._cur.get(uid)
            if cur is not None:
                ts_match = _LOG_TS_RE.search(line)
                if ts_match:
                    ts_epoch = _parse_log_ts_epoch(ts_match.group(0))
                    if ts_epoch is not None:
                        cur.last_event_ts = max(float(cur.last_event_ts or 0.0), ts_epoch)
            return bool(disconnect_already)
        with self._timings.wait_for(self._tail_scope_lock_for(uid), 'reader_scope_lock_wait'):
            return self._dispatch_log_line_serial(
                uid,
                line,
                path=path,
                generation_id=generation_id,
                byte_start=byte_start,
                byte_end=byte_end,
                disconnect_already=disconnect_already,
            )

    def _dispatch_log_line_serial(
        self,
        uid: str,
        line: str,
        *,
        path: str,
        generation_id: str,
        byte_start: int,
        byte_end: int,
        disconnect_already: bool = False,
    ) -> bool:
        """Parse one logical line and dispatch each supported record once."""
        runtime = self._development_runtime
        if runtime:
            runtime.observe(uid, line, path=path, generation_id=generation_id)
        ts_epoch: Optional[float] = None
        ts_match = _LOG_TS_RE.search(line)
        if ts_match:
            ts_epoch = _parse_log_ts_epoch(ts_match.group(0))

        disconnect_hit = bool(disconnect_already)
        if not disconnect_hit:
            disconnect_hit = self._scan_disconnect_in_text(
                uid,
                line,
                path=path,
                base_offset=byte_start,
                absolute_start=byte_start,
                absolute_end=byte_end,
                generation_id=generation_id,
                timestamp_hint=ts_epoch,
            )

        lower = line.lower()
        if (
            not self._disable_log_based_merchant_detection
            and ts_epoch is not None
            and any(token in lower for token in _merchant_prefilters_for_mode(self._merchant_detection_mode))
        ):
            matches = _iter_merchant_matches(line.rstrip("\r\n"), self._merchant_detection_mode)
            scope_key = self._server_key_for(uid)
            self._scopes.setdefault(scope_key, ServerScope(scope_key)).users.add(uid)
            for match in matches:
                who = str(match.get("merchant_name") or "").title()
                if not who:
                    continue
                event_dt = datetime.fromtimestamp(float(ts_epoch), tz=timezone.utc)
                if uid not in self._first_merchant_scan_done:
                    self._last_merchant_ts_by_scope.setdefault(scope_key, {})[who] = float(ts_epoch)
                    continue
                claimed = self._claim_event_range(
                    generation_id,
                    byte_start,
                    byte_end,
                    f"merchant:{who.lower()}",
                )
                if claimed and not self._scope_dedupe_merchant_ts(scope_key, who, float(ts_epoch), window=10.0):
                    self._emit_merchant(uid, who, event_dt, str(match.get("full_line") or ""))
            self._first_merchant_scan_done.add(uid)

        if ts_epoch is not None and any(token in lower for token in EVENT_ASSET_PREFILTERS):
            scope_key = self._server_key_for(uid)
            for match in iter_event_matches(line.rstrip("\r\n")):
                event_id = match["event_id"]
                if event_id in self._disabled_log_events:
                    continue
                with self._event_claim_lock:
                    timestamps = self._last_event_ts_by_scope.setdefault(scope_key, {})
                    last = timestamps.get(event_id)
                    if uid not in self._first_merchant_scan_done:
                        timestamps[event_id] = max(last or 0.0, float(ts_epoch))
                        continue
                    if last is not None and ts_epoch < last + EVENTS[event_id]["cooldown_seconds"]:
                        continue
                    if not self._claim_event_range(generation_id, byte_start, byte_end, f"event:{event_id}"):
                        continue
                    timestamps[event_id] = float(ts_epoch)
                self._emit_game_event(uid, event_id, datetime.fromtimestamp(ts_epoch, tz=timezone.utc))

        if "[BloxstrapRPC]" in line:
            rpc_entries = _extract_rpc_entries_from_text(
                line,
                timestamp_hint=ts_epoch,
                extract_timestamp=False,
            )
            server_key = self._server_key_for(uid)
            scope = self._scopes.setdefault(server_key, ServerScope(server_key))
            scope.users.add(uid)
            for rpc, event_ts in rpc_entries:
                if event_ts is None:
                    continue
                event_ts = float(event_ts)
                menu_state = _extract_in_menu_from_rpc(rpc)
                if menu_state is not None and not disconnect_hit:
                    previous_menu_state = scope.in_menu_by_uid.get(str(uid))
                    previous_menu_ts = float(scope.last_menu_ts_by_uid.get(str(uid), 0.0) or 0.0)
                    claimed = self._claim_event_range(
                        generation_id,
                        byte_start,
                        byte_end,
                        "rpc:menu",
                    )
                    # Range claims suppress duplicate scope-level work, but
                    # every attached user still needs its own menu state.
                    if claimed and event_ts >= float(getattr(scope, "last_menu_ts", 0.0) or 0.0):
                        scope.in_menu = menu_state
                        scope.last_menu_ts = event_ts
                    scope.in_menu_by_uid[str(uid)] = menu_state
                    scope.last_menu_ts_by_uid[str(uid)] = event_ts
                    self._clear_menu_unknown(uid)
                    if (
                        menu_state is False
                        and previous_menu_state is not False
                        and event_ts >= previous_menu_ts
                        and self._claim_event_range(
                            generation_id, byte_start, byte_end, f"rpc:menu_exit:{uid}"
                        )
                    ):
                        self._emit_event("menu_exit", uid, str(event_ts))

                biome_name = _extract_biome_from_rpc(rpc)
                if not biome_name:
                    continue
                biome = str(biome_name).upper()
                if not self._claim_event_range(
                    generation_id,
                    byte_start,
                    byte_end,
                    f"rpc:biome:{biome}",
                ):
                    continue
                previous = scope.last_biome
                if not previous and uid in self._handoff_prev_biome_for_spare:
                    previous = self._handoff_prev_biome_for_spare.pop(uid, None)
                if previous and biome == previous:
                    continue
                last_post = float(self._last_biome_post_by_scope.get(server_key, 0.0) or 0.0)
                allow_first = last_post == 0.0 and not previous
                if not allow_first and (event_ts - last_post) < self._biome_min_interval:
                    continue
                if previous:
                    self._emit_biome_event(uid, server_key, previous, event_type="end", ts_epoch=event_ts)
                scope.last_biome = biome
                scope.last_biome_ts = event_ts
                self._last_biome_post_by_scope[server_key] = event_ts
                self._event_window_trigger(uid, f"Biome:{biome}", event_ts)
                if biome != "NORMAL":
                    self._emit_biome_event(uid, server_key, biome, event_type="start", ts_epoch=event_ts)
                else:
                    self._log(
                        f"[MultiScope] BIOME START suppressed | biome=NORMAL | "
                        f"user={self._get_username(uid)} | server={server_key}"
                    )

        cur = self._cur.get(uid)
        if cur is not None and ts_epoch is not None:
            cur.last_event_ts = max(float(cur.last_event_ts or 0.0), float(ts_epoch))
        with self._timings.wait_for(self._tail_scope_lock_for(uid), 'reader_scope_lock_wait'):
            self._scope(self._server_key_for(uid)).users.add(uid)
        return disconnect_hit

    # -- Tail one user ---------------------------------------------------------

    def _tail_scope_lock_for(self, uid: str) -> threading.RLock:
        try:
            scope_key = str(self._server_key_for(str(uid)) or f"Unknown #{uid}")
        except Exception:
            scope_key = f"Unknown #{uid}"
        with self._tail_scope_locks_lock:
            return self._tail_scope_locks.setdefault(scope_key, threading.RLock())

    def _reader_stat_add(self, key: str, amount: int = 1) -> None:
        with self._reader_stats_lock:
            self._reader_stats[key] = int(self._reader_stats.get(key, 0) or 0) + int(amount)

    def _tail_one(self, uid: str, *, max_bytes: Optional[int] = None) -> int:
        return self._tail_one_serial(uid, max_bytes=max_bytes)

    def _open_tail_handle(self, path):
        with self._timings.measure('reader_file_open'):
            return open_shared_log(path)

    def _close_tail_handle(self, handle):
        with self._timings.measure('reader_file_close'):
            handle.close()

    def _run_tail_job(self, uid: str, *, max_bytes: int, submitted_at: float) -> int:
        self._timings.record('reader_tail_queue_wait', (time.monotonic()-submitted_at)*1000)
        return self._tail_one(uid, max_bytes=max_bytes)

    def _dispatch_complete_log_block(
        self, uid: str, cur: Cursor, complete: bytes, base_offset: int,
    ) -> Optional[Tuple[bool, int]]:
        """Dispatch candidate lines while preserving byte ranges and timestamp state."""
        if len(complete) > self._max_line_bytes or (
            b"\r" in complete and _STANDALONE_CR_RE.search(complete)
        ):
            return None
        markers = _CORE_LOG_LINE_MARKERS
        runtime = self._development_runtime
        if runtime is not None:
            provider = getattr(runtime, "log_line_markers", None)
            if not callable(provider):
                return None
            try:
                extra = provider()
            except Exception:
                return None
            if not isinstance(extra, tuple) or any(
                not isinstance(marker, bytes) or not marker or not marker.isascii()
                or b"\n" in marker or b"\r" in marker for marker in extra
            ):
                return None
            markers += extra
        try:
            text = complete.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None

        lower = complete.lower()
        spans: Dict[int, int] = {}
        for marker in set(marker.lower() for marker in markers):
            found = lower.find(marker)
            while found >= 0:
                begin = complete.rfind(b"\n", 0, found) + 1
                end = complete.find(b"\n", found) + 1
                spans[begin] = end
                found = lower.find(marker, end)
        disconnect_hit = False
        for begin, end in sorted(spans.items()):
            disconnect_hit = self._dispatch_log_line(
                uid, complete[begin:end].decode("utf-8"), path=cur.path,
                generation_id=cur.generation_id,
                byte_start=base_offset + begin, byte_end=base_offset + end,
                disconnect_already=disconnect_hit,
            )
        if self._cur.get(uid) is cur:
            timestamp = _latest_complete_line_timestamp(text)
            if timestamp is not None:
                cur.last_event_ts = max(float(cur.last_event_ts or 0.0), timestamp)
        return disconnect_hit, complete.count(b"\n")

    def _tail_one_serial(self, uid: str, *, max_bytes: Optional[int] = None) -> int:
        cur = self._cur.get(uid)
        with self._timings.measure('reader_metadata'):
            missing = not cur or not cur.path or not os.path.isfile(cur.path)
        if missing:
            self._log_handles.discard_user(uid)
            self._resolve_current_log(uid, force=True)
            cur = self._cur.get(uid)
            with self._timings.measure('reader_metadata'):
                missing = not cur or not cur.path or not os.path.isfile(cur.path)
            if missing:
                return 0

        disconnect_hit = False
        try:
            start_pos = int(cur.pos or 0)
            with self._timings.measure('reader_metadata'):
                path_stat = os.stat(cur.path)
                size_now = path_stat.st_size
            cur.observed_size = int(size_now)
            if size_now < start_pos:
                self._log_handles.discard_user(uid)
                self._reader_stat_add("truncations")
                # The cursor may be ahead of the index's last metadata sample.
                # Force a revision even if the new size exceeds that old sample.
                self._log_index.invalidate_generation(cur.path)
                self._log_index.mark_dirty(cur.path)
                self._log_index.refresh(force=True)
                self._resolve_current_log(uid, force=True)
                return 0
            if size_now <= start_pos:
                return 0
            limit = self._per_read_cap if max_bytes is None else max(1, int(max_bytes))
            to_read = min(self._per_read_cap, limit, size_now - start_pos)
            with self._timings.measure('reader_file_read'):
                key = (str(uid), cur.generation_id, os.path.normcase(os.path.abspath(cur.path)))
                with self._log_handles.borrow(key, lambda: self._open_tail_handle(cur.path)) as f:
                    with self._timings.measure('reader_metadata'):
                        opened_stat = os.fstat(f.fileno())
                        path_identity = RobloxLogIndex._identity(path_stat)
                        opened_identity = RobloxLogIndex._identity(opened_stat)
                        saved_identity = str(cur.generation_id).rpartition('|')[2].rpartition(':')[0]
                        identity_text = ':'.join(str(part) for part in path_identity)
                        if opened_identity == path_identity and opened_stat.st_size < start_pos:
                            self._log_index.invalidate_generation(cur.path)
                        if (opened_identity != path_identity or opened_stat.st_size < start_pos
                                or ('|' in cur.generation_id and saved_identity != identity_text)):
                            raise _StaleLogHandle()
                    with self._timings.measure('reader_file_seek'):
                        f.seek(start_pos)
                    with self._timings.measure('reader_file_read_call'):
                        raw = f.read(to_read)
            if not raw:
                return 0
            cur.pos = start_pos + len(raw)
            cur.remember_read(raw, start_pos)
        except _StaleLogHandle:
            self._log_handles.discard_user(uid)
            self._log_index.mark_dirty(cur.path)
            self._log_index.refresh(force=True)
            self._resolve_current_log(uid, force=True, refresh_index=False)
            return 0
        except Exception:
            self._reader_stat_add("read_failures")
            return 0

        with self._timings.measure('reader_parse'):
            return self._parse_tail_block(uid, cur, raw, start_pos)

    def _parse_tail_block(self, uid: str, cur: Cursor, raw: bytes, start_pos: int) -> int:
        disconnect_hit = False
        previous_carry = bytes(cur.carry or b"")
        combined = previous_carry + raw
        combined_base = max(0, start_pos - len(previous_carry))
        if cur.dropping_oversized:
            first_nl = combined.find(b"\n")
            if first_nl < 0:
                cur.carry = b""
                self._reader_stat_add("bytes_read", len(raw))
                return len(raw)
            combined = combined[first_nl + 1:]
            combined_base += first_nl + 1
            previous_carry = b""
            cur.dropping_oversized = False

        nl = combined.rfind(b"\n")
        complete = combined[:nl + 1] if nl >= 0 else b""
        tail = combined[nl + 1:] if nl >= 0 else combined
        cur.carry = tail
        if len(tail) > self._max_line_bytes:
            cur.carry = b""
            cur.dropping_oversized = True
            self._reader_stat_add("oversized_lines")

        lines_read = 0
        line_offset = int(combined_base)
        dispatched = self._dispatch_complete_log_block(uid, cur, complete, line_offset)
        disconnect_hit, lines_read = dispatched if dispatched is not None else (False, 0)
        for line_bytes in (() if dispatched is not None else complete.splitlines(keepends=True)):
            line_end = line_offset + len(line_bytes)
            if len(line_bytes) > self._max_line_bytes:
                self._reader_stat_add("oversized_lines")
                line_offset = line_end
                continue
            try:
                line_text = line_bytes.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                line_text = line_bytes.decode("utf-8", errors="replace")
                self._reader_stat_add("decode_errors")
            lines_read += 1
            disconnect_hit = self._dispatch_log_line(
                uid,
                line_text,
                path=cur.path,
                generation_id=cur.generation_id,
                byte_start=line_offset,
                byte_end=line_end,
                disconnect_already=disconnect_hit,
            )
            line_offset = line_end

        # A final record need not end with a newline. Dispatch it once when one
        # of the supported parsers can prove that the record is complete.
        if cur.carry and len(cur.carry) <= self._max_line_bytes:
            try:
                tail_text = cur.carry.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                tail_text = ""
            tail_is_complete = bool(
                R_DISC_REASON.search(tail_text)
                or R_DISC_NOTIFY.search(tail_text)
                or R_DISC_SENDING.search(tail_text)
                or R_DISC_CLIENT.search(tail_text)
                or R_CONN_LOST.search(tail_text)
                or R_CONN_FAILED.search(tail_text)
                or _iter_merchant_matches(tail_text, self._merchant_detection_mode)
                or iter_event_matches(tail_text)
                or _extract_rpc_entries_from_text(tail_text)
                or (self._development_runtime and self._development_runtime.complete_record(tail_text))
            )
            if tail_is_complete:
                tail_start = int(cur.pos) - len(cur.carry)
                tail_end = int(cur.pos)
                lines_read += 1
                disconnect_hit = self._dispatch_log_line(
                    uid,
                    tail_text,
                    path=cur.path,
                    generation_id=cur.generation_id,
                    byte_start=tail_start,
                    byte_end=tail_end,
                    disconnect_already=disconnect_hit,
                )
                cur.carry = b""

        self._reader_stat_add("bytes_read", len(raw))
        self._reader_stat_add("lines_read", lines_read)
        return len(raw)


    def poll_logs(self) -> dict:
        """Advance discovery and tail eligible cursors with bounded concurrency."""
        began = time.monotonic()
        try:
            result = self._poll_logs_cycle()
        finally:
            self._timings.record('reader_cycle', (time.monotonic()-began)*1000)
        result['timings'] = self._timings.snapshot()
        return result

    def _poll_logs_cycle(self) -> dict:
        self._bes_event_holds.tick()
        with self._stats_lock:
            self._flush_found_stats_locked()
        with self._timings.measure('reader_discovery'):
            self._log_index.poll()
            generation_sizes = self._log_index.generation_sizes()
        for cur in tuple(self._cur.values()):
            known_size = generation_sizes.get(cur.generation_id)
            if known_size is not None:
                cur.observed_size = int(known_size)

        now_mono = time.monotonic()
        if now_mono >= self._next_path_resolve_mono:
            self._next_path_resolve_mono = now_mono + 0.25
            with self._timings.measure('reader_resolve'):
                warmstart_jobs = []
                for uid in sorted(self._tracked_uids):
                    self._resolve_current_log(uid, refresh_index=False, _warmstart_jobs=warmstart_jobs)
                self._warmstart_users(warmstart_jobs)

        uids = sorted(
            uid
            for uid in self._tracked_uids
            if uid in self._cur
            and int(self._cur[uid].observed_size) != int(self._cur[uid].pos)
        )
        if not uids:
            with self._reader_stats_lock:
                self._reader_stats["tail_cycles"] += 1
                self._reader_stats["last_cycle_tailed_users"] = 0
                self._reader_stats["backlog_users"] = 0
            return self.reader_diagnostics()
        start = self._tail_rotation % len(uids)
        ordered = uids[start:] + uids[:start]

        remaining = self._global_read_cap
        jobs: list[tuple[str, int]] = []
        for uid in ordered:
            if remaining <= 0:
                break
            cur = self._cur.get(uid)
            if cur is None:
                continue
            delta = max(1, abs(int(cur.observed_size) - int(cur.pos)))
            reserved = min(self._per_read_cap, remaining, delta)
            jobs.append((uid, reserved))
            remaining -= reserved

        if jobs:
            self._tail_rotation = (start + len(jobs)) % len(uids)
            futures = [
                self._tail_executor.submit(self._run_tail_job, uid, max_bytes=max_bytes,
                                           submitted_at=time.monotonic())
                for uid, max_bytes in jobs
            ]
            # Complete the batch before the process handles state-changing
            # commands. This keeps process ownership deterministic while the
            # expensive per-user file reads/parsers run concurrently.
            with self._timings.measure('reader_batch_wait'):
                for future in futures:
                    try:
                        future.result()
                    except Exception:
                        self._reader_stat_add("read_failures")

        backlog_users = sum(
            1
            for uid in self._tracked_uids
            if uid in self._cur
            and int(self._cur[uid].observed_size) != int(self._cur[uid].pos)
        )
        with self._reader_stats_lock:
            self._reader_stats["tail_cycles"] += 1
            self._reader_stats["last_cycle_tailed_users"] = len(jobs)
            self._reader_stats["backlog_users"] = int(backlog_users)
        return self.reader_diagnostics()

    def reader_diagnostics(self) -> dict:
        with self._reader_stats_lock:
            out = dict(self._reader_stats)
        out["index"] = self._log_index.diagnostics_snapshot()
        out["tracked_users"] = len(self._tracked_uids)
        out["attached_users"] = len(self._cur)
        out["tracked_user_ids"] = sorted(self._tracked_uids)
        out["attached_user_ids"] = sorted(self._cur)
        out["tail_workers"] = int(self._tail_workers)
        out['resume'] = dict(getattr(self, '_resume_diagnostics', {}))
        out['handles'] = self._log_handles.diagnostics()
        out["delivery"] = self._send_executor.diagnostics()
        out['timings'] = self._timings.snapshot()
        with self._stats_lock:
            out['statistics'] = dict(dirty=self._stats_dirty, save_failures=self._stats_save_failures,
                                     last_error_type=self._stats_last_error_type,
                                     writer_alive=bool(self._stats_writer and self._stats_writer.is_alive()),
                                     seconds_since_save=max(0.0, time.monotonic()-self._stats_last_saved_mono)
                                     if self._stats_last_saved_mono else None)
        return out

    def diagnostics_snapshot(self) -> dict:
        return self.reader_diagnostics()

    # -- Public loop hooks -----------------------------------------------------

    def tick(self, status_by_uid: Dict[str, dict]) -> None:
        with self._lock:
            # Keep a snapshot for lookback gates (used by warmstart on log switches).
            try:
                import time
                self._status_snapshot = status_by_uid or {}
                self._status_snapshot_ts = float(time.time())
            except Exception:
                self._status_snapshot = status_by_uid or {}
                self._status_snapshot_ts = 0.0

            # Context can arrive after autonomous warm-start. Move the user's
            # seeded state out of its UID-isolated unresolved scope (or a
            # previous server) before the
            # old scope is pruned.
            scope_uids = set(str(uid) for uid in self._cur.keys())
            scope_uids.update(str(uid) for uid in (status_by_uid or {}).keys())
            self._sync_user_scope_memberships(scope_uids)

            # Log I/O is autonomous in poll_logs(); ticks only update state/context.
            import time
            now_t = time.time()

            # Disconnect condition: in-menu remains unknown for too long.
            # Skip users already in the disconnected pool.
            try:
                for uid, st in (status_by_uid or {}).items():
                    uid = str(uid)
                    try:
                        key = self._server_key_for(uid)
                    except Exception:
                        key = f"Unknown #{uid}"

                    if key == "Disconnected":
                        self._log_resolution_suspended_uids.add(uid)
                        self._mark_menu_unknown(uid)
                        self._drop_user_log_tracking(uid)
                        self._menu_none_since_by_uid.pop(uid, None)
                        self._menu_none_timeout_since_by_uid.pop(uid, None)
                        self._menu_none_disconnect_fired_by_uid.discard(uid)
                        self._process_generation_by_uid.pop(uid, None)
                        continue

                    pids = []
                    try:
                        if isinstance(st, dict):
                            pids = st.get("pids") or []
                    except Exception:
                        pids = []

                    # Only apply while the user is actually running.
                    if not pids:
                        # A later PID must establish fresh menu state even when
                        # the server label has not reached Disconnected yet.
                        self._log_resolution_suspended_uids.add(uid)
                        self._mark_menu_unknown(uid)
                        self._menu_none_since_by_uid.pop(uid, None)
                        self._menu_none_timeout_since_by_uid.pop(uid, None)
                        self._menu_none_disconnect_fired_by_uid.discard(uid)
                        self._process_generation_by_uid.pop(uid, None)
                        continue

                    # A live PID is the normal lifecycle signal that permits
                    # autonomous discovery again. Strict-log recovery also
                    # clears this latch when it arrives before the next tick.
                    self._log_resolution_suspended_uids.discard(uid)

                    scope = self._scope(key)
                    scope.users.add(uid)

                    try:
                        process_created_at = float(st.get("process_created_at", 0.0) or 0.0)
                    except Exception:
                        process_created_at = 0.0
                    previous_process = self._process_generation_by_uid.get(uid)
                    if process_created_at > 0.0:
                        if (
                            previous_process is not None
                            and abs(float(previous_process) - process_created_at) > 0.001
                        ):
                            # A menu record is evidence about one process/log
                            # generation, never about the account forever.
                            self._mark_menu_unknown(uid)
                            self._menu_none_since_by_uid.pop(uid, None)
                            self._menu_none_timeout_since_by_uid.pop(uid, None)
                            self._menu_none_disconnect_fired_by_uid.discard(uid)
                        self._process_generation_by_uid[uid] = process_created_at

                    scope = self._scope(key)
                    menu_state = (scope.in_menu_by_uid or {}).get(uid, None)
                    try:
                        menu_ts = float((scope.last_menu_ts_by_uid or {}).get(uid, 0.0) or 0.0)
                    except Exception:
                        menu_ts = 0.0

                    # Snapshot/cold-start state is accepted only when the
                    # attached generation and its record can belong to this
                    # process.  This also protects the first tick, where there
                    # is no prior process token to compare against.
                    state_is_current = menu_state is not None
                    cur = self._cur.get(uid)
                    if state_is_current and not (cur and cur.path):
                        state_is_current = False
                    if state_is_current and process_created_at > 0.0:
                        generation_cutoff = process_created_at - 15.0
                        if (
                            menu_ts < generation_cutoff
                            or float(getattr(cur, "session_started_at", 0.0) or 0.0) < generation_cutoff
                        ):
                            state_is_current = False
                    if not state_is_current and menu_state is not None:
                        self._mark_menu_unknown(uid)
                        scope = self._scope(key)

                    if not state_is_current:
                        # Only start the in_menu-none timeout after we have a strict
                        # per-user log attached (username marker found in logs).
                        has_user_log = False
                        try:
                            cur = self._cur.get(uid)
                            has_user_log = bool(cur and cur.path and os.path.isfile(cur.path))
                            if has_user_log and process_created_at > 0.0:
                                has_user_log = (
                                    float(cur.session_started_at or 0.0)
                                    >= process_created_at - 15.0
                                )
                        except Exception:
                            has_user_log = False

                        if not has_user_log:
                            self._menu_none_since_by_uid.pop(uid, None)
                            self._menu_none_timeout_since_by_uid.pop(uid, None)
                            self._menu_none_disconnect_fired_by_uid.discard(uid)
                        else:
                            since = self._menu_none_since_by_uid.get(uid)
                            if since is None:
                                self._menu_none_since_by_uid[uid] = now_t
                                self._menu_none_timeout_since_by_uid.pop(uid, None)
                            else:
                                try:
                                    initial_ready_at = float(since) + 30.0
                                except Exception:
                                    initial_ready_at = now_t + 30.0

                                if now_t < initial_ready_at:
                                    self._menu_none_timeout_since_by_uid.pop(uid, None)
                                else:
                                    try:
                                        antiafk_ts = float(st.get("antiafk_last_action_at", 0.0) or 0.0)
                                    except Exception:
                                        antiafk_ts = 0.0

                                    if antiafk_ts < initial_ready_at:
                                        self._menu_none_timeout_since_by_uid.pop(uid, None)
                                    else:
                                        timeout_since = self._menu_none_timeout_since_by_uid.get(uid)
                                        if timeout_since is None:
                                            timeout_since = max(float(initial_ready_at), float(antiafk_ts))
                                            self._menu_none_timeout_since_by_uid[uid] = timeout_since

                                        if (
                                            (now_t - float(timeout_since))
                                            >= self._in_menu_none_timeout_seconds
                                            and uid not in self._menu_none_disconnect_fired_by_uid
                                        ):
                                            self._mark_menu_unknown(uid)
                                            self._drop_user_log_tracking(uid)
                                            timeout_value = int(self._in_menu_none_timeout_seconds)
                                            self._emit_event(
                                                "disconnect",
                                                uid,
                                                f"in_menu_none_timeout={timeout_value}",
                                            )
                                            self._menu_none_disconnect_fired_by_uid.add(uid)
                    else:
                        self._menu_none_since_by_uid.pop(uid, None)
                        self._menu_none_timeout_since_by_uid.pop(uid, None)
                        self._menu_none_disconnect_fired_by_uid.discard(uid)
            except Exception:
                pass

            # prune quiet, empty scopes (unchanged)
            now_t = time.time()
            for key, scope in list(self._scopes.items()):
                scope.users = {u for u in scope.users if self._server_key_for(u) == key}
                try:
                    scope.in_menu_by_uid = {str(u): v for u, v in (scope.in_menu_by_uid or {}).items() if str(u) in scope.users}
                    scope.last_menu_ts_by_uid = {str(u): float(v or 0.0) for u, v in (scope.last_menu_ts_by_uid or {}).items() if str(u) in scope.users}
                except Exception:
                    pass
                quiet = (now_t - max(scope.last_biome_ts, scope.last_merchant_ts, 0)) > 600
                if not scope.users and quiet:
                    self._scopes.pop(key, None)
            self._prune_scope_caches()

    def export_state(self) -> dict:
        """
        Export a JSON-serializable snapshot of MultiScope runtime state.
        Used by GUI Pause/Resume so in-menu + last biome/merchant state isn't reset.
        """
        out: dict = {"version": 2, "ts": time.time()}
        with self._lock:
            try:
                known_uids = set(self._cur.keys())
            except Exception:
                known_uids = set()

            scopes: dict = {}
            for key, s in (self._scopes or {}).items():
                try:
                    k = str(key)
                except Exception:
                    continue

                try:
                    users = [str(u) for u in (s.users or set()) if not known_uids or str(u) in known_uids]
                except Exception:
                    users = []

                try:
                    scopes[k] = {
                        "key": k,
                        "users": users,
                        "last_biome": (str(s.last_biome) if s.last_biome else ""),
                        "last_biome_ts": float(getattr(s, "last_biome_ts", 0.0) or 0.0),
                        "last_merchant": (str(s.last_merchant) if s.last_merchant else ""),
                        "last_merchant_ts": float(getattr(s, "last_merchant_ts", 0.0) or 0.0),
                        "in_menu": (None if getattr(s, "in_menu", None) is None else bool(getattr(s, "in_menu", None))),
                        "last_menu_ts": float(getattr(s, "last_menu_ts", 0.0) or 0.0),
                        "in_menu_by_uid": {
                            str(u): (
                                None
                                if (getattr(s, "in_menu_by_uid", {}) or {}).get(str(u), None) is None
                                else bool((getattr(s, "in_menu_by_uid", {}) or {}).get(str(u), None))
                            )
                            for u in users
                            if str(u) in (getattr(s, "in_menu_by_uid", {}) or {})
                        },
                        "last_menu_ts_by_uid": {
                            str(u): float((getattr(s, "last_menu_ts_by_uid", {}) or {}).get(str(u), 0.0) or 0.0)
                            for u in users
                            if str(u) in (getattr(s, "last_menu_ts_by_uid", {}) or {})
                        },
                        "events": int(getattr(s, "events", 0) or 0),
                    }
                except Exception:
                    continue

            cursors: dict = {}
            for uid, cur in (self._cur or {}).items():
                try:
                    u = str(uid)
                except Exception:
                    continue
                if known_uids and u not in known_uids:
                    continue
                try:
                    cursor_state = {
                        "path": (str(cur.path) if getattr(cur, "path", None) else None),
                        "username": str(self._get_username(u) or ''),
                        "pos": int(getattr(cur, "pos", 0) or 0),
                        "carry_b64": base64.b64encode(bytes(getattr(cur, "carry", b"") or b"")).decode("ascii"),
                        "generation_id": str(getattr(cur, "generation_id", "") or ""),
                        "session_started_at": float(getattr(cur, "session_started_at", 0.0) or 0.0),
                        "last_event_ts": float(getattr(cur, "last_event_ts", 0.0) or 0.0),
                        "dropping_oversized": bool(getattr(cur, "dropping_oversized", False)),
                        "size_at_snapshot": max(int(cur.pos), int(cur.observed_size)),
                    }
                    if cur.anchor_pos == cur.pos and cur.anchor_tail:
                        cursor_state['anchor_size'] = len(cur.anchor_tail)
                        cursor_state['anchor_sha256'] = hashlib.sha256(cur.anchor_tail).hexdigest()
                    cursors[u] = cursor_state
                except Exception:
                    continue

            out["scopes"] = scopes
            out["cursors"] = cursors

            try:
                out["handoffs"] = {str(k): str(v) for k, v in (self._handoffs or {}).items()}
            except Exception:
                out["handoffs"] = {}
            try:
                out["handoff_prev_biome_for_spare"] = {
                    str(k): str(v) for k, v in (self._handoff_prev_biome_for_spare or {}).items()
                }
            except Exception:
                out["handoff_prev_biome_for_spare"] = {}

            # Best-effort dedupe/throttle caches (safe to omit if they fail)
            try:
                out["last_biome_post_by_scope"] = {
                    str(k): float(v) for k, v in (self._last_biome_post_by_scope or {}).items()
                }
            except Exception:
                out["last_biome_post_by_scope"] = {}
            try:
                out["last_merchant_ts_by_scope"] = {
                    str(scope): {str(m): float(ts) for m, ts in (mm or {}).items()}
                    for scope, mm in (self._last_merchant_ts_by_scope or {}).items()
                }
            except Exception:
                out["last_merchant_ts_by_scope"] = {}
            try:
                out["last_event_ts_by_scope"] = {
                    str(scope): {str(event_id): float(ts) for event_id, ts in timestamps.items()}
                    for scope, timestamps in self._last_event_ts_by_scope.items()
                }
                out["first_merchant_scan_done"] = [
                    str(u)
                    for u in (self._first_merchant_scan_done or set())
                    if not known_uids or str(u) in known_uids
                ]
            except Exception:
                out["first_merchant_scan_done"] = []
            try:
                out["last_disconnect_sig_by_uid"] = {
                    str(uid): [str(sig[0]), int(sig[1])]
                    for uid, sig in (self._last_disconnect_sig_by_uid or {}).items()
                    if not known_uids or str(uid) in known_uids
                }
            except Exception:
                out["last_disconnect_sig_by_uid"] = {}
            out["retired_generations_by_uid"] = {
                str(uid): sorted(str(g) for g in generations)
                for uid, generations in self._retired_generations_by_uid.items()
            }
            out["ever_attached_uids"] = sorted(self._ever_attached_uids)

        return out

    def import_state(self, state: dict, *, _validated_cursors: Optional[Dict[str, LogMatch]] = None) -> bool:
        """
        Restore a previously-exported runtime snapshot.
        Returns True if anything was applied.
        """
        if not isinstance(state, dict) or not state:
            return False
        try:
            ver = int(state.get("version", 0) or 0)
        except Exception:
            ver = 0
        if ver not in {1, 2}:
            return False

        # Handles are process-local and must never survive a cursor import.
        for uid in self._cur:
            self._log_handles.discard_user(uid)

        applied = False
        with self._lock:
            try:
                known_uids = set(self._tracked_uids)
            except Exception:
                known_uids = set()

            # -- Scopes -------------------------------------------------------
            scopes_in = state.get("scopes") or {}
            if isinstance(scopes_in, dict) and scopes_in:
                for key, raw in scopes_in.items():
                    if not isinstance(raw, dict):
                        continue
                    k = str(key)
                    scope = self._scopes.get(k) or ServerScope(k)
                    try:
                        users_raw = raw.get("users") or []
                        if isinstance(users_raw, (list, tuple, set)):
                            scope.users = {str(u) for u in users_raw if not known_uids or str(u) in known_uids}
                    except Exception:
                        pass
                    try:
                        b = str(raw.get("last_biome") or "").strip().upper()
                        scope.last_biome = b or None
                    except Exception:
                        pass
                    try:
                        scope.last_biome_ts = float(raw.get("last_biome_ts", scope.last_biome_ts) or 0.0)
                    except Exception:
                        pass
                    try:
                        m = str(raw.get("last_merchant") or "").strip().title()
                        scope.last_merchant = m or None
                    except Exception:
                        pass
                    try:
                        scope.last_merchant_ts = float(raw.get("last_merchant_ts", scope.last_merchant_ts) or 0.0)
                    except Exception:
                        pass
                    try:
                        val = raw.get("in_menu", None)
                        scope.in_menu = None if val is None else bool(val)
                    except Exception:
                        pass
                    try:
                        scope.last_menu_ts = float(raw.get("last_menu_ts", scope.last_menu_ts) or 0.0)
                    except Exception:
                        pass
                    try:
                        menu_map = raw.get("in_menu_by_uid") or {}
                        if isinstance(menu_map, dict):
                            out = {}
                            for map_uid, map_val in menu_map.items():
                                uid_s = str(map_uid)
                                if scope.users and uid_s not in scope.users:
                                    continue
                                out[uid_s] = None if map_val is None else bool(map_val)
                            scope.in_menu_by_uid = out
                    except Exception:
                        pass
                    try:
                        ts_map = raw.get("last_menu_ts_by_uid") or {}
                        if isinstance(ts_map, dict):
                            out_ts = {}
                            for map_uid, map_ts in ts_map.items():
                                uid_s = str(map_uid)
                                if scope.users and uid_s not in scope.users:
                                    continue
                                try:
                                    out_ts[uid_s] = float(map_ts or 0.0)
                                except Exception:
                                    out_ts[uid_s] = 0.0
                            scope.last_menu_ts_by_uid = out_ts
                    except Exception:
                        pass
                    try:
                        scope.events = int(raw.get("events", scope.events) or 0)
                    except Exception:
                        pass
                    self._scopes[k] = scope
                    applied = True

            # -- Cursors: v1 text offsets are unsafe and intentionally ignored. --
            cursors_in = state.get("cursors") or {}
            if ver == 2 and isinstance(cursors_in, dict) and cursors_in:
                import os
                for uid, raw in cursors_in.items():
                    u = str(uid)
                    if known_uids and u not in known_uids:
                        continue
                    if not isinstance(raw, dict):
                        continue
                    cur = self._cur.get(u)
                    if not cur:
                        continue
                    saved_generation = str(raw.get("generation_id") or "")
                    current_generation = str(getattr(cur, "generation_id", "") or "")
                    try:
                        snap_path = raw.get("path")
                        cur_path = getattr(cur, "path", None)
                        if snap_path and cur_path:
                            sp = os.path.normcase(os.path.abspath(str(snap_path)))
                            cp = os.path.normcase(os.path.abspath(str(cur_path)))
                            same_path = sp == cp
                        elif snap_path or cur_path:
                            same_path = False
                        else:
                            same_path = True
                    except Exception:
                        continue

                    try:
                        validated_match = (_validated_cursors or {}).get(u)
                        if validated_match is not None:
                            size_now = int(validated_match.size)
                        else:
                            stat_now = os.stat(cur.path) if cur.path else None
                            size_now = int(stat_now.st_size) if stat_now is not None else 0
                            if stat_now is None:
                                continue
                        saved_pos = max(0, int(raw.get("pos", getattr(cur, "pos", 0)) or 0))
                        saved_size = int(raw.get("size_at_snapshot", raw.get("pos", 0)) or 0)
                    except Exception:
                        continue

                    saved_identity = _generation_identity_without_revision(saved_generation)
                    current_identity = _generation_identity_without_revision(current_generation)
                    exact_generation = bool(
                        saved_generation
                        and current_generation
                        and saved_generation == current_generation
                    )
                    stable_identity = bool(
                        saved_identity
                        and current_identity
                        and saved_identity == current_identity
                    )

                    # Generation revisions are local to an index instance, so a
                    # restarted child can label the same physical log ":0" even
                    # when the paused snapshot called it ":1". Validate the
                    # bytes immediately before the cursor before deciding that a
                    # mismatch means rotation; otherwise resume can replay every
                    # historical merchant record from byte zero.
                    anchor_size = 0
                    anchor_sha256 = ""
                    anchor_matches = False
                    anchor_bytes = b''
                    try:
                        anchor_size = max(0, int(raw.get("anchor_size", 0) or 0))
                        anchor_sha256 = str(raw.get("anchor_sha256") or "").strip().lower()
                        if (
                            same_path
                            and anchor_size > 0
                            and anchor_size <= _CURSOR_ANCHOR_BYTES
                            and saved_pos >= anchor_size
                            and size_now >= saved_pos
                            and anchor_sha256
                        ):
                            if validated_match is not None:
                                anchor_bytes = validated_match.resume_anchor
                            else:
                                with open(cur.path, 'rb') as handle:
                                    handle.seek(saved_pos-anchor_size)
                                    anchor_bytes = handle.read(anchor_size)
                            actual_size = len(anchor_bytes)
                            actual_sha256 = hashlib.sha256(anchor_bytes).hexdigest()
                            anchor_matches = (
                                actual_size == anchor_size
                                and actual_sha256.lower() == anchor_sha256
                            )
                    except Exception:
                        anchor_matches = False

                    has_anchor = bool(anchor_size and anchor_sha256)
                    if has_anchor:
                        content_continues = bool(
                            same_path and size_now >= saved_pos and anchor_matches
                        )
                    else:
                        # Older version-2 snapshots have no anchor. Preserve
                        # their safe same-generation/revision-only resume path.
                        content_continues = bool(
                            same_path
                            and size_now >= saved_pos
                            and (exact_generation or stable_identity)
                        )

                    truncated = bool(
                        same_path and (size_now < saved_pos or size_now < saved_size)
                    )
                    identity_changed = bool(
                        saved_identity
                        and current_identity
                        and saved_identity != current_identity
                    )

                    if content_continues:
                        cur.pos = saved_pos
                        cur.anchor_tail = anchor_bytes
                        cur.anchor_pos = saved_pos
                    elif truncated or not same_path or identity_changed:
                        # A genuinely new generation is intentionally replayed
                        # from its beginning so events written while paused (and
                        # before username discovery) are not lost.
                        cur.pos = 0
                        cur.carry = b""
                        cur.dropping_oversized = False
                        cur.anchor_tail = b''
                    else:
                        # Ambiguous same-path metadata/content drift must fail
                        # quiet. Replaying an old file is worse than omitting an
                        # unverifiable paused interval, especially for merchants.
                        cur.pos = size_now
                        cur.carry = b""
                        cur.dropping_oversized = False
                        cur.anchor_tail = b''
                    cur.observed_size = size_now

                    try:
                        if content_continues:
                            carry = base64.b64decode(str(raw.get("carry_b64") or ""), validate=True)
                            cur.carry = carry if len(carry) <= self._max_line_bytes else b""
                    except Exception:
                        cur.carry = b""
                    try:
                        cur.last_event_ts = float(raw.get("last_event_ts", 0.0) or 0.0)
                        cur.dropping_oversized = bool(raw.get("dropping_oversized", False))
                    except Exception:
                        pass
                    applied = True

            # -- Handoffs -----------------------------------------------------
            try:
                h = state.get("handoffs") or {}
                if isinstance(h, dict):
                    self._handoffs = {
                        str(k): str(v)
                        for k, v in h.items()
                        if not known_uids or (str(k) in known_uids and str(v) in known_uids)
                    }
                    applied = True
            except Exception:
                pass
            try:
                hb = state.get("handoff_prev_biome_for_spare") or {}
                if isinstance(hb, dict):
                    self._handoff_prev_biome_for_spare = {
                        str(k): str(v) for k, v in hb.items() if not known_uids or str(k) in known_uids
                    }
                    applied = True
            except Exception:
                pass

            # -- Dedupe/throttle caches --------------------------------------
            try:
                lbp = state.get("last_biome_post_by_scope")
                if isinstance(lbp, dict):
                    self._last_biome_post_by_scope = {str(k): float(v) for k, v in lbp.items()}
                    applied = True
            except Exception:
                pass
            try:
                lmt = state.get("last_merchant_ts_by_scope")
                if isinstance(lmt, dict):
                    merged: dict = {}
                    for scope, mm in lmt.items():
                        if not isinstance(mm, dict):
                            continue
                        merged[str(scope)] = {str(m): float(ts) for m, ts in mm.items()}
                    self._last_merchant_ts_by_scope = merged
                    applied = True
            except Exception:
                pass
            try:
                event_timestamps = state.get("last_event_ts_by_scope")
                if isinstance(event_timestamps, dict):
                    self._last_event_ts_by_scope = {
                        str(scope): {str(event_id): float(ts) for event_id, ts in timestamps.items()}
                        for scope, timestamps in event_timestamps.items() if isinstance(timestamps, dict)
                    }
                fms = state.get("first_merchant_scan_done")
                if isinstance(fms, (list, tuple, set)):
                    self._first_merchant_scan_done = {
                        str(u) for u in fms if not known_uids or str(u) in known_uids
                    }
                    applied = True
            except Exception:
                pass
            try:
                lds = state.get("last_disconnect_sig_by_uid") or {}
                if isinstance(lds, dict):
                    out = {}
                    for uid, sig in lds.items():
                        u = str(uid)
                        if known_uids and u not in known_uids:
                            continue
                        if isinstance(sig, (list, tuple)) and len(sig) == 2:
                            out[u] = (str(sig[0]), int(sig[1]))
                    self._last_disconnect_sig_by_uid = out
                    applied = True
            except Exception:
                pass
            if ver == 2:
                try:
                    retired = state.get("retired_generations_by_uid") or {}
                    if isinstance(retired, dict):
                        self._retired_generations_by_uid = {
                            str(uid): set(sorted(str(g) for g in (generations or []) if str(g))[-8:])
                            for uid, generations in retired.items()
                            if isinstance(generations, (list, tuple, set)) and str(uid) in known_uids
                        }
                    ever = state.get("ever_attached_uids") or []
                    if isinstance(ever, (list, tuple, set)):
                        self._ever_attached_uids.update(str(uid) for uid in ever if str(uid) in known_uids)
                    applied = True
                except Exception:
                    pass

        return applied

    def snapshot(self) -> List[dict]:
        out: List[dict] = []
        now_t = time.time()
        for key, s in sorted(self._scopes.items(), key=lambda kv: kv[0]):
            server_label = self._display_server_label(key)
            users = sorted(list(s.users))
            in_menu_by_uid = {}
            last_menu_ts_by_uid = {}
            try:
                for uid in users:
                    uid_s = str(uid)
                    if uid_s in (s.in_menu_by_uid or {}):
                        val = (s.in_menu_by_uid or {}).get(uid_s, None)
                        in_menu_by_uid[uid_s] = None if val is None else bool(val)
                    if uid_s in (s.last_menu_ts_by_uid or {}):
                        last_menu_ts_by_uid[uid_s] = float((s.last_menu_ts_by_uid or {}).get(uid_s, 0.0) or 0.0)
            except Exception:
                in_menu_by_uid = {}
                last_menu_ts_by_uid = {}
            out.append({
                "server": server_label,
                "server_key": key,
                "users": users,
                "in_menu": s.in_menu,
                "last_menu_ts": float(getattr(s, "last_menu_ts", 0.0) or 0.0),
                "in_menu_by_uid": in_menu_by_uid,
                "last_menu_ts_by_uid": last_menu_ts_by_uid,
                "last_biome": s.last_biome or "",
                "biome_age": int(now_t - s.last_biome_ts) if s.last_biome_ts else None,
                "last_merchant": s.last_merchant or "",
                "merchant_age": int(now_t - s.last_merchant_ts) if s.last_merchant_ts else None,
                "events": s.events,
            })
        return out
    
    def _throttled_log(self, key: str, msg: str, every: float = 10.0) -> None:
        import time
        if not hasattr(self, "_last_log_by_key"):
            self._last_log_by_key = {}
        now = time.time()
        last = self._last_log_by_key.get(key, 0.0)
        if (now - last) >= every:
            self._last_log_by_key[key] = now
            self._log(msg)

    def _should_disconnect_lookback(self, uid: str) -> bool:
        """
        Guard for disconnect lookback scans:
        - Avoid triggering restarts for idle users when MultiScope starts.
        - Allow for users that are active OR recently active (PID died but log flushed a disconnect).
        """
        try:
            key = self._server_key_for(uid)
            if key == "Disconnected":
                return False
        except Exception:
            pass

        try:
            st = (self._status_snapshot or {}).get(uid)
        except Exception:
            st = None
        if not isinstance(st, dict):
            return False

        try:
            pids = st.get("pids") or []
        except Exception:
            pids = []
        if pids:
            return True

        try:
            last_active = float(st.get("last_active", 0) or 0)
        except Exception:
            last_active = 0.0

        try:
            now_t = float(getattr(self, "_status_snapshot_ts", 0.0) or 0.0) or time.time()
        except Exception:
            now_t = time.time()

        # If the user was active recently, still allow the lookback (disconnect may have been written
        # before we switched to the newest log file, or after the PID already died).
        return bool(last_active and (now_t - last_active) <= 180.0)

    def _process_created_at_for_disconnect(self, uid: str) -> Optional[float]:
        """Return the newest live process creation time supplied by the manager."""
        try:
            st = (self._status_snapshot or {}).get(str(uid))
        except Exception:
            st = None
        if not isinstance(st, dict):
            return None

        try:
            created_at = float(st.get("process_created_at", 0.0) or 0.0)
        except Exception:
            created_at = 0.0
        return created_at if created_at > 0.0 else None
    
    def _scope_dedupe_merchant_ts(self, scope_key: str, merchant: str, ts_epoch: float, window: float = 2.0) -> bool:
        """
        Return True for an already-covered or out-of-order merchant event.
        Otherwise advance the scope watermark and return False.
        """
        with self._event_claim_lock:
            d = self._last_merchant_ts_by_scope.setdefault(scope_key, {})
            last = d.get(merchant)
            # Never move this watermark backward. A restored cursor or a second
            # account on the same server can expose an older log range after a newer
            # merchant was already observed; accepting it would replay the entire
            # historical merchant sequence.
            if last is not None and ts_epoch <= (float(last) + max(0.0, float(window))):
                return True
            d[merchant] = ts_epoch
            return False
    
    # in multiscope.py (inside class MultiScopeEngine)
    def shutdown(self):
        try:
            self._log_index.shutdown()
        except Exception:
            pass
        tail = getattr(self, "_tail_executor", None)
        try:
            if tail:
                tail.shutdown(wait=True, cancel_futures=True)
        except Exception:
            pass
        handles = getattr(self, '_log_handles', None)
        if handles is not None:
            handles.close()
        snd = getattr(self, "_send_executor", None)
        try:
            if snd:
                snd.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        if self._development_runtime:
            self._development_runtime.shutdown()
        self._bes_event_holds.shutdown()
        try:
            with self._stats_lock:
                if not self._stats_stop.is_set():
                    self._prune_found_events_locked(now_ts=time.time())
                    self._save_found_stats_locked()
                self._stats_stop.set()
                self._stats_wake.set()
            if self._stats_writer is not None:
                self._stats_writer.join(timeout=3.0)
                if self._stats_writer.is_alive():
                    self._log("[MultiScope] Statistics writer still busy at shutdown; final save unconfirmed.")
        except Exception:
            pass


_READER_DEBUG = str(os.environ.get("JARAM_LOG_READER_DEBUG", "")).strip().lower() in {
    "1", "true", "yes", "on",
}
_READER_LOGGER = logging.getLogger("jaram.log_reader.process")


def _multiscope_worker_main(cmd_q: mp.Queue, out_q: mp.Queue) -> None:
    usernames_by_uid: Dict[str, str] = {}
    cookies_by_uid: Dict[str, str] = {}
    server_label_by_uid: Dict[str, str] = {}
    ps_link_by_uid: Dict[str, str] = {}
    owner_by_uid: Dict[str, str] = {}

    engine = None
    last_reader_health = ""
    next_reader_diagnostics_at = 0.0
    last_snapshot_signature = None
    last_statistics_signature = None
    pending_update_users: Optional[dict] = None
    tracked_user_ids: set[str] = set()
    pending_configure_webhooks: Optional[dict] = None
    pending_development_config: dict = {}
    pending_bes_event_holds: dict = {}
    service_waiters: dict = {}
    service_lock = threading.Lock()
    pending_record_ocr_merchants: List[tuple[str, str]] = []
    pending_record_ocr_events: List[tuple[str, str, float]] = []

    def _send(msg: dict) -> bool:
        try:
            out_q.put(msg)
            return True
        except Exception:
            return False

    def _service_notify(payload):
        return _send({"type": "service_request", "id": uuid.uuid4().hex,
                      "payload": payload, "notify_only": True})

    def _log(msg: object) -> None:
        try:
            _send({"type": "log", "message": str(msg)})
        except Exception:
            pass

    def _member_lookup(guild_id, user_id):
        request_id = uuid.uuid4().hex
        event = threading.Event()
        result = {}
        with service_lock:
            service_waiters[request_id] = (event, result)
        try:
            _send({"type": "service_request", "id": request_id,
                   "payload": {"method": "discord_member", "guild_id": guild_id, "user_id": user_id}})
            if not event.wait(10):
                return {"ok": False, "message": "Discord service unavailable."}
            return result
        finally:
            with service_lock:
                service_waiters.pop(request_id, None)

    try:
        from multiscope import MultiScopeEngine
    except Exception as e:
        _send({"type": "error", "message": f"Failed to import multiscope engine: {e!r}"})
        return

    def _get_username(uid: str) -> str:
        try:
            return str(usernames_by_uid.get(str(uid), "") or "")
        except Exception:
            return ""

    def _get_cookie(uid: str) -> str:
        try:
            return str(cookies_by_uid.get(str(uid), "") or "")
        except Exception:
            return ""

    def _get_server_label(uid: str) -> str:
        try:
            return str(server_label_by_uid.get(str(uid), "") or "")
        except Exception:
            return ""

    def _get_ps_link(uid: str) -> str:
        try:
            return str(ps_link_by_uid.get(str(uid), "") or "")
        except Exception:
            return ""

    def _get_owner(uid: str) -> str:
        try:
            return str(owner_by_uid.get(str(uid), "") or "")
        except Exception:
            return ""

    def _update_users(cmd: dict, *, refresh_user_ids=()) -> None:
        nonlocal tracked_user_ids
        user_ids = [str(uid) for uid in (cmd.get("user_ids") or [])]
        user_ids_set = set(user_ids)
        refresh = set(refresh_user_ids)
        incoming_usernames = cmd.get("usernames")
        if isinstance(incoming_usernames, dict):
            normalized = {
                str(uid): str(name or "") for uid, name in incoming_usernames.items()
                if str(uid) in user_ids_set
            }
            refresh.update(
                uid for uid, name in normalized.items()
                if usernames_by_uid.get(uid) != name
            )
            usernames_by_uid.clear()
            usernames_by_uid.update(normalized)
        incoming_cookies = cmd.get("cookies")
        if isinstance(incoming_cookies, dict):
            cookies_by_uid.clear()
            cookies_by_uid.update({
                str(uid): str(cookie or "") for uid, cookie in incoming_cookies.items()
                if str(uid) in user_ids_set
            })
        for mapping in (usernames_by_uid, cookies_by_uid, server_label_by_uid,
                        ps_link_by_uid, owner_by_uid):
            for uid in list(mapping):
                if uid not in user_ids_set:
                    mapping.pop(uid, None)
        resume_state = cmd.get('resume_state')
        if isinstance(resume_state, dict) and resume_state:
            engine.update_users(user_ids, refresh_user_ids=refresh, resume_state=resume_state)
        else:
            engine.update_users(user_ids, refresh_user_ids=refresh)
        tracked_user_ids = user_ids_set

    def _snapshot_signature(rows: List[dict]) -> tuple:
        signature = []
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            menu_by_uid = row.get("in_menu_by_uid") or {}
            menu_ts_by_uid = row.get("last_menu_ts_by_uid") or {}
            signature.append(
                (
                    str(row.get("server_key") or row.get("server") or ""),
                    tuple(str(uid) for uid in (row.get("users") or [])),
                    row.get("in_menu"),
                    float(row.get("last_menu_ts", 0.0) or 0.0),
                    tuple(sorted((str(uid), value) for uid, value in menu_by_uid.items())),
                    tuple(sorted((str(uid), float(value or 0.0)) for uid, value in menu_ts_by_uid.items())),
                    str(row.get("last_biome") or row.get("biome") or ""),
                    str(row.get("last_merchant") or row.get("merchant") or ""),
                    int(row.get("events", 0) or 0),
                )
            )
        return tuple(signature)

    def _publish_snapshot(*, force: bool = False) -> List[dict]:
        nonlocal last_snapshot_signature
        if engine is None:
            return []
        rows = engine.snapshot()
        signature = _snapshot_signature(rows)
        if force or signature != last_snapshot_signature:
            last_snapshot_signature = signature
            _send({"type": "snapshot", "rows": rows})
        return rows

    def _publish_found_statistics(*, force: bool = False) -> None:
        nonlocal last_statistics_signature
        get_totals = getattr(engine, "get_found_stats_snapshot", None)
        if not callable(get_totals):
            return
        totals = get_totals()
        if not isinstance(totals, dict):
            return
        signature = (
            tuple(sorted((totals.get("biomes_total") or {}).items())),
            tuple(sorted((totals.get("merchants_total") or {}).items())),
        )
        if force or signature != last_statistics_signature:
            if _send({"type": "found_statistics", "snapshot": totals}):
                last_statistics_signature = signature

    def _poll_engine() -> bool:
        nonlocal last_reader_health, next_reader_diagnostics_at
        if engine is None or reader_paused:
            return False
        try:
            diagnostics = engine.poll_logs()
            _publish_found_statistics()
            events = engine.drain_events()
            if events:
                _send({"type": "events", "events": events})
            health = str(((diagnostics or {}).get("index") or {}).get("health") or "")
            now = time.monotonic()
            if health and (health != last_reader_health or now >= next_reader_diagnostics_at):
                last_reader_health = health
                next_reader_diagnostics_at = now + 5.0
                _send({"type": "reader_health", "health": health, "diagnostics": diagnostics})
                if _READER_DEBUG:
                    _READER_LOGGER.debug("reader health=%s diagnostics=%r", health, diagnostics)
            _publish_snapshot()
            return bool(int((diagnostics or {}).get("backlog_users", 0) or 0))
        except Exception as exc:
            if _READER_DEBUG:
                _READER_LOGGER.debug("autonomous log poll failed", exc_info=exc)
            return False

    reader_paused = False
    poll_due = True
    commands_since_poll = 0
    messages_since_poll = 0
    command_wait = 0.1
    next_queue_error_at = 0.0
    while True:
        if poll_due:
            backlog_pending = _poll_engine()
            command_wait = 0.01 if backlog_pending else 0.1
            commands_since_poll = 0
            messages_since_poll = 0
            poll_due = False
        try:
            # Give queued commands an actual batch, even when scheduling or
            # processing one command takes longer than the reader's 10ms gap.
            # A deadline alone could spend that gap on a single expired RPC and
            # repeatedly return to expensive reads before reaching account updates.
            cmd = cmd_q.get(timeout=command_wait if messages_since_poll == 0 else 0)
        except queue.Empty:
            poll_due = True
            continue
        except Exception as exc:
            now = time.monotonic()
            if now >= next_queue_error_at:
                next_queue_error_at = now + 30.0
                _send({"type": "error", "command_type": "command_queue",
                       "message": f"Could not read worker command: {type(exc).__name__}"})
            poll_due = True
            continue

        messages_since_poll += 1
        poll_due = messages_since_poll >= 256

        if not isinstance(cmd, dict):
            continue

        ctype = cmd.get("type")
        # A pause snapshot is the final reader state, rather than a point from
        # which more notifications can escape before the GUI shuts us down.
        if reader_paused and ctype not in {'rpc', 'shutdown', 'service_reply'}:
            continue
        try:
            if ctype == "rpc":
                deadline = cmd.get("deadline_mono")
                if deadline is not None and time.monotonic() >= float(deadline):
                    # Discarding expired work does not consume an engine-command
                    # slot. Bound raw messages as well so reads still advance.
                    continue
            commands_since_poll += 1
            poll_due = poll_due or commands_since_poll >= 32
            if ctype == "init":
                stats_path = cmd.get("stats_path")
                usernames_by_uid = {
                    str(k): str(v or "") for k, v in (cmd.get("usernames") or {}).items()
                }
                cookies_by_uid = {
                    str(k): str(v or "") for k, v in (cmd.get("cookies") or {}).items()
                }
                server_label_by_uid.clear()
                ps_link_by_uid.clear()
                owner_by_uid.clear()

                engine = MultiScopeEngine(
                    get_username=_get_username,
                    get_server_label=_get_server_label,
                    get_ps_link_for_user=_get_ps_link,
                    get_server_owner_for_user=_get_owner,
                    get_cookie_for_user=_get_cookie,
                    stats_path=str(stats_path) if stats_path else None,
                    log_fn=_log,
                    member_lookup=_member_lookup,
                    service_notify=_service_notify,
                )
                engine.configure_development(pending_development_config)
                engine.configure_bes_event_holds(pending_bes_event_holds)
                _publish_found_statistics(force=True)
                _send({"type": "ready"})

                # Apply any commands that arrived before init completed.
                try:
                    if pending_configure_webhooks:
                        engine.configure_webhooks(
                            biome_webhooks=pending_configure_webhooks.get("biome_webhooks") or [],
                            event_webhooks=pending_configure_webhooks.get("event_webhooks") or [],
                            disabled_log_events=pending_configure_webhooks.get("disabled_log_events") or [],
                            merchant_hook=str(pending_configure_webhooks.get("merchant_hook") or ""),
                            enable_jester=bool(pending_configure_webhooks.get("enable_jester", True)),
                            enable_mari=bool(pending_configure_webhooks.get("enable_mari", True)),
                            enable_rin=bool(pending_configure_webhooks.get("enable_rin", True)),
                            jester_ping=str(pending_configure_webhooks.get("jester_ping") or ""),
                            mari_ping=str(pending_configure_webhooks.get("mari_ping") or ""),
                            rin_ping=str(pending_configure_webhooks.get("rin_ping") or ""),
                            merchant_detection_mode=str(
                                pending_configure_webhooks.get("merchant_detection_mode") or "asset_id"
                            ),
                            disable_log_based_merchant_detection=bool(
                                pending_configure_webhooks.get("disable_log_based_merchant_detection", False)
                            ),
                            merchant_rate_limit=float(pending_configure_webhooks.get("merchant_rate_limit", 15.0) or 15.0),
                            biome_min_interval=float(pending_configure_webhooks.get("biome_min_interval", 2.0) or 2.0),
                            biome_modes=pending_configure_webhooks.get("biome_modes"),
                            skip_webhook_unknown_context=bool(
                                pending_configure_webhooks.get("skip_webhook_unknown_context", False)
                            ),
                            in_menu_none_timeout_seconds=float(
                                pending_configure_webhooks.get("in_menu_none_timeout_seconds", 120.0)
                                or 120.0
                            ),
                        )
                except Exception:
                    pass

                try:
                    if pending_update_users is not None:
                        _update_users(pending_update_users)
                        pending_update_users = None
                        _publish_snapshot(force=True)
                except Exception:
                    pass
                try:
                    if pending_record_ocr_merchants:
                        for uid, merchant in pending_record_ocr_merchants:
                            engine.record_ocr_merchant(str(uid or ""), str(merchant or ""))
                        pending_record_ocr_merchants.clear()
                    if pending_record_ocr_events:
                        for uid, event_id, event_ts in pending_record_ocr_events:
                            engine.record_ocr_event(uid, event_id, event_ts)
                        pending_record_ocr_events.clear()
                except Exception:
                    pass

            elif ctype == "update_users":
                if engine is None:
                    pending_update_users = dict(cmd)
                    continue
                _update_users(cmd)
                _publish_snapshot(force=True)

            elif ctype == "service_reply":
                with service_lock:
                    waiter = service_waiters.get(cmd.get("id"))
                    if waiter:
                        event, result = waiter
                        result.update(cmd.get("result") or {"ok": False})
                        event.set()

            elif ctype == "configure_bes_event_holds":
                pending_bes_event_holds = dict(cmd.get("config") or {})
                if engine is not None:
                    engine.configure_bes_event_holds(pending_bes_event_holds)

            elif ctype == "configure_development":
                pending_development_config = dict(cmd.get("config") or {})
                if engine is not None:
                    engine.configure_development(pending_development_config)

            elif ctype == "configure_webhooks":
                if engine is None:
                    pending_configure_webhooks = dict(cmd)
                    continue
                engine.configure_webhooks(
                    biome_webhooks=cmd.get("biome_webhooks") or [],
                    event_webhooks=cmd.get("event_webhooks") or [],
                    disabled_log_events=cmd.get("disabled_log_events") or [],
                    merchant_hook=str(cmd.get("merchant_hook") or ""),
                    enable_jester=bool(cmd.get("enable_jester", True)),
                    enable_mari=bool(cmd.get("enable_mari", True)),
                    enable_rin=bool(cmd.get("enable_rin", True)),
                    jester_ping=str(cmd.get("jester_ping") or ""),
                    mari_ping=str(cmd.get("mari_ping") or ""),
                    rin_ping=str(cmd.get("rin_ping") or ""),
                    merchant_detection_mode=str(cmd.get("merchant_detection_mode") or "asset_id"),
                    disable_log_based_merchant_detection=bool(
                        cmd.get("disable_log_based_merchant_detection", False)
                    ),
                    merchant_rate_limit=float(cmd.get("merchant_rate_limit", 15.0) or 15.0),
                    biome_min_interval=float(cmd.get("biome_min_interval", 2.0) or 2.0),
                    biome_modes=cmd.get("biome_modes"),
                    skip_webhook_unknown_context=bool(cmd.get("skip_webhook_unknown_context", False)),
                    in_menu_none_timeout_seconds=float(
                        cmd.get("in_menu_none_timeout_seconds", 120.0) or 120.0
                    ),
                )

            elif ctype == "recover_user_log_tracking":
                if engine is None:
                    continue
                recovered = engine.recover_user_log_tracking(
                    str(cmd.get("uid") or ""),
                    process_created_at=cmd.get("process_created_at"),
                )
                if recovered:
                    _publish_snapshot(force=True)

            elif ctype == "import_state":
                if engine is None:
                    continue
                state = cmd.get("state") or {}
                if isinstance(state, dict) and engine.import_state(state):
                    _publish_snapshot(force=True)

            elif ctype == "begin_handoff":
                if engine is None:
                    continue
                engine.begin_handoff(str(cmd.get("donor_uid") or ""), str(cmd.get("spare_uid") or ""))

            elif ctype == "complete_handoff":
                if engine is None:
                    continue
                engine.complete_handoff(str(cmd.get("donor_uid") or ""))

            elif ctype == "record_ocr_merchant":
                if engine is None:
                    pending_record_ocr_merchants.append(
                        (str(cmd.get("uid") or ""), str(cmd.get("merchant") or ""))
                    )
                    continue
                engine.record_ocr_merchant(
                    str(cmd.get("uid") or ""),
                    str(cmd.get("merchant") or ""),
                )

            elif ctype == "record_ocr_event":
                event = (str(cmd.get("uid") or ""), str(cmd.get("event_id") or ""),
                         float(cmd.get("event_ts") or 0.0))
                if engine is None:
                    pending_record_ocr_events.append(event)
                    continue
                engine.record_ocr_event(*event)

            elif ctype == "tick":
                if engine is None:
                    continue
                status_by_uid = cmd.get("status") or {}
                refresh_user_ids = set()
                if isinstance(status_by_uid, dict):
                    for uid, st in status_by_uid.items():
                        u = str(uid)
                        if not isinstance(st, dict):
                            continue
                        server_label_by_uid[u] = str(st.get("server") or "")
                        ps_link_by_uid[u] = str(st.get("ps_link") or "")
                        owner_by_uid[u] = str(st.get("server_owner") or "")
                        if "username" in st:
                            username = str(st.get("username") or "")
                            if usernames_by_uid.get(u) != username:
                                refresh_user_ids.add(u)
                            usernames_by_uid[u] = username
                        if "cookie" in st:
                            cookies_by_uid[u] = str(st.get("cookie") or cookies_by_uid.get(u, ""))

                engine.tick(status_by_uid)
                # Heartbeats carry the complete live/grace roster and current
                # names. Reconcile here as well so a missed account-update
                # command cannot leave a running user permanently unmonitored.
                current_user_ids = set(getattr(engine, "_tracked_uids", tracked_user_ids))
                if set(status_by_uid) != current_user_ids or refresh_user_ids:
                    _update_users(
                        {"user_ids": list(status_by_uid)}, refresh_user_ids=refresh_user_ids
                    )
                rows = engine.snapshot()
                last_snapshot_signature = _snapshot_signature(rows)
                # A tick reply is also the command acknowledgement used by the
                # proxy to release its in-flight guard, so it must always send.
                _send({"type": "tick", "rows": rows, "events": engine.drain_events(),
                       "diagnostics": engine.reader_diagnostics()})

            elif ctype == "rpc":
                rid = cmd.get("id")
                method = str(cmd.get("method") or "")
                args = cmd.get("args") or []
                kwargs = cmd.get("kwargs") or {}
                ok = True
                result: Any = None
                err = ""
                try:
                    if engine is None:
                        raise RuntimeError("MultiScope process not initialized")
                    fn = getattr(engine, method, None)
                    if fn is None:
                        raise AttributeError(f"MultiScopeEngine has no method '{method}'")
                    if not isinstance(args, list):
                        args = list(args)
                    if not isinstance(kwargs, dict):
                        kwargs = {}
                    pause_reader = method == 'export_state' and bool(kwargs.pop('_pause_reader', False))
                    result = fn(*args, **kwargs)
                    if pause_reader:
                        reader_paused = True
                except Exception as e:
                    ok = False
                    err = str(e)
                _send({"type": "rpc", "id": rid, "ok": ok, "result": result, "error": err})

            elif ctype == "shutdown":
                try:
                    if engine is not None:
                        engine.shutdown()
                except Exception:
                    pass
                return

        except Exception as e:
            _send({"type": "error", "command_type": ctype,
                   "message": f"{e!r}", "traceback": traceback.format_exc()})


class MultiScopeProcessProxy:
    """
    Runs MultiScopeEngine in a dedicated child process to avoid slowing the main worker loop.
    Public API mirrors the in-process engine methods used by gui.py / found_stats.py.
    """

    def __init__(
        self,
        *,
        usernames_by_uid: Dict[str, str],
        cookies_by_uid: Dict[str, str],
        stats_path: str,
        log_fn: Optional[Callable[[str], None]] = None,
        service_handler: Optional[Callable[[dict], dict]] = None,
        resume_state: Optional[dict] = None,
    ):
        self._log = log_fn or (lambda _msg: None)
        self._service_handler = service_handler
        self._service_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ms-service")
        self._ctx = mp.get_context("spawn")
        self._cmd_q: mp.Queue = self._ctx.Queue()
        self._out_q: mp.Queue = self._ctx.Queue()
        self._proc = self._ctx.Process(target=_multiscope_worker_main, args=(self._cmd_q, self._out_q), daemon=True)

        self._state_lock = threading.Lock()
        self._shutdown_lock = threading.Lock()
        self._closing = False
        self._closed = False
        self._ready = False
        self._initial_resume_state = resume_state if isinstance(resume_state, dict) and resume_state else None
        self._last_snapshot: List[dict] = []
        self._found_statistics: Optional[dict] = None
        self._found_statistics_mono = 0.0
        self._events: List[tuple[str, str, str]] = []
        self._reader_health: str = "degraded"
        self._reader_diagnostics: dict = {}
        self._last_message_mono = 0.0
        self._last_message_type = ""
        self._reader_diagnostics_mono = 0.0
        self._rpc_replies: Dict[int, dict] = {}
        self._pending_rpc_ids: set[int] = set()
        self._next_rpc_id = 1
        self._tick_pending = False
        self._tick_sent_ts = 0.0
        self._next_tick_status: Optional[Dict[str, dict]] = None

        self._proc.start()
        self._send_cmd(
            {
                "type": "init",
                "stats_path": stats_path,
                "usernames": dict(usernames_by_uid or {}),
                "cookies": dict(cookies_by_uid or {}),
            }
        )

    def _send_cmd(self, msg: dict) -> bool:
        if getattr(self, "_closed", False) or (
            getattr(self, "_closing", False)
            and msg.get("type") not in {"shutdown", "service_reply"}
        ):
            return False
        try:
            if self._proc.is_alive():
                self._cmd_q.put(msg)
                return True
        except Exception:
            pass
        return False

    def _drain_out_queue(self, *, max_items: int = 200) -> None:
        logs: List[str] = []
        for _ in range(max_items):
            try:
                msg = self._out_q.get_nowait()
            except queue.Empty:
                break
            except Exception:
                break

            if not isinstance(msg, dict):
                continue

            with self._state_lock:
                self._last_message_mono = time.monotonic()
                self._last_message_type = str(msg.get("type") or "")
            mtype = msg.get("type")
            if mtype == "service_request":
                self._service_executor.submit(self._answer_service_request, msg)
            elif mtype == "ready":
                with self._state_lock:
                    self._ready = True
            elif mtype == "log":
                try:
                    logs.append(str(msg.get("message") or ""))
                except Exception:
                    continue
            elif mtype == "tick":
                rows = msg.get("rows") or []
                evs = msg.get("events") or []
                with self._state_lock:
                    self._tick_pending = False
                    if isinstance(msg.get("diagnostics"), dict):
                        self._reader_diagnostics = dict(msg["diagnostics"])
                        self._reader_diagnostics_mono = time.monotonic()
                    if isinstance(rows, list):
                        self._last_snapshot = rows
                    if isinstance(evs, list):
                        for ev in evs:
                            try:
                                kind, uid, payload = ev
                                self._events.append((str(kind), str(uid), str(payload)))
                            except Exception:
                                continue
            elif mtype == "snapshot":
                rows = msg.get("rows") or []
                if isinstance(rows, list):
                    with self._state_lock:
                        self._last_snapshot = rows
            elif mtype == "found_statistics":
                totals = msg.get("snapshot")
                if isinstance(totals, dict):
                    with self._state_lock:
                        self._found_statistics = {
                            key: dict(value) if isinstance(value, dict) else value
                            for key, value in totals.items()
                        }
                        self._found_statistics_mono = time.monotonic()
            elif mtype == "events":
                evs = msg.get("events") or []
                if isinstance(evs, list):
                    with self._state_lock:
                        for ev in evs:
                            try:
                                kind, uid, payload = ev
                                self._events.append((str(kind), str(uid), str(payload)))
                            except Exception:
                                continue
            elif mtype == "reader_health":
                with self._state_lock:
                    self._reader_health = str(msg.get("health") or "degraded")
                    diag = msg.get("diagnostics")
                    self._reader_diagnostics = dict(diag) if isinstance(diag, dict) else {}
                    self._reader_diagnostics_mono = time.monotonic()
            elif mtype == "rpc":
                rid = msg.get("id")
                try:
                    rid_i = int(rid)
                except Exception:
                    continue
                with self._state_lock:
                    # Timed-out callers no longer own a reply slot. Discard
                    # late replies, which can include large exported states.
                    if rid_i in self._pending_rpc_ids:
                        self._rpc_replies[rid_i] = msg
            elif mtype == "error":
                if msg.get("command_type") == "tick":
                    with self._state_lock:
                        self._tick_pending = False
                try:
                    logs.append(f"[MultiscopeProcess] {msg.get('message')}")
                    tb = msg.get("traceback")
                    if tb:
                        logs.append(str(tb))
                except Exception:
                    continue

        for line in logs:
            if line:
                try:
                    self._log(line)
                except Exception:
                    pass
        self._flush_tick()

    def _flush_tick(self) -> None:
        with self._state_lock:
            status = getattr(self, "_next_tick_status", None)
            if getattr(self, "_closing", False) or status is None or not self._ready or self._tick_pending:
                return
            self._tick_pending = True
            self._tick_sent_ts = time.monotonic()
            if self._send_cmd({"type": "tick", "status": status}):
                self._next_tick_status = None
            else:
                self._tick_pending = False

    def _answer_service_request(self, msg: dict) -> None:
        try:
            result = self._service_handler(msg.get("payload") or {}) if self._service_handler else {"ok": False}
        except Exception:
            result = {"ok": False, "message": "Service request failed."}
        if not msg.get("notify_only"):
            self._send_cmd({"type": "service_reply", "id": msg.get("id"), "result": result})

    def configure_development(self, config: dict) -> None:
        self._send_cmd({"type": "configure_development", "config": config})

    def configure_bes_event_holds(self, config: dict) -> None:
        self._send_cmd({"type": "configure_bes_event_holds", "config": config})

    def _ensure_ready(self) -> bool:
        self._drain_out_queue()
        with self._state_lock:
            return bool(self._ready and self._proc.is_alive())

    def wait_ready(self, timeout_s: float = 2.0) -> bool:
        deadline = time.monotonic() + float(timeout_s or 0.0)
        while time.monotonic() < deadline:
            if self._ensure_ready():
                return True
            time.sleep(0.01)
        return self._ensure_ready()

    def update_users(
        self,
        user_ids: List[str],
        usernames_by_uid: Optional[Dict[str, str]] = None,
        cookies_by_uid: Optional[Dict[str, str]] = None,
    ) -> bool:
        self._drain_out_queue()
        msg = {"type": "update_users", "user_ids": list(user_ids or [])}
        if usernames_by_uid is not None:
            msg["usernames"] = dict(usernames_by_uid or {})
        if cookies_by_uid is not None:
            msg["cookies"] = dict(cookies_by_uid or {})
        initial_state = getattr(self, '_initial_resume_state', None)
        if initial_state:
            msg['resume_state'] = initial_state
        accepted = self._send_cmd(msg)
        if accepted and initial_state:
            self._initial_resume_state = None
        return accepted

    def configure_webhooks(
        self,
        *,
        biome_webhooks: List[dict],
        merchant_hook: str = "",
        enable_jester: bool = True,
        enable_mari: bool = True,
        enable_rin: bool = True,
        jester_ping: str = "",
        mari_ping: str = "",
        rin_ping: str = "",
        merchant_detection_mode: str = "asset_id",
        disable_log_based_merchant_detection: bool = False,
        merchant_rate_limit: float = 15.0,
        biome_min_interval: float = 2.0,
        biome_modes: Optional[Dict[str, str]] = None,
        skip_webhook_unknown_context: bool = False,
        in_menu_none_timeout_seconds: float = 120.0,
        event_webhooks: Optional[List[dict]] = None,
        disabled_log_events: Optional[List[str]] = None,
    ) -> None:
        self._drain_out_queue()
        self._send_cmd(
            {
                "type": "configure_webhooks",
                "biome_webhooks": biome_webhooks or [],
                "event_webhooks": event_webhooks or [],
                "disabled_log_events": disabled_log_events or [],
                "merchant_hook": merchant_hook or "",
                "enable_jester": bool(enable_jester),
                "enable_mari": bool(enable_mari),
                "enable_rin": bool(enable_rin),
                "jester_ping": jester_ping or "",
                "mari_ping": mari_ping or "",
                "rin_ping": rin_ping or "",
                "merchant_detection_mode": str(merchant_detection_mode or "asset_id"),
                "disable_log_based_merchant_detection": bool(disable_log_based_merchant_detection),
                "merchant_rate_limit": float(merchant_rate_limit or 0.0),
                "biome_min_interval": float(biome_min_interval or 0.0),
                "biome_modes": biome_modes,
                "skip_webhook_unknown_context": bool(skip_webhook_unknown_context),
                "in_menu_none_timeout_seconds": float(in_menu_none_timeout_seconds),
            }
        )

    def begin_handoff(self, donor_uid: str, spare_uid: str) -> None:
        self._drain_out_queue()
        self._send_cmd({"type": "begin_handoff", "donor_uid": donor_uid, "spare_uid": spare_uid})

    def complete_handoff(self, donor_uid: str) -> None:
        self._drain_out_queue()
        self._send_cmd({"type": "complete_handoff", "donor_uid": donor_uid})

    def record_ocr_merchant(self, uid: str, merchant: str) -> None:
        self._drain_out_queue()
        uid_s = str(uid or "").strip()
        merchant_s = str(merchant or "").strip()
        if not uid_s or not merchant_s:
            return
        self._send_cmd({"type": "record_ocr_merchant", "uid": uid_s, "merchant": merchant_s})

    def record_ocr_event(self, uid: str, event_id: str, event_ts: float) -> None:
        self._drain_out_queue()
        uid_s = str(uid or "").strip()
        if uid_s and event_id in EVENTS:
            self._send_cmd({"type": "record_ocr_event", "uid": uid_s,
                            "event_id": event_id, "event_ts": float(event_ts)})

    def tick(self, status_by_uid: Dict[str, dict]) -> None:
        # Keep one heartbeat in flight and one latest desired state. A delayed
        # reader must not accumulate old rosters every two seconds. Its reply
        # releases the next heartbeat even if the manager has not ticked again.
        with self._state_lock:
            self._next_tick_status = {
                str(uid): dict(row) for uid, row in (status_by_uid or {}).items()
            }
        self._drain_out_queue()

    def snapshot(self) -> List[dict]:
        self._drain_out_queue()
        with self._state_lock:
            return list(self._last_snapshot or [])

    def drain_events(self) -> List[tuple[str, str, str]]:
        self._drain_out_queue()
        with self._state_lock:
            ev = list(self._events)
            self._events.clear()
        return ev

    def reader_health(self) -> str:
        self._drain_out_queue()
        with self._state_lock:
            return str(self._reader_health or "degraded")

    def reader_diagnostics(self) -> dict:
        self._drain_out_queue()
        with self._state_lock:
            result = dict(self._reader_diagnostics or {})
            now = time.monotonic()
            result["process"] = {
                "pid": self._proc.pid,
                "alive": self._proc.is_alive(),
                "exit_code": self._proc.exitcode,
                "seconds_since_message": (max(0.0, now - self._last_message_mono)
                                          if self._last_message_mono else None),
                "last_message_type": self._last_message_type,
                "seconds_since_diagnostics": (max(0.0, now - self._reader_diagnostics_mono)
                                              if self._reader_diagnostics_mono else None),
                "tick_pending": self._tick_pending,
                "tick_wait_seconds": (max(0.0, now - self._tick_sent_ts) if self._tick_pending else 0.0),
                "latest_tick_waiting": self._next_tick_status is not None,
            }
            return result

    def diagnostics_snapshot(self) -> dict:
        return self.reader_diagnostics()

    def _rpc(self, method: str, *args: Any, timeout_s: float = 0.25, **kwargs: Any) -> Any:
        self._drain_out_queue()
        if not self._ensure_ready():
            raise RuntimeError("MultiScope process not ready")

        with self._state_lock:
            rid = int(self._next_rpc_id)
            self._next_rpc_id += 1
            self._pending_rpc_ids.add(rid)

        try:
            deadline = time.monotonic() + float(timeout_s or 0.0)
            if not self._send_cmd({"type": "rpc", "id": rid, "method": method,
                                   "args": list(args), "kwargs": dict(kwargs),
                                   "deadline_mono": deadline}):
                raise RuntimeError("MultiScope process unavailable")
            while time.monotonic() < deadline:
                self._drain_out_queue()
                with self._state_lock:
                    reply = self._rpc_replies.pop(rid, None)
                if reply is not None:
                    if bool(reply.get("ok", False)):
                        return reply.get("result")
                    raise RuntimeError(str(reply.get("error") or "RPC failed"))
                if not self._proc.is_alive():
                    raise RuntimeError('MultiScope process exited during state request')
                time.sleep(0.01)
            raise TimeoutError(f"MultiScope RPC timeout: {method}")
        finally:
            with self._state_lock:
                self._pending_rpc_ids.discard(rid)
                self._rpc_replies.pop(rid, None)

    def get_found_stats_snapshot(self) -> dict:
        # A busy log batch can exceed the RPC deadline. Totals are small and
        # published after each completed poll, so UI queries use the latest
        # published snapshot without waiting for another reader cycle.
        self._drain_out_queue()
        with self._state_lock:
            totals = getattr(self, "_found_statistics", None)
            if totals is not None:
                return {key: dict(value) if isinstance(value, dict) else value
                        for key, value in totals.items()}
        out = self._rpc("get_found_stats_snapshot", timeout_s=0.25)
        return out if isinstance(out, dict) else {}

    def get_biomes_found_counts(self, window_seconds: float) -> dict:
        out = self._rpc("get_biomes_found_counts", window_seconds, timeout_s=0.25)
        return out if isinstance(out, dict) else {"counts": {}, "total": 0, "window_seconds": window_seconds}

    def get_merchants_found_counts(self, window_seconds: float) -> dict:
        out = self._rpc("get_merchants_found_counts", window_seconds, timeout_s=0.25)
        return out if isinstance(out, dict) else {"counts": {}, "total": 0, "window_seconds": window_seconds}

    def recover_user_log_tracking(
        self,
        uid: str,
        process_created_at: Optional[float] = None,
    ) -> bool:
        uid_s = str(uid or "").strip()
        if not uid_s:
            return False
        try:
            out = self._rpc(
                "recover_user_log_tracking",
                uid_s,
                process_created_at=process_created_at,
                timeout_s=1.0,
            )
            return bool(out)
        except Exception:
            return False

    def recover_user_log_tracking_async(
        self,
        uid: str,
        process_created_at: Optional[float] = None,
    ) -> bool:
        """Queue recovery without stalling the manager heartbeat on an RPC."""
        uid_s = str(uid or "").strip()
        if not uid_s:
            return False
        self._drain_out_queue()
        try:
            if not self._proc.is_alive():
                return False
        except Exception:
            return False
        self._send_cmd(
            {
                "type": "recover_user_log_tracking",
                "uid": uid_s,
                "process_created_at": process_created_at,
            }
        )
        return True

    def export_state(self) -> dict:
        return self._export_state(pause_reader=False)

    def pause_and_export_state(self) -> dict:
        """Finish the active batch and freeze reading at the exported cursor."""
        return self._export_state(pause_reader=True)

    def _export_state(self, *, pause_reader: bool) -> dict:
        # Recent real reader batches exceed 90 seconds. Wait for the owner
        # thread to finish safely; a stale cached cursor could replay alerts.
        if not self.wait_ready(timeout_s=10.0):
            self._log('[MultiScope] Saved log attachments unavailable: reader not ready; '
                      'the next resume will require discovery.')
            return {}
        try:
            out = self._rpc("export_state", timeout_s=180.0, _pause_reader=pause_reader)
            return out if isinstance(out, dict) else {}
        except Exception as exc:
            self._log(f'[MultiScope] Saved log attachments unavailable: {type(exc).__name__}; '
                      'the next resume will require discovery.')
            return {}

    def import_state(self, state: dict) -> bool:
        # Same rationale as export_state: tolerate slower process startup and busy ticks.
        if not self.wait_ready(timeout_s=10.0):
            return False
        try:
            out = self._rpc("import_state", state, timeout_s=10.0)
            return bool(out)
        except Exception:
            return False

    def import_state_async(self, state: dict) -> bool:
        """Queue a resume import so manager readiness does not wait on log I/O."""
        if not isinstance(state, dict) or not state:
            return False
        self._drain_out_queue()
        try:
            if not self._proc.is_alive():
                return False
        except Exception:
            return False
        self._send_cmd({"type": "import_state", "state": state})
        return True

    def shutdown(self) -> None:
        with self._shutdown_lock:
            if self._closed:
                return
            self._closing = True
            try:
                self._drain_out_queue()
                self._send_cmd({"type": "shutdown"})
                deadline = time.monotonic() + 30.0
                while self._proc.is_alive() and time.monotonic() < deadline:
                    self._drain_out_queue()
                    self._proc.join(timeout=0.05)
                self._drain_out_queue()
            except Exception:
                # A broken output pipe must not skip process/queue cleanup.
                pass
            finally:
                try:
                    if self._proc.is_alive():
                        self._proc.terminate()
                    self._proc.join(timeout=2.0)
                except Exception:
                    pass
                self._closed = True
                # The worker no longer reads commands. Joining a feeder with
                # buffered commands here (or at Python exit) can wait forever.
                for channel in (self._cmd_q, self._out_q):
                    try:
                        channel.cancel_join_thread()
                    finally:
                        channel.close()
                self._service_executor.shutdown(wait=True, cancel_futures=True)


def _numeric_fields(source, names):
    return {name: source[name] for name in names if name in source
            and isinstance(source[name], (int, float)) and math.isfinite(source[name])}


def is_multiscope_attachment_log(message):
    """Discovery/attachment progress stays in the main Logs tab."""
    text = str(message).lower()
    return (text.startswith('[multiscope] switched log for ')
            or text.startswith('[multiscope] saved log attachments unavailable:')
            or (text.startswith('[multiscope] restored ') and ' saved log attachments' in text))


def is_multiscope_log(message):
    text = str(message).lower()
    return not is_multiscope_attachment_log(text) and text.startswith(('[multiscope]', '[multiscopeprocess]', '[webhook] biome ',
                            '[webhook] merchant mari:', '[webhook] merchant rin:',
                            '[webhook] merchant jester:', '[webhook] event '))


def row_user_ids(rows):
    return {str(uid) for row in rows or [] if isinstance(row, dict)
            for uid in row.get("users") or []}


def eligible_user_ids(users):
    return {str(uid) for uid, info in users.items() if isinstance(info, dict)
            and not any(info.get(flag) for flag in ("disabled", "bad", "cap"))}


def runtime_report(*, saved_users, manager_users, user_states, active_pids, status,
                   requested_users, rows, reader):
    stages = {
        "enabled_in_config": eligible_user_ids(saved_users),
        "enabled_in_manager": eligible_user_ids(manager_users),
        "enabled_in_user_states": eligible_user_ids({
            uid: state.get("user_info", {}) for uid, state in user_states.items()
            if isinstance(state, dict)
        }),
        "live_process_users": {str(uid) for uid, pids in active_pids.items() if pids},
        "live_status_users": {str(uid) for uid, row in status.items()
                              if isinstance(row, dict) and row.get("pids")},
        "requested_users": {str(uid) for uid in requested_users},
        "snapshot_users": row_user_ids(rows),
    }
    # Missing diagnostics are unknown, rather than evidence of zero readers.
    for key, source in (("engine_tracked_users", "tracked_user_ids"),
                        ("attached_log_users", "attached_user_ids")):
        if isinstance(reader.get(source), (list, tuple, set)):
            stages[key] = {str(uid) for uid in reader[source]}
    live_enabled = stages["enabled_in_config"] & stages["live_process_users"]
    differences = {
        "live_missing_from_user_states": live_enabled - stages["enabled_in_user_states"],
        "live_missing_from_request": live_enabled - stages["requested_users"],
        "live_missing_from_snapshot": live_enabled - stages["snapshot_users"],
    }
    if "engine_tracked_users" in stages:
        differences["requested_missing_from_engine"] = stages["requested_users"] - stages["engine_tracked_users"]
        differences["engine_not_requested"] = stages["engine_tracked_users"] - stages["requested_users"]
    if "attached_log_users" in stages and "engine_tracked_users" in stages:
        differences["tracked_without_log"] = stages["engine_tracked_users"] - stages["attached_log_users"]
    usernames = {str(uid): str(info.get("username") or uid)
                 for source in (manager_users, saved_users) for uid, info in source.items()
                 if isinstance(info, dict)}
    index = reader.get("index") or {}
    process = reader.get("process") or {}
    # Keep reports useful for blocked/dead readers without exporting paths,
    # credentials, private links, or arbitrary payloads from future diagnostics.
    index_keys = ("health", "refreshes", "refresh_failures", "last_refresh_seconds",
                  "max_refresh_seconds", "last_refresh_error_type", "indexed_files",
                  "pending_files", "unreadable_files", "watcher_active",
                  "seconds_since_success", "consecutive_failures")
    process_keys = ("pid", "alive", "exit_code", "seconds_since_message",
                    "last_message_type",
                    "seconds_since_diagnostics", "tick_pending", "tick_wait_seconds",
                    "latest_tick_waiting")
    delivery = reader.get('delivery') or {}
    timings = {**(reader.get('timings') or {}), **(delivery.get('timings') or {})}
    stats = reader.get('statistics') or {}
    return {
        'captured_at_unix': time.time(),
        "counts": {**{name: len(ids) for name, ids in stages.items()}, "server_rows": len(rows or [])},
        "stages": {name: sorted(ids) for name, ids in stages.items()},
        "differences": {name: [{"user_id": uid, "username": usernames.get(uid, uid)}
                                for uid in sorted(ids)] for name, ids in differences.items()},
        "usernames": usernames,
        "reader_health": "unhealthy" if process.get("alive") is False else str(index.get("health") or "unknown"),
        "reader_index": {key: index[key] for key in index_keys if key in index},
        "reader_process": {key: process[key] for key in process_keys if key in process},
        "reader_resume": _numeric_fields(reader.get('resume') or {},
            ('restored', 'discovery', 'missing_cursor', 'username_changed_or_missing', 'validation_failed')),
        'reader_handles': _numeric_fields(reader.get('handles') or {},
            ('capacity', 'open_handles', 'reserved_handles', 'peak_open_handles', 'hits', 'misses',
             'opens', 'evictions', 'invalidations', 'close_failures')),
        'reader_counters': _numeric_fields(reader, ('bytes_read', 'lines_read', 'read_failures',
                                                   'decode_errors', 'oversized_lines', 'backlog_users',
                                                   'tail_workers', 'last_cycle_tailed_users', 'tail_cycles')),
        'delivery': {**_numeric_fields(delivery, ('accepted', 'delivered', 'retried', 'failed', 'unconfirmed',
                                              'expired', 'rejected', 'cancelled', 'http_attempts', 'rate_limited',
                                              'server_errors', 'pending', 'queued', 'workers', 'capacity',
                                              'oldest_pending_seconds', 'global_cooldown_seconds',
                                              'destination_cooldown_seconds', 'last_http_status', 'active_destinations')),
                     **{key: [safe_rate_limit_event(event) for event in delivery.get(key, [])[-32:]
                              if isinstance(event, dict)]
                        for key in ('recent_rate_limits', 'recent_success_cooldowns')
                        if isinstance(delivery.get(key), list)}},
        'timings': {stage: _numeric_fields(values, TIMING_FIELDS) for stage, values in timings.items()
                    if stage in TIMING_LABELS and isinstance(values, dict)},
        'statistics': {**_numeric_fields(stats, ('dirty', 'save_failures', 'writer_alive', 'seconds_since_save')),
                       'last_error_type': str(stats.get('last_error_type') or '')[:80]
                       if str(stats.get('last_error_type') or '').isidentifier() else ''},
    }


def write_report(config_dir, name, report):
    """Publish one complete report without credentials or private server links."""
    directory = Path(config_dir) / "logs"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    temporary = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    payload = {"captured_at_unix": time.time(), "application_pid": os.getpid(), **report}
    try:
        temporary.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)

def _filter_multiscope_rows(rows: list, user_ids: Iterable[str]) -> list:
    """Keep queued/resume snapshots consistent with the current account roster."""
    allowed = set(user_ids)
    filtered = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        users = [str(uid) for uid in (row.get("users") or []) if str(uid) in allowed]
        if not users:
            continue
        if users == row.get("users"):
            filtered.append(row)
            continue
        current = {**row, "users": users}
        menu = {str(uid): value for uid, value in (row.get("in_menu_by_uid") or {}).items()
                if str(uid) in users}
        timestamps = {str(uid): value for uid, value in (row.get("last_menu_ts_by_uid") or {}).items()
                      if str(uid) in users}
        current["in_menu_by_uid"] = menu
        current["last_menu_ts_by_uid"] = timestamps
        known = [(float(timestamps.get(uid, 0.0) or 0.0), uid, bool(value))
                 for uid, value in menu.items() if value is not None]
        if known:
            timestamp, _uid, value = max(known)
            current.update(in_menu=value, last_menu_ts=timestamp)
        else:
            current.update(in_menu=None, last_menu_ts=0.0)
        filtered.append(current)
    return filtered


def _restore_multiscope_cached_state(rows: list, cached_rows: list) -> list:
    """Restore display state without replacing the fresh snapshot's membership."""
    if not rows:
        return list(cached_rows or [])
    cached_by_server = {
        str(row.get("server_key") or row.get("server") or ""): row
        for row in cached_rows or [] if isinstance(row, dict)
    }
    restored = []
    for row in rows:
        has_signal = (
            row.get("in_menu") is not None
            or row.get("last_biome", row.get("biome"))
            or row.get("last_merchant", row.get("merchant"))
            or row.get("events")
        )
        key = str(row.get("server_key") or row.get("server") or "")
        cached = cached_by_server.get(key)
        matching = _filter_multiscope_rows([cached], row.get("users") or []) if cached else []
        if has_signal or not matching:
            restored.append(row)
            continue
        current = dict(row)
        for name in ("in_menu", "last_menu_ts", "last_biome", "biome", "biome_age",
                     "last_merchant", "merchant", "merchant_age", "events"):
            if name in matching[0]:
                current[name] = matching[0][name]
        for name in ("in_menu_by_uid", "last_menu_ts_by_uid"):
            current[name] = {**(row.get(name) or {}), **(matching[0].get(name) or {})}
        restored.append(current)
    return restored
