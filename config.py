"""Shared application configuration, encrypted credentials, and account persistence."""

import base64
import copy
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import threading
import time
from typing import List, Optional, Tuple
import uuid

import requests

from bes_event_holds import migrate_event_holds
from cap_watchdog import DEFAULT_CAP_WATCHDOG_SETTINGS
from discord_account_control import normalize_discord_ids
from events import normalize_event_webhooks
from launch_priority import DEFAULT_LAUNCH_PRIORITY, coerce_launch_priority
from merchant_fix import SMART_BLOCK_TRIGGER_BOSS_RAID_UI, SMART_USER_SCOPE_BLACKLIST
from ocr_worker import get_default_ocr_filters
from roblox_log_cleanup import DEFAULT_CONFIG as ROBLOX_LOG_CLEANUP_DEFAULT_CONFIG
from utilities_tab import DEFAULT_UTILITY_TIMINGS
from windows_clock_sync import MISC_SYNC_WINDOWS_CLOCK_ON_STARTUP_KEY


try:
    import ctypes
    from ctypes import wintypes
except Exception:
    ctypes = None
    wintypes = None


_BCRYPT_AVAILABLE = False


_bcrypt = None


_bcrypt_initialized = False


if os.name == "nt" and ctypes is not None:
    try:
        _bcrypt = ctypes.WinDLL("bcrypt")
        _BCRYPT_AVAILABLE = True
    except Exception:
        _bcrypt = None
        _BCRYPT_AVAILABLE = False


def _bcrypt_init() -> None:
    global _bcrypt_initialized
    if not _BCRYPT_AVAILABLE or _bcrypt is None:
        return
    if _bcrypt_initialized:
        return
    _bcrypt_initialized = True

    NTSTATUS = wintypes.LONG
    ULONG = wintypes.ULONG

    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ULONG,
    ]
    _bcrypt.BCryptOpenAlgorithmProvider.restype = NTSTATUS

    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, ULONG]
    _bcrypt.BCryptCloseAlgorithmProvider.restype = NTSTATUS

    _bcrypt.BCryptSetProperty.argtypes = [
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ULONG,
        ULONG,
    ]
    _bcrypt.BCryptSetProperty.restype = NTSTATUS

    _bcrypt.BCryptGetProperty.argtypes = [
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ULONG,
        ctypes.POINTER(ULONG),
        ULONG,
    ]
    _bcrypt.BCryptGetProperty.restype = NTSTATUS

    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p,
        ULONG,
        ctypes.c_void_p,
        ULONG,
        ULONG,
    ]
    _bcrypt.BCryptGenerateSymmetricKey.restype = NTSTATUS

    _bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
    _bcrypt.BCryptDestroyKey.restype = NTSTATUS

    _bcrypt.BCryptEncrypt.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ULONG,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ULONG,
        ctypes.c_void_p,
        ULONG,
        ctypes.POINTER(ULONG),
        ULONG,
    ]
    _bcrypt.BCryptEncrypt.restype = NTSTATUS

    _bcrypt.BCryptDecrypt.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ULONG,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ULONG,
        ctypes.c_void_p,
        ULONG,
        ctypes.POINTER(ULONG),
        ULONG,
    ]
    _bcrypt.BCryptDecrypt.restype = NTSTATUS


if ctypes is not None:
    class _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.ULONG),
            ("dwInfoVersion", wintypes.ULONG),
            ("pbNonce", ctypes.c_void_p),
            ("cbNonce", wintypes.ULONG),
            ("pbAuthData", ctypes.c_void_p),
            ("cbAuthData", wintypes.ULONG),
            ("pbTag", ctypes.c_void_p),
            ("cbTag", wintypes.ULONG),
            ("pbMacContext", ctypes.c_void_p),
            ("cbMacContext", wintypes.ULONG),
            ("cbAAD", wintypes.ULONG),
            ("cbData", ctypes.c_ulonglong),
            ("dwFlags", wintypes.ULONG),
        ]


def _bcrypt_check(status: int, context: str) -> None:
    if int(status) == 0:
        return
    raise OSError(int(status), f"{context} (NTSTATUS=0x{int(status) & 0xFFFFFFFF:08X})")


def _cng_aes_gcm_encrypt(*, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> Tuple[bytes, bytes]:
    if not _BCRYPT_AVAILABLE or _bcrypt is None:
        raise RuntimeError("AES-GCM backend unavailable.")
    _bcrypt_init()
    if len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key length.")

    h_alg = ctypes.c_void_p()
    _bcrypt_check(_bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0), "BCryptOpenAlgorithmProvider")
    h_key = ctypes.c_void_p()
    try:
        mode = ctypes.create_unicode_buffer("ChainingModeGCM")
        _bcrypt_check(
            _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, ctypes.sizeof(mode), 0),
            "BCryptSetProperty(ChainingMode)",
        )

        obj_len = wintypes.ULONG()
        cb_result = wintypes.ULONG()
        _bcrypt_check(
            _bcrypt.BCryptGetProperty(
                h_alg, "ObjectLength", ctypes.byref(obj_len), ctypes.sizeof(obj_len), ctypes.byref(cb_result), 0
            ),
            "BCryptGetProperty(ObjectLength)",
        )
        key_object = ctypes.create_string_buffer(int(obj_len.value))
        key_buf = ctypes.create_string_buffer(key, len(key))
        _bcrypt_check(
            _bcrypt.BCryptGenerateSymmetricKey(
                h_alg, ctypes.byref(h_key), key_object, int(obj_len.value), key_buf, len(key), 0
            ),
            "BCryptGenerateSymmetricKey",
        )

        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None
        tag_buf = ctypes.create_string_buffer(16)

        auth = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
        auth.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        auth.dwInfoVersion = 1
        auth.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
        auth.cbNonce = len(nonce)
        if aad_buf is not None:
            auth.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
            auth.cbAuthData = len(aad)
        else:
            auth.pbAuthData = None
            auth.cbAuthData = 0
        auth.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
        auth.cbTag = 16
        auth.pbMacContext = None
        auth.cbMacContext = 0
        auth.cbAAD = 0
        auth.cbData = 0
        auth.dwFlags = 0

        in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
        out_buf = ctypes.create_string_buffer(len(plaintext))
        out_len = wintypes.ULONG()
        _bcrypt_check(
            _bcrypt.BCryptEncrypt(
                h_key,
                in_buf,
                len(plaintext),
                ctypes.byref(auth),
                None,
                0,
                out_buf,
                len(out_buf),
                ctypes.byref(out_len),
                0,
            ),
            "BCryptEncrypt",
        )
        return out_buf.raw[: int(out_len.value)], tag_buf.raw[:16]
    finally:
        try:
            if h_key:
                _bcrypt.BCryptDestroyKey(h_key)
        except Exception:
            pass
        try:
            if h_alg:
                _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
        except Exception:
            pass


def _cng_aes_gcm_decrypt(*, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes) -> bytes:
    if not _BCRYPT_AVAILABLE or _bcrypt is None:
        raise RuntimeError("AES-GCM backend unavailable.")
    _bcrypt_init()
    if len(key) not in (16, 24, 32):
        raise ValueError("Invalid AES key length.")

    h_alg = ctypes.c_void_p()
    _bcrypt_check(_bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0), "BCryptOpenAlgorithmProvider")
    h_key = ctypes.c_void_p()
    try:
        mode = ctypes.create_unicode_buffer("ChainingModeGCM")
        _bcrypt_check(
            _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, ctypes.sizeof(mode), 0),
            "BCryptSetProperty(ChainingMode)",
        )

        obj_len = wintypes.ULONG()
        cb_result = wintypes.ULONG()
        _bcrypt_check(
            _bcrypt.BCryptGetProperty(
                h_alg, "ObjectLength", ctypes.byref(obj_len), ctypes.sizeof(obj_len), ctypes.byref(cb_result), 0
            ),
            "BCryptGetProperty(ObjectLength)",
        )
        key_object = ctypes.create_string_buffer(int(obj_len.value))
        key_buf = ctypes.create_string_buffer(key, len(key))
        _bcrypt_check(
            _bcrypt.BCryptGenerateSymmetricKey(
                h_alg, ctypes.byref(h_key), key_object, int(obj_len.value), key_buf, len(key), 0
            ),
            "BCryptGenerateSymmetricKey",
        )

        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        aad_buf = ctypes.create_string_buffer(aad, len(aad)) if aad else None
        tag_buf = ctypes.create_string_buffer(tag, len(tag))

        auth = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
        auth.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        auth.dwInfoVersion = 1
        auth.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
        auth.cbNonce = len(nonce)
        if aad_buf is not None:
            auth.pbAuthData = ctypes.cast(aad_buf, ctypes.c_void_p)
            auth.cbAuthData = len(aad)
        else:
            auth.pbAuthData = None
            auth.cbAuthData = 0
        auth.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
        auth.cbTag = len(tag)
        auth.pbMacContext = None
        auth.cbMacContext = 0
        auth.cbAAD = 0
        auth.cbData = 0
        auth.dwFlags = 0

        in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        out_buf = ctypes.create_string_buffer(len(ciphertext))
        out_len = wintypes.ULONG()
        _bcrypt_check(
            _bcrypt.BCryptDecrypt(
                h_key,
                in_buf,
                len(ciphertext),
                ctypes.byref(auth),
                None,
                0,
                out_buf,
                len(out_buf),
                ctypes.byref(out_len),
                0,
            ),
            "BCryptDecrypt",
        )
        return out_buf.raw[: int(out_len.value)]
    finally:
        try:
            if h_key:
                _bcrypt.BCryptDestroyKey(h_key)
        except Exception:
            pass
        try:
            if h_alg:
                _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
        except Exception:
            pass


OCR_MERCHANT_FILTER_IDS = {"merchant_jester", "merchant_mari", "merchant_rin"}


OCR_MERCHANT_FILTER_NAMES = {"jester", "mari", "rin", "white_text", "purple_text", "orange_text"}


MISC_DISABLE_LOG_MERCHANTS_WHEN_OCR_ACTIVE_KEY = (
    "disable_log_based_merchant_detection_when_ocr_merchants_enabled"
)


MISC_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY = "bes_wait_for_username_in_logs"


LEGACY_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY = "wait_for_username_in_logs"


BES_LOG_CONFIRMATIONS_STATE_KEY = "bes_log_confirmed_processes"


def _bes_wait_for_username_in_logs_from_settings(settings_cfg: object) -> bool:
    """Read the Misc setting, falling back to the former BES key during migration."""
    if not isinstance(settings_cfg, dict):
        return True
    misc_cfg = settings_cfg.get("misc")
    if isinstance(misc_cfg, dict) and MISC_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY in misc_cfg:
        return bool(misc_cfg.get(MISC_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY, True))
    bes_cfg = settings_cfg.get("bes")
    if isinstance(bes_cfg, dict) and LEGACY_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY in bes_cfg:
        return bool(bes_cfg.get(LEGACY_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY, True))
    return True


def _normalize_user_filter_mode(raw: object) -> str:
    value = str(raw or "").strip().lower()
    if value in {"blacklist", "blocklist", "exclude", "denylist", "deny"}:
        return "blacklist"
    return "whitelist"


def _candidate_ocr_filters_from_cfg(ocr_cfg: object) -> List[dict]:
    if not isinstance(ocr_cfg, dict):
        return []

    raw_filters = ocr_cfg.get("filters")
    if isinstance(raw_filters, list) and raw_filters:
        return [item for item in raw_filters if isinstance(item, dict)]

    legacy_filters = ocr_cfg.get("color_filters")
    if isinstance(legacy_filters, list) and legacy_filters:
        return [item for item in legacy_filters if isinstance(item, dict)]

    try:
        defaults = get_default_ocr_filters()
    except Exception:
        defaults = []
    return [item for item in defaults if isinstance(item, dict)]


def _ocr_merchant_filters_enabled_in_cfg(ocr_cfg: object) -> bool:
    if not isinstance(ocr_cfg, dict):
        return False
    if not bool(ocr_cfg.get("enabled", False)):
        return False

    for spec in _candidate_ocr_filters_from_cfg(ocr_cfg):
        if not bool(spec.get("enabled", True)):
            continue
        filter_id = str(spec.get("id") or spec.get("filter_id") or "").strip()
        behavior = str(spec.get("behavior") or "").strip().lower()
        name = str(spec.get("name") or "").strip().lower()
        if (
            filter_id in OCR_MERCHANT_FILTER_IDS
            or behavior == "merchant"
            or name in OCR_MERCHANT_FILTER_NAMES
        ):
            return True
    return False


def _should_disable_log_based_merchant_detection(settings_cfg: object) -> bool:
    if not isinstance(settings_cfg, dict):
        return False
    misc_cfg = settings_cfg.get("misc")
    if not isinstance(misc_cfg, dict):
        misc_cfg = {}
    if not bool(misc_cfg.get(MISC_DISABLE_LOG_MERCHANTS_WHEN_OCR_ACTIVE_KEY, True)):
        return False
    return _ocr_merchant_filters_enabled_in_cfg(settings_cfg.get("ocr"))


_ANTIAFK_AUTO_ACTION_OVERDUE_MIN_DEFAULT = 10.0


def _coerce_activity_timestamp(value: object) -> float:
    try:
        if value is None:
            return 0.0
        if isinstance(value, (int, float)):
            return float(value)
        text = str(value or "").strip()
        if not text:
            return 0.0
        try:
            return float(text)
        except Exception:
            pass
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return float(datetime.fromisoformat(text).timestamp())
        except Exception:
            return 0.0
    except Exception:
        return 0.0


_COOKIE_ENC_PREFIX_V1 = "enc_v1:"  # legacy (unsupported; reset required)


_COOKIE_ENC_PREFIX_V2 = "enc_v2:"  # AES-GCM (password based)


_COOKIE_ENC_SENTINEL = "JARAM_COOKIE_VERIFIER_v1"


_COOKIE_KDF_ITERS_DEFAULT = 600000


_COOKIE_KDF_ITERS_MIN = 100000  # Accept existing stores created with 200,000 iterations.


_COOKIE_KDF_ITERS_MAX = 10000000


_COOKIE_KDF_SALT_LEN = 16


_COOKIE_GCM_NONCE_LEN = 12


_COOKIE_GCM_TAG_LEN = 16


_COOKIE_GCM_AAD = b"JARAM_COOKIE_v2"


_DISCORD_TOKEN_ENC_PREFIX = "enc_discord_v1:"


_DISCORD_TOKEN_GCM_AAD = b"JARAM_DISCORD_TOKEN_v1"


_DISCORD_TOKEN_HIDDEN_SENTINEL = "__discord_token_hidden_by_cookie_lock__"


_COOKIE_ENC_META_KEY = "__cookie_encryption__"


_CREDENTIAL_ENC_PREFIX = "enc_key_v1:"


_CREDENTIAL_HIDDEN = "__locked_credentials__"


class ConfigManager:
    _cookie_entropy: Optional[bytes] = None
    _cookie_entropy_lock = threading.Lock()
    _cookie_unlock_token = 0

    def __init__(self):
        self.app_name = "JARAM"  
        self.config_dir = self._get_config_directory()
        self.users_file = self.config_dir / "users.json"
        self.settings_file = self.config_dir / "settings.json"
        self.cookie_rotation_journal_file = self.config_dir / "cookie_password_change.pending.json"
        self.manager_pause_state_file = self.config_dir / "manager_pause_state.json"
        self.backup_dir = self.config_dir / "backups"
        self._json_write_lock = threading.RLock()
        

        self._ensure_directories()

        self.default_settings = {
            "window_limit": 1,
            "spares_mode": False,            # ← NEW: launch ~half of good accounts
            "spares_fraction": "1/2",
            "timeouts": {
                "offline": 25,
                "launch_delay": 10,
                "initial_delay": 10,
                "kill_timeout": 1740,
                "poll_interval": 10,
                "handoff_lead": 25,          # ← NEW: seconds before kill to pre-join spare
                "early_join_window": 90,     # ← NEW: lookahead to avoid backlog spikes
                "webhook_url": "",
                "ping_message": "",
            },
            "alerts": {
                "webhook_url": "",
                "blackout_ping": "",
                "cap_message": "",
                "bad_message": "",
                "hourly_users_report_enabled": False,
                "hourly_users_report_interval_hours": 1,
            },
            "webhooks": [],
            "event_webhooks": normalize_event_webhooks([]),
            "discord_control": {
                "enabled": False,
                "token": "",
                "admin_user_ids": [],
                "admin_role_ids": [],
                "allow_discord_admin_permission": True,
                "linked_role": {"enabled": False, "guild_id": "", "role_id": ""},
            },
            "multiscope": {
                "webhooks": [],   # ← NEW
                "enable_jester": True,
                "enable_mari": True,
                "enable_rin": True,
                "merchant_detection_mode": "asset_id",
                "jester_ping": "",
                "mari_ping": "",
                "rin_ping": "",
                "merchant_rate_limit": 15,   # seconds (global cooldown for merchant alerts)
                "biome_min_interval": 2,     # seconds per server (dampen bursts)
            },
            "ocr": {
                "enabled": False,             # current desired state
                "only_mapped_pids": False,
                "workers": 1,
                "max_captures_per_second": 20,
                "batch_delay_seconds": 1.0,
                "processing_mode": "separate",
                "capture_mode": "printwindow",
                "use_preprocess": True,
                "frame_diff_tolerance": 2,    # percent (skip OCR if frame changes <= this)
                "log_ocr_text": False,        # debug: include OCR text in OCR log
                "log_loop": True,             # include per-loop "[Loop N]" logs in OCR log
                "device_id": None,            # None => auto/default
                "roi": {"x": 0.0, "y": 0.0, "w": 0.0, "h": 0.0},
                "shared_areas": [],
                "filters": get_default_ocr_filters(),
            },
            "misc": {
                MISC_SYNC_WINDOWS_CLOCK_ON_STARTUP_KEY: False,
                "skip_webhook_unknown_context": True,
                "disable_log_based_merchant_detection_when_ocr_merchants_enabled": True,
                "log_confirmed_launch_mode": False,
                "bes_wait_for_username_in_logs": True,
                "disable_manager_bad_marking": False,
                "msedgewebview2_limiter_enabled": True,
                "hide_discord_tabs": True,
            },
            "cap_watchdog": dict(DEFAULT_CAP_WATCHDOG_SETTINGS),
            "ui": {
                "show_tutorial_menu": False,
                "webhooks_hidden_biomes": [],
                "show_selected_sets_bes_exempt_slot1": False,
            },
            "utilities": {
                **DEFAULT_UTILITY_TIMINGS,
                "psl_place_id_history": [],
            },
            "roblox_window_geometry": {
                # When enabled, each newly launched Roblox window gets a size/position check.
                # If it differs from the recorded geometry, we move/resize it to match and retry once after 5 seconds on failure.
                "enforce_on_launch": False,
                "x": 0,
                "y": 0,
                "w": 0,
                "h": 0,
            },
            "cookie_encryption": {
                "enabled": False,
                "prompted": False,
                "kdf_salt": "",
                "kdf_iters": _COOKIE_KDF_ITERS_DEFAULT,
                "verifier": "",
                "version": 2,
            },

            "antiafk": {
                "antiafk_enabled": False,
                "multi_instance_enabled": False,
                "antiafk_interval": 120,
                "antiafk_action": "space",
                "antiafk_alt_delay_ms": 400,
                "antiafk_dev_mode": False,
                "antiafk_menu_autoreconnect": False,
                # Alerts shortly before Anti-AFK runs.
                "antiafk_alert_sound": False,
                "antiafk_alert_tooltip": False,
                "antiafk_alert_lead_s": 3.0,
                # BES integration: optionally unthrottle targets shortly before sending inputs.
                "antiafk_unthrottle_enabled": False,
                "antiafk_unthrottle_batch_size": 5,
                "antiafk_unthrottle_lead_s": 3.0,
            },

              "auto_item": {
                   "enabled": False,
                   "tick_interval": 1.0,
                   "click_delay": 0.2,
                   "antiafk_auto_action_overdue_min": _ANTIAFK_AUTO_ACTION_OVERDUE_MIN_DEFAULT,
                   "disable_mouse_move": False,
                   "menu_debug": False,
                   "toggle_hotkey": "Ctrl+Alt+Space",
                   "user_filter_mode": "whitelist",
                   "users": [],
                   "presets": [],
                   "action_presets": [],
                   "items": [],
              },

            "bes": {
                "enabled": False,
                "cycle_ms": 50,
                "throttle_mode": "all_threads",
                "smart_thread_count": 4,
                "menu_throttle_percent": 85,
                "game_throttle_percent": 50,
                # Keep the menu throttle briefly after a confirmed menu exit.
                "menu_exit_delay_seconds": 0.0,
                # Exactly 3 slots (strings). Empty/None => unused.
                "exempt_users": ["", "", ""],
                # Auto Item integration: unthrottle lead seconds before actions.
                "auto_item_lead_s": 3.0,
                # Keep unthrottled briefly after actions (small grace).
                "auto_item_grace_s": 1.0,
                "event_holds": {"enabled": False, "events": {}},
            },

            "trimmer": {
                "enabled": False,
                "interval_s": 15,
                "use_threshold": True,
                "threshold_mb": 1024.0,
            },

            "roblox_log_cleanup": dict(ROBLOX_LOG_CLEANUP_DEFAULT_CONFIG),

            "merchant_fix": {
                "smart_enabled": False,
                "smart_block_trigger": SMART_BLOCK_TRIGGER_BOSS_RAID_UI,
                "post_marker_delay_seconds": 0.0,
                "smart_user_scope": SMART_USER_SCOPE_BLACKLIST,
                "smart_user_ids": [],
            },

        }


        self.default_user_structure = {
            "username": "",
            "cookie": "",
            "private_server_link": "",
            "place": "",
            "last_launch": 0.0,
            "bad": False,
            "cap": False,
            "disabled": False,
            "alternate_launch": False,
            "launch_priority": DEFAULT_LAUNCH_PRIORITY,
            "skip_reconnect_on_log_disconnect": False,
            "discord_user_ids": [],
        }

        # Re-entrant because some cache update paths call helper methods that
        # also consult cached settings/users.
        self._cache_lock = threading.RLock()
        self._users_cache_mtime: float = -1.0
        self._users_cache: dict = {}
        self._users_cache_unlock_token: int = -1
        self._users_cache_generation: int = 0
        self._users_runtime_signature_generation: int = -1
        self._users_runtime_signature: bytes = b""
        self._users_catalog_signature_generation: int = -1
        self._users_catalog_signature: tuple = ()
        self._raw_cookie_cache: dict = {}
        self._settings_cache_mtime: float = -1.0
        self._settings_cache: dict = {}
        self._settings_cache_unlock_token: int = -1
        self._settings_raw_encrypted_discord_token: str = ""
        self._cookie_last_error: str = ""
        self._users_file_cookie_meta: dict = {}
        self._users_file_has_encrypted_cookies: bool = False
        if not self._recover_pending_cookie_password_change():
            raise RuntimeError(self.get_cookie_error())
        self._prime_users_file_cookie_encryption_meta()
        

    def _get_config_directory(self):
        if os.name == 'nt':  
            appdata = os.environ.get('APPDATA')
            if appdata:
                return Path(appdata) / self.app_name

        return Path.home() / f".{self.app_name.lower()}"

    def _ensure_directories(self):
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            self.backup_dir.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            pass

    def _create_backup(self, file_path):
        if not file_path.exists():
            return

        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_name = f"{file_path.stem}_{timestamp}.json"
            backup_path = self.backup_dir / backup_name

            shutil.copy2(file_path, backup_path)

            self._cleanup_old_backups(file_path.stem)
        except Exception as e:
            pass

    def _create_settings_backup(self, prepared_settings: Optional[dict] = None) -> None:
        if not self.settings_file.exists():
            return
        try:
            loaded = json.loads(self.settings_file.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                return
            values = loaded.get("credentials") or {}
            token = str((loaded.get("discord_control") or {}).get("token") or "")
            has_ciphertext = self._is_discord_token_encrypted(token) or any(
                str(value or "").startswith(_CREDENTIAL_ENC_PREFIX) for value in values.values()
            )
            # Existing ciphertext belongs to the old password metadata. On initial
            # enable, protect every old plaintext secret with the newly enabled key.
            if not has_ciphertext and isinstance(prepared_settings, dict):
                loaded["cookie_encryption"] = copy.deepcopy(prepared_settings.get("cookie_encryption", {}))
                prepared_discord = prepared_settings.get("discord_control")
                protecting = bool(self._get_cookie_encryption_settings(prepared_settings).get("enabled"))
                if protecting and token and isinstance(prepared_discord, dict) and not prepared_discord.get("token"):
                    loaded["discord_control"]["token"] = ""
                prepared_credentials = prepared_settings.get("credentials") or {}
                for name, value in list(values.items()):
                    if protecting and value and name in prepared_credentials and not prepared_credentials[name]:
                        values[name] = ""
            protected = self._prepare_settings_for_save(loaded)
            if protected is None:
                return
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_path = self.backup_dir / f"{self.settings_file.stem}_{timestamp}.json"
            self._safe_write_json(backup_path, protected)
            self._cleanup_old_backups(self.settings_file.stem)
        except Exception:
            pass

    def _cleanup_old_backups(self, file_stem):
        try:
            pattern = f"{file_stem}_*.json"
            backups = sorted(self.backup_dir.glob(pattern), key=lambda x: x.stat().st_mtime, reverse=True)

            for backup in backups[10:]:
                backup.unlink()
        except Exception as e:
            pass

    def _safe_write_json(self, file_path, data):
        file_path = Path(file_path)
        temp_path = file_path.with_name(f"{file_path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex}.tmp")

        with self._json_write_lock:
            try:
                with open(temp_path, 'w', encoding='utf-8') as f:
                    json.dump(data, f, indent=2, ensure_ascii=False)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except Exception:
                        pass

                os.replace(str(temp_path), str(file_path))
                return True
            except Exception:
                try:
                    if temp_path.exists():
                        temp_path.unlink()
                except Exception:
                    pass
                raise

    @staticmethod
    def _cookie_rotation_digest(payload: dict) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _sync_config_directory(self) -> None:
        # The JSON files are fsynced before replacement. Flush directory metadata
        # too where the platform supports it, especially around journal creation.
        try:
            fd = os.open(self.config_dir, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _validate_cookie_rotation_journal(self, journal: object) -> Tuple[dict, dict]:
        if not isinstance(journal, dict) or journal.get("version") != 1:
            raise ValueError("Invalid pending password change record.")
        users = journal.get("users")
        settings = journal.get("settings")
        if not isinstance(users, dict) or not isinstance(settings, dict):
            raise ValueError("Invalid pending password change payload.")
        if journal.get("users_sha256") != self._cookie_rotation_digest(users):
            raise ValueError("Pending users payload is damaged.")
        if journal.get("settings_sha256") != self._cookie_rotation_digest(settings):
            raise ValueError("Pending settings payload is damaged.")
        meta = users.get(_COOKIE_ENC_META_KEY)
        cfg = settings.get("cookie_encryption")
        if not isinstance(meta, dict) or not isinstance(cfg, dict) or not meta.get("enabled") or not cfg.get("enabled"):
            raise ValueError("Pending password change has no encryption metadata.")
        for field in ("version", "kdf_salt", "kdf_iters", "verifier"):
            if not meta.get(field) or meta.get(field) != cfg.get(field):
                raise ValueError("Pending password change has mismatched encryption metadata.")
        for uid, info in users.items():
            if uid == _COOKIE_ENC_META_KEY or not isinstance(info, dict):
                continue
            cookie = str(info.get("cookie") or "")
            if cookie and not cookie.startswith(_COOKIE_ENC_PREFIX_V2):
                raise ValueError("Pending password change contains a plaintext cookie.")
        discord = settings.get("discord_control")
        if isinstance(discord, dict):
            token = str(discord.get("token") or "")
            if token and not self._is_discord_token_encrypted(token):
                raise ValueError("Pending password change contains a plaintext Discord token.")
            if _DISCORD_TOKEN_HIDDEN_SENTINEL in discord:
                raise ValueError("Pending password change contains a hidden token marker.")
        credentials = settings.get("credentials") or {}
        if _CREDENTIAL_HIDDEN in credentials:
            raise ValueError("Pending password change contains hidden credentials.")
        for value in credentials.values():
            if value and not str(value).startswith(_CREDENTIAL_ENC_PREFIX):
                raise ValueError("Pending password change contains a plaintext credential.")
        return users, settings

    def _recover_pending_cookie_password_change(self) -> bool:
        if not self.cookie_rotation_journal_file.exists():
            return True
        try:
            with self._json_write_lock:
                if not self.cookie_rotation_journal_file.exists():
                    return True
                # Until both files match the new key, no old in-memory key may be used.
                self._set_cookie_entropy(None)
                with open(self.cookie_rotation_journal_file, "r", encoding="utf-8") as f:
                    journal = json.load(f)
                users, settings = self._validate_cookie_rotation_journal(journal)
                if not self._safe_write_json(self.users_file, users):
                    raise OSError("Could not write users.json during password change recovery.")
                if not self._safe_write_json(self.settings_file, settings):
                    raise OSError("Could not write settings.json during password change recovery.")
                self._sync_config_directory()
                self.cookie_rotation_journal_file.unlink()
                self._sync_config_directory()
                self._users_file_cookie_meta = dict(users[_COOKIE_ENC_META_KEY])
                self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(users)
                self._settings_raw_encrypted_discord_token = ""
                self._users_cache_mtime = -1
                self._settings_cache_mtime = -1
                self._raw_cookie_cache = {}
            return True
        except Exception as e:
            self._set_cookie_error(f"Cannot finish pending cookie password change: {e}")
            return False

    def _require_cookie_password_change_recovered(self) -> None:
        if not getattr(self, "cookie_rotation_journal_file", None):
            return
        if not self._recover_pending_cookie_password_change():
            raise RuntimeError(self.get_cookie_error())
    # ADD this helper anywhere inside the class
    def _deep_update(self, base: dict, updates: dict):
        """Recursive dict.update so nested keys survive partial files."""
        for k, v in updates.items():
            if isinstance(v, dict) and isinstance(base.get(k), dict):
                base[k] = self._deep_update(base[k], v)
            else:
                base[k] = v
        return base

    @classmethod
    def _get_cookie_unlock_token(cls) -> int:
        with cls._cookie_entropy_lock:
            return cls._cookie_unlock_token

    @classmethod
    def _set_cookie_entropy(cls, entropy: Optional[bytes]) -> None:
        with cls._cookie_entropy_lock:
            cls._cookie_entropy = entropy
            cls._cookie_unlock_token += 1

    @classmethod
    def _get_cookie_entropy(cls) -> Optional[bytes]:
        with cls._cookie_entropy_lock:
            return cls._cookie_entropy

    @classmethod
    def is_cookie_unlocked(cls) -> bool:
        return cls._get_cookie_entropy() is not None

    def _set_cookie_error(self, message: str) -> None:
        self._cookie_last_error = str(message or "")

    def get_cookie_error(self) -> str:
        return str(self._cookie_last_error or "")

    def cookie_encryption_available(self) -> bool:
        return bool(_BCRYPT_AVAILABLE)

    def _split_users_payload(self, payload: object) -> Tuple[dict, dict]:
        meta: dict = {}
        users: dict = {}
        if isinstance(payload, dict):
            users = dict(payload)
            meta_val = users.pop(_COOKIE_ENC_META_KEY, None)
            if isinstance(meta_val, dict):
                meta = dict(meta_val)
        return meta, users

    def _merge_users_payload(self, users_data: dict, meta: Optional[dict]) -> dict:
        payload = dict(users_data or {})
        if isinstance(meta, dict) and meta:
            payload[_COOKIE_ENC_META_KEY] = dict(meta)
        return payload

    def _prime_users_file_cookie_encryption_meta(self) -> None:
        try:
            self._users_file_cookie_meta = {}
            self._users_file_has_encrypted_cookies = False
            if not getattr(self, "users_file", None) or not self.users_file.exists():
                return
            with open(self.users_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            meta, users = self._split_users_payload(loaded)
            self._users_file_cookie_meta = dict(meta) if isinstance(meta, dict) else {}
            formatted = self._ensure_new_format(users if isinstance(users, dict) else {})
            self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(formatted)
        except Exception:
            self._users_file_cookie_meta = {}
            self._users_file_has_encrypted_cookies = False

    def _build_cookie_file_meta(self, cfg: Optional[dict] = None) -> dict:
        src = cfg if isinstance(cfg, dict) else self._get_cookie_encryption_settings()
        existing = self._users_file_cookie_meta if isinstance(self._users_file_cookie_meta, dict) else {}
        meta: dict = {}
        if bool(src.get("enabled", False)):
            meta["enabled"] = True
        try:
            meta["version"] = int(src.get("version") or existing.get("version") or 2)
        except Exception:
            meta["version"] = int(existing.get("version") or 2)
        salt = str(src.get("kdf_salt") or existing.get("kdf_salt") or "")
        if salt:
            meta["kdf_salt"] = salt
        try:
            iters_val = src.get("kdf_iters", existing.get("kdf_iters"))
            if iters_val is not None and str(iters_val).strip() != "":
                meta["kdf_iters"] = int(iters_val)
        except Exception:
            pass
        verifier = str(src.get("verifier") or existing.get("verifier") or "")
        if verifier:
            meta["verifier"] = verifier
        return meta

    def _get_cookie_encryption_settings(self, settings: Optional[dict] = None) -> dict:
        base = settings if isinstance(settings, dict) else (self.peek_settings() or {})
        defaults = self.default_settings.get("cookie_encryption", {})
        cfg = base.get("cookie_encryption", {})
        out = dict(defaults) if isinstance(defaults, dict) else {}
        if isinstance(cfg, dict):
            out.update(cfg)

        meta = self._users_file_cookie_meta if isinstance(self._users_file_cookie_meta, dict) else {}
        if isinstance(meta, dict) and meta:
            if meta.get("enabled") is True:
                out["enabled"] = True
            if meta.get("kdf_salt"):
                out["kdf_salt"] = str(meta.get("kdf_salt") or "")
            if meta.get("kdf_iters") is not None and str(meta.get("kdf_iters")).strip() != "":
                try:
                    out["kdf_iters"] = int(meta.get("kdf_iters"))
                except Exception:
                    pass
            if meta.get("verifier"):
                out["verifier"] = str(meta.get("verifier") or "")
            if meta.get("version") is not None and str(meta.get("version")).strip() != "":
                try:
                    out["version"] = int(meta.get("version"))
                except Exception:
                    pass

        if not bool(out.get("enabled", False)) and bool(getattr(self, "_users_file_has_encrypted_cookies", False)):
            out["enabled"] = True
        return out

    def cookie_encryption_enabled(self) -> bool:
        return bool(self._get_cookie_encryption_settings().get("enabled", False))

    def cookie_encryption_prompted(self) -> bool:
        cfg = self._get_cookie_encryption_settings()
        if bool(cfg.get("enabled", False)):
            return True
        return bool(cfg.get("prompted", False))

    def set_cookie_encryption_prompted(self, prompted: bool) -> bool:
        settings = self.load_settings()
        cfg = self._get_cookie_encryption_settings(settings)
        cfg["prompted"] = bool(prompted)
        settings["cookie_encryption"] = cfg
        return bool(self.save_settings(settings))

    def update_cookie_encryption_settings(self, **updates) -> bool:
        settings = self.load_settings()
        cfg = self._get_cookie_encryption_settings(settings)
        cfg.update(updates)
        settings["cookie_encryption"] = cfg
        return bool(self.save_settings(settings))

    def _derive_cookie_entropy(self, password: str, cfg: dict) -> Optional[bytes]:
        if not password:
            self._set_cookie_error("Password is required.")
            return None
        salt_b64 = str(cfg.get("kdf_salt") or "")
        if not salt_b64:
            self._set_cookie_error("Missing encryption salt.")
            return None
        try:
            salt = base64.b64decode(salt_b64, validate=True)
        except Exception:
            self._set_cookie_error("Invalid encryption salt.")
            return None
        if len(salt) != _COOKIE_KDF_SALT_LEN:
            self._set_cookie_error("Invalid encryption salt.")
            return None
        try:
            iters = int(cfg.get("kdf_iters"))
        except Exception:
            self._set_cookie_error("Invalid key derivation settings.")
            return None
        if not _COOKIE_KDF_ITERS_MIN <= iters <= _COOKIE_KDF_ITERS_MAX:
            self._set_cookie_error("Invalid key derivation settings.")
            return None
        try:
            return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
        except Exception as e:
            self._set_cookie_error(f"Failed to derive key: {e}")
            return None

    def _encrypt_bytes_v2(
        self,
        data: bytes,
        entropy: bytes,
        *,
        aad: bytes = _COOKIE_GCM_AAD,
        label: str = "Cookie",
    ) -> Optional[bytes]:
        if not _BCRYPT_AVAILABLE:
            self._set_cookie_error(f"{label} encryption is not available on this system.")
            return None
        try:
            nonce = os.urandom(_COOKIE_GCM_NONCE_LEN)
            ciphertext, tag = _cng_aes_gcm_encrypt(key=entropy, nonce=nonce, plaintext=data, aad=aad)
            return nonce + tag + ciphertext
        except Exception as e:
            self._set_cookie_error(f"{label} encryption failed: {e}")
            return None

    def _decrypt_bytes_v2(
        self,
        data: bytes,
        entropy: bytes,
        *,
        aad: bytes = _COOKIE_GCM_AAD,
        label: str = "Cookie",
    ) -> Optional[bytes]:
        if not _BCRYPT_AVAILABLE:
            self._set_cookie_error(f"{label} decryption is not available on this system.")
            return None
        blob = bytes(data or b"")
        if len(blob) < (_COOKIE_GCM_NONCE_LEN + _COOKIE_GCM_TAG_LEN):
            self._set_cookie_error(f"Invalid encrypted {label.lower()} data.")
            return None
        nonce = blob[:_COOKIE_GCM_NONCE_LEN]
        tag = blob[_COOKIE_GCM_NONCE_LEN:_COOKIE_GCM_NONCE_LEN + _COOKIE_GCM_TAG_LEN]
        ciphertext = blob[_COOKIE_GCM_NONCE_LEN + _COOKIE_GCM_TAG_LEN:]
        try:
            return _cng_aes_gcm_decrypt(key=entropy, nonce=nonce, ciphertext=ciphertext, tag=tag, aad=aad)
        except Exception:
            self._set_cookie_error(f"Incorrect password or corrupted encrypted {label.lower()} data.")
            return None

    def _make_cookie_verifier(self, entropy: bytes, cfg: dict) -> Optional[str]:
        blob = self._encrypt_bytes_v2(_COOKIE_ENC_SENTINEL.encode("utf-8"), entropy)
        if blob is None:
            return None
        return base64.b64encode(blob).decode("ascii")

    def _verify_cookie_verifier(self, entropy: bytes, cfg: dict) -> bool:
        verifier_b64 = str(cfg.get("verifier") or "")
        if not verifier_b64:
            self._set_cookie_error("Missing cookie verifier.")
            return False
        try:
            blob = base64.b64decode(verifier_b64, validate=True)
        except Exception:
            self._set_cookie_error("Invalid cookie verifier.")
            return False
        plain = self._decrypt_bytes_v2(blob, entropy)
        if plain is None:
            return False
        try:
            return plain.decode("utf-8") == _COOKIE_ENC_SENTINEL
        except Exception:
            return False

    def _is_cookie_encrypted(self, value: str) -> bool:
        raw = str(value or "")
        return raw.startswith(_COOKIE_ENC_PREFIX_V1) or raw.startswith(_COOKIE_ENC_PREFIX_V2)

    def _encrypt_cookie_value(self, value: str, entropy: bytes) -> Optional[str]:
        if not value:
            return ""
        if self._is_cookie_encrypted(value):
            return value
        blob = self._encrypt_bytes_v2(value.encode("utf-8"), entropy)
        if blob is None:
            return None
        return _COOKIE_ENC_PREFIX_V2 + base64.b64encode(blob).decode("ascii")

    def _decrypt_cookie_value(self, value: str, entropy: bytes) -> Optional[str]:
        if not value:
            return ""
        raw = str(value or "")
        if raw.startswith(_COOKIE_ENC_PREFIX_V2):
            b64 = raw[len(_COOKIE_ENC_PREFIX_V2):]
            try:
                blob = base64.b64decode(b64, validate=True)
            except Exception:
                self._set_cookie_error("Invalid encrypted cookie data.")
                return None
            plain = self._decrypt_bytes_v2(blob, entropy)
            if plain is None:
                return None
            try:
                return plain.decode("utf-8")
            except Exception:
                return plain.decode("utf-8", errors="replace")

        if raw.startswith(_COOKIE_ENC_PREFIX_V1):
            self._set_cookie_error(
                "Legacy cookie encryption is no longer supported. Use Cookie Encryption -> Reset (Clear Cookies)."
            )
            return None

        return value

    def _is_discord_token_encrypted(self, value: object) -> bool:
        return str(value or "").startswith(_DISCORD_TOKEN_ENC_PREFIX)

    def _encrypt_discord_token_value(self, value: str, entropy: bytes) -> Optional[str]:
        token = str(value or "")
        if not token:
            return ""
        if self._is_discord_token_encrypted(token):
            return token
        blob = self._encrypt_bytes_v2(
            token.encode("utf-8"),
            entropy,
            aad=_DISCORD_TOKEN_GCM_AAD,
            label="Discord token",
        )
        if blob is None:
            return None
        return _DISCORD_TOKEN_ENC_PREFIX + base64.b64encode(blob).decode("ascii")

    def _decrypt_discord_token_value(self, value: str, entropy: bytes) -> Optional[str]:
        token = str(value or "")
        if not token:
            return ""
        if not token.startswith(_DISCORD_TOKEN_ENC_PREFIX):
            return token
        b64 = token[len(_DISCORD_TOKEN_ENC_PREFIX):]
        try:
            blob = base64.b64decode(b64, validate=True)
        except Exception:
            self._set_cookie_error("Invalid encrypted Discord token data.")
            return None
        plain = self._decrypt_bytes_v2(
            blob,
            entropy,
            aad=_DISCORD_TOKEN_GCM_AAD,
            label="Discord token",
        )
        if plain is None:
            return None
        try:
            return plain.decode("utf-8")
        except Exception:
            return plain.decode("utf-8", errors="replace")

    def _raw_encrypted_discord_token_from_disk(self) -> str:
        try:
            if not self.settings_file.exists():
                return ""
            with open(self.settings_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            if not isinstance(loaded, dict):
                return ""
            discord_cfg = loaded.get("discord_control")
            if not isinstance(discord_cfg, dict):
                return ""
            token = str(discord_cfg.get("token") or "")
            return token if self._is_discord_token_encrypted(token) else ""
        except Exception:
            return ""

    def _apply_cookie_encryption_on_settings_load(self, settings_data: dict) -> dict:
        data = copy.deepcopy(settings_data or {})
        data = self._load_settings_credentials(data)
        discord_cfg = data.get("discord_control")
        if not isinstance(discord_cfg, dict):
            return data
        discord_cfg.pop(_DISCORD_TOKEN_HIDDEN_SENTINEL, None)

        token = str(discord_cfg.get("token") or "")
        if not self._is_discord_token_encrypted(token):
            self._settings_raw_encrypted_discord_token = ""
            if token and self._get_cookie_encryption_settings(data).get("enabled", False) and self._get_cookie_entropy() is None:
                discord_cfg["token"] = ""
                discord_cfg[_DISCORD_TOKEN_HIDDEN_SENTINEL] = True
            return data

        self._settings_raw_encrypted_discord_token = token
        cfg = self._get_cookie_encryption_settings(data)
        if not bool(cfg.get("enabled", False)):
            discord_cfg["token"] = ""
            discord_cfg[_DISCORD_TOKEN_HIDDEN_SENTINEL] = True
            return data

        entropy = self._get_cookie_entropy()
        if entropy is None:
            discord_cfg["token"] = ""
            discord_cfg[_DISCORD_TOKEN_HIDDEN_SENTINEL] = True
            return data

        decrypted = self._decrypt_discord_token_value(token, entropy)
        if decrypted is None:
            discord_cfg["token"] = ""
            discord_cfg[_DISCORD_TOKEN_HIDDEN_SENTINEL] = True
        else:
            discord_cfg["token"] = decrypted
        return data

    def _prepare_settings_for_save(self, settings_data: dict) -> Optional[dict]:
        data = copy.deepcopy(settings_data or {})
        data = self._save_settings_credentials(data)
        if data is None:
            return None
        discord_cfg = data.get("discord_control")
        if not isinstance(discord_cfg, dict):
            return data

        hidden_token = bool(discord_cfg.pop(_DISCORD_TOKEN_HIDDEN_SENTINEL, False))
        token = str(discord_cfg.get("token") or "")
        cfg = self._get_cookie_encryption_settings(data)
        if not bool(cfg.get("enabled", False)):
            return data

        entropy = self._get_cookie_entropy()
        if entropy is None:
            raw_encrypted = (
                str(getattr(self, "_settings_raw_encrypted_discord_token", "") or "")
                or self._raw_encrypted_discord_token_from_disk()
            )
            if self._is_discord_token_encrypted(token):
                discord_cfg["token"] = token
                self._settings_raw_encrypted_discord_token = token
                return data
            if token:
                self._set_cookie_error("Cookies are locked. Unlock to save the Discord bot token.")
                return None
            if hidden_token and not raw_encrypted:
                self._set_cookie_error("Unlock to protect the Discord bot token before saving settings.")
                return None
            discord_cfg["token"] = raw_encrypted
            return data

        if not token:
            raw_encrypted = (
                str(getattr(self, "_settings_raw_encrypted_discord_token", "") or "")
                or self._raw_encrypted_discord_token_from_disk()
            )
            if hidden_token and raw_encrypted:
                discord_cfg["token"] = raw_encrypted
                self._settings_raw_encrypted_discord_token = raw_encrypted
                return data
            if hidden_token:
                self._set_cookie_error("Unlock to protect the Discord bot token before saving settings.")
                return None
            self._settings_raw_encrypted_discord_token = ""
            return data
        if self._is_discord_token_encrypted(token):
            if self._decrypt_discord_token_value(token, entropy) is None:
                return None
            self._settings_raw_encrypted_discord_token = token
            return data
        encrypted = self._encrypt_discord_token_value(token, entropy)
        if encrypted is None:
            return None
        discord_cfg["token"] = encrypted
        self._settings_raw_encrypted_discord_token = encrypted
        return data

    def _encrypt_credential(self, name: str, value: str, entropy: bytes) -> Optional[str]:
        if not value:
            return ""
        blob = self._encrypt_bytes_v2(
            value.encode("utf-8"), entropy,
            aad=("JARAM_CREDENTIAL_v1:" + name).encode("utf-8"), label="Credential",
        )
        return None if blob is None else _CREDENTIAL_ENC_PREFIX + base64.b64encode(blob).decode("ascii")

    def _decrypt_credential(self, name: str, value: str, entropy: bytes) -> Optional[str]:
        if not value.startswith(_CREDENTIAL_ENC_PREFIX):
            return value
        try:
            blob = base64.b64decode(value[len(_CREDENTIAL_ENC_PREFIX):], validate=True)
        except ValueError:
            self._set_cookie_error("Invalid encrypted credential.")
            return None
        plain = self._decrypt_bytes_v2(
            blob, entropy, aad=("JARAM_CREDENTIAL_v1:" + name).encode("utf-8"), label="Credential",
        )
        return None if plain is None else plain.decode("utf-8")

    def _raw_credentials_from_disk(self) -> dict:
        try:
            loaded = json.loads(self.settings_file.read_text(encoding="utf-8"))
            values = loaded.get("credentials")
            return values if isinstance(values, dict) else {}
        except (OSError, ValueError, AttributeError):
            return {}

    def _load_settings_credentials(self, data: dict) -> dict:
        values = data.get("credentials")
        if not isinstance(values, dict):
            return data
        values.pop(_CREDENTIAL_HIDDEN, None)
        hidden = []
        entropy = self._get_cookie_entropy()
        enabled = bool(self._get_cookie_encryption_settings(data).get("enabled"))
        for name, raw in list(values.items()):
            value = str(raw or "")
            encrypted = value.startswith(_CREDENTIAL_ENC_PREFIX)
            if encrypted:
                plain = self._decrypt_credential(name, value, entropy) if enabled and entropy is not None else None
                values[name] = plain or ""
                if plain is None:
                    hidden.append(name)
            elif value and enabled and entropy is None:
                values[name] = ""
                hidden.append(name)
        if hidden:
            values[_CREDENTIAL_HIDDEN] = hidden
        return data

    def _save_settings_credentials(self, data: dict) -> Optional[dict]:
        values = data.get("credentials")
        if not isinstance(values, dict):
            return data
        hidden = set(values.pop(_CREDENTIAL_HIDDEN, []) or [])
        enabled = bool(self._get_cookie_encryption_settings(data).get("enabled"))
        entropy = self._get_cookie_entropy()
        raw_values = self._raw_credentials_from_disk() if hidden or (enabled and entropy is None) else {}
        for name, raw in list(values.items()):
            value = str(raw or "")
            if name in hidden and not value:
                value = str(raw_values.get(name) or "")
                if not value.startswith(_CREDENTIAL_ENC_PREFIX):
                    self._set_cookie_error("Unlock encryption before saving protected credentials.")
                    return None
            if not enabled:
                if value.startswith(_CREDENTIAL_ENC_PREFIX):
                    value = self._decrypt_credential(name, value, entropy) if entropy is not None else None
                    if value is None:
                        self._set_cookie_error("Unlock encryption before decrypting credentials.")
                        return None
                values[name] = value
            elif value.startswith(_CREDENTIAL_ENC_PREFIX):
                if entropy is not None and self._decrypt_credential(name, value, entropy) is None:
                    return None
                values[name] = value
            elif value:
                if entropy is None:
                    self._set_cookie_error("Unlock encryption before saving credentials.")
                    return None
                encrypted = self._encrypt_credential(name, value, entropy)
                if encrypted is None:
                    return None
                values[name] = encrypted
            else:
                values[name] = ""
        return data

    def _users_data_has_encrypted_cookies(self, users_data: dict) -> bool:
        for info in (users_data or {}).values():
            if not isinstance(info, dict):
                continue
            if self._is_cookie_encrypted(str(info.get("cookie") or "")):
                return True
        return False

    def _encrypt_users_cookies(self, users_data: dict, entropy: bytes) -> Optional[dict]:
        data = copy.deepcopy(users_data or {})
        for uid, info in data.items():
            if not isinstance(info, dict):
                continue
            cookie = str(info.get("cookie") or "")
            if not cookie:
                continue
            if self._is_cookie_encrypted(cookie):
                # An encrypted value from another store must never be silently
                # copied into a store using this key.
                if self._decrypt_cookie_value(cookie, entropy) is None:
                    return None
                continue
            encrypted = self._encrypt_cookie_value(cookie, entropy)
            if encrypted is None:
                return None
            info["cookie"] = encrypted
        return data

    def _decrypt_users_cookies(self, users_data: dict, entropy: bytes, *, blank_on_fail: bool) -> Optional[dict]:
        data = copy.deepcopy(users_data or {})
        for uid, info in data.items():
            if not isinstance(info, dict):
                continue
            cookie = str(info.get("cookie") or "")
            if not cookie:
                continue
            decrypted = self._decrypt_cookie_value(cookie, entropy)
            if decrypted is None:
                if blank_on_fail:
                    info["cookie"] = ""
                    continue
                return None
            info["cookie"] = decrypted
        return data

    def _load_users_raw_from_disk(self) -> dict:
        self._require_cookie_password_change_recovered()
        try:
            if self.users_file.exists():
                with open(self.users_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                meta, users = self._split_users_payload(loaded)
                self._users_file_cookie_meta = dict(meta) if isinstance(meta, dict) else {}
                formatted = self._ensure_new_format(users if isinstance(users, dict) else {})
                self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(formatted)
                return formatted
        except Exception:
            pass
        self._users_file_cookie_meta = {}
        self._users_file_has_encrypted_cookies = False
        return {}

    def _extract_raw_cookie_map(self, users_data: dict) -> dict:
        out: dict = {}
        for uid, info in (users_data or {}).items():
            if not isinstance(info, dict):
                continue
            out[str(uid)] = str(info.get("cookie") or "")
        return out

    def _update_raw_cookie_cache(self, users_data: dict) -> None:
        try:
            self._raw_cookie_cache = self._extract_raw_cookie_map(users_data)
        except Exception:
            self._raw_cookie_cache = {}

    def _apply_cookie_encryption_on_load(self, users_data: dict) -> dict:
        data = copy.deepcopy(users_data or {})
        self._update_raw_cookie_cache(data)
        cfg = self._get_cookie_encryption_settings()
        if not cfg.get("enabled", False):
            return data
        entropy = self._get_cookie_entropy()
        for uid, info in data.items():
            if not isinstance(info, dict):
                continue
            cookie = str(info.get("cookie") or "")
            if not cookie:
                continue
            if entropy is None:
                info["cookie"] = ""
                continue
            if self._is_cookie_encrypted(cookie):
                decrypted = self._decrypt_cookie_value(cookie, entropy)
                info["cookie"] = decrypted if decrypted is not None else ""
        return data

    def _write_users_backup_from_data(self, data: dict) -> None:
        try:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_name = f"{self.users_file.stem}_{timestamp}.json"
            backup_path = self.backup_dir / backup_name
            payload = data
            if self.cookie_encryption_enabled():
                meta = self._build_cookie_file_meta()
                payload = self._merge_users_payload(data, meta)
            self._safe_write_json(backup_path, payload)
            self._cleanup_old_backups(self.users_file.stem)
        except Exception:
            pass

    def _iter_users_backup_files(self) -> List[Path]:
        try:
            pattern = f"{self.users_file.stem}_*.json"
            return sorted(self.backup_dir.glob(pattern), key=lambda p: p.stat().st_mtime)
        except Exception:
            return []

    def _iter_settings_backup_files(self) -> List[Path]:
        try:
            pattern = f"{self.settings_file.stem}_*.json"
            return sorted(self.backup_dir.glob(pattern), key=lambda p: p.stat().st_mtime)
        except Exception:
            return []

    def encrypt_existing_users_backups(self, entropy: Optional[bytes] = None) -> Optional[Tuple[int, int, int]]:
        """
        Encrypt plaintext cookie values inside existing users_*.json backups in the backups folder.

        Returns (scanned_files, updated_files, failed_files) on success, or None on hard failure.
        """
        self._set_cookie_error("")
        if entropy is None:
            entropy = self._get_cookie_entropy()
        if entropy is None:
            self._set_cookie_error("Cookies are locked. Unlock first.")
            return None

        scanned = 0
        updated = 0
        failed = 0

        for backup_path in self._iter_users_backup_files():
            scanned += 1
            try:
                with open(backup_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
            except Exception:
                failed += 1
                continue
            if not isinstance(loaded, dict):
                continue

            file_meta, users = self._split_users_payload(loaded)
            data = self._ensure_new_format(users if isinstance(users, dict) else {})

            sample_encrypted = None
            for info in (data or {}).values():
                if not isinstance(info, dict):
                    continue
                cookie = str(info.get("cookie") or "")
                if cookie and self._is_cookie_encrypted(cookie):
                    sample_encrypted = cookie
                    break

            # Avoid mixing keys: if the backup already contains encrypted cookies,
            # only modify it if those cookies are decryptable with the current key.
            if sample_encrypted is not None and self._decrypt_cookie_value(sample_encrypted, entropy) is None:
                failed += 1
                continue

            modified = False
            file_failed = False
            for uid, info in (data or {}).items():
                if not isinstance(info, dict):
                    continue
                cookie = str(info.get("cookie") or "")
                if not cookie or self._is_cookie_encrypted(cookie):
                    continue
                encrypted = self._encrypt_cookie_value(cookie, entropy)
                if encrypted is None:
                    file_failed = True
                    break
                info["cookie"] = encrypted
                modified = True

            if file_failed:
                failed += 1
                continue

            needs_meta = False
            if modified:
                needs_meta = True
            elif sample_encrypted is not None:
                if not (isinstance(file_meta, dict) and file_meta.get("kdf_salt") and file_meta.get("verifier")):
                    needs_meta = True

            if not modified and not needs_meta:
                continue
            try:
                payload = data
                if modified or needs_meta:
                    meta = self._build_cookie_file_meta()
                    payload = self._merge_users_payload(data, meta)
                self._safe_write_json(backup_path, payload)
                updated += 1
            except Exception as e:
                self._set_cookie_error(f"Failed to write backup {backup_path.name}: {e}")
                failed += 1

        return scanned, updated, failed

    def _convert_settings_backups(self, entropy, *, decrypt=False):
        self._set_cookie_error("")
        entropy = entropy if entropy is not None else self._get_cookie_entropy()
        if entropy is None:
            self._set_cookie_error("Cookies are locked. Unlock first.")
            return None
        scanned = updated = skipped = failed = 0
        for backup_path in self._iter_settings_backup_files():
            scanned += 1
            try:
                loaded = json.loads(backup_path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    continue
                slots = []
                discord_cfg = loaded.get("discord_control")
                if isinstance(discord_cfg, dict):
                    slots.append((discord_cfg, "token", _DISCORD_TOKEN_ENC_PREFIX,
                                  self._decrypt_discord_token_value if decrypt else self._encrypt_discord_token_value))
                credentials = loaded.get("credentials") or {}
                for name in credentials:
                    if name != _CREDENTIAL_HIDDEN:
                        convert = self._decrypt_credential if decrypt else self._encrypt_credential
                        slots.append((credentials, name, _CREDENTIAL_ENC_PREFIX,
                                      lambda value, key, name=name, convert=convert: convert(name, value, key)))
                changed = False
                for container, name, prefix, convert in slots:
                    value = str(container.get(name) or "")
                    if not value or value.startswith(prefix) != decrypt:
                        continue
                    converted = convert(value, entropy)
                    if converted is None:
                        if decrypt:
                            skipped += 1
                        else:
                            failed += 1
                        continue
                    container[name] = converted
                    changed = True
                if changed:
                    self._safe_write_json(backup_path, loaded)
                    updated += 1
            except Exception:
                failed += 1
        return (scanned, updated, skipped, failed) if decrypt else (scanned, updated, failed)

    def encrypt_existing_settings_backups(self, entropy=None):
        return self._convert_settings_backups(entropy)

    def decrypt_existing_settings_backups(self, entropy=None):
        return self._convert_settings_backups(entropy, decrypt=True)

    def decrypt_existing_users_backups(self, entropy: Optional[bytes] = None) -> Optional[Tuple[int, int, int, int]]:
        """
        Decrypt encrypted cookie values inside existing users_*.json backups in the backups folder.

        Returns (scanned_files, updated_files, skipped_files, failed_files) on success, or None on hard failure.
        """
        self._set_cookie_error("")
        if entropy is None:
            entropy = self._get_cookie_entropy()
        if entropy is None:
            self._set_cookie_error("Cookies are locked. Unlock first.")
            return None

        scanned = 0
        updated = 0
        skipped = 0
        failed = 0

        for backup_path in self._iter_users_backup_files():
            scanned += 1
            try:
                with open(backup_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
            except Exception:
                failed += 1
                continue
            if not isinstance(loaded, dict):
                continue

            file_meta, users = self._split_users_payload(loaded)
            data = self._ensure_new_format(users if isinstance(users, dict) else {})
            meta_present = bool(file_meta)
            modified = False
            file_skipped = False
            for uid, info in (data or {}).items():
                if not isinstance(info, dict):
                    continue
                cookie = str(info.get("cookie") or "")
                if not cookie or not self._is_cookie_encrypted(cookie):
                    continue
                decrypted = self._decrypt_cookie_value(cookie, entropy)
                if decrypted is None:
                    file_skipped = True
                    break
                info["cookie"] = decrypted
                modified = True

            if file_skipped:
                skipped += 1
                continue
            if not modified and not meta_present:
                continue
            try:
                self._safe_write_json(backup_path, data)
                updated += 1
            except Exception as e:
                self._set_cookie_error(f"Failed to write backup {backup_path.name}: {e}")
                failed += 1

        return scanned, updated, skipped, failed

    def _create_users_backup(self) -> None:
        if not self.users_file.exists():
            return
        cfg = self._get_cookie_encryption_settings()
        if not cfg.get("enabled", False):
            self._create_backup(self.users_file)
            return
        raw = self._load_users_raw_from_disk()
        if not raw:
            self._create_backup(self.users_file)
            return
        raw = self._ensure_new_format(raw)
        has_plaintext = any(
            isinstance(info, dict)
            and bool(cookie := str(info.get("cookie") or ""))
            and not self._is_cookie_encrypted(cookie)
            for info in raw.values()
        )
        entropy = self._get_cookie_entropy()
        if not has_plaintext:
            self._create_backup(self.users_file)
            return
        # A mixed file must be fully encrypted before it becomes a backup.
        if entropy is None:
            self._set_cookie_error("Cannot back up plaintext cookies while locked.")
            return
        encrypted = self._encrypt_users_cookies(raw, entropy)
        if encrypted is None:
            return
        self._write_users_backup_from_data(encrypted)

    def unlock_cookie_encryption(self, password: str) -> bool:
        self._set_cookie_error("")
        if not self._recover_pending_cookie_password_change():
            return False
        if not self.cookie_encryption_enabled():
            self._set_cookie_error("Cookie encryption is not enabled.")
            return False
        cfg = self._get_cookie_encryption_settings()
        version = 2
        try:
            version = int(cfg.get("version") or 2)
        except Exception:
            version = 2
        if version < 2:
            self._set_cookie_error(
                "Legacy cookie encryption is no longer supported. Use Cookie Encryption -> Reset (Clear Cookies)."
            )
            return False
        if not _BCRYPT_AVAILABLE:
            self._set_cookie_error("Cookie encryption is not available on this system.")
            return False
        entropy = self._derive_cookie_entropy(password, cfg)
        if entropy is None:
            return False
        if not self._verify_cookie_verifier(entropy, cfg):
            if not self.get_cookie_error():
                self._set_cookie_error("Incorrect password.")
            return False
        self._set_cookie_entropy(entropy)
        try:
            current_meta = self._users_file_cookie_meta if isinstance(self._users_file_cookie_meta, dict) else {}
            if not (current_meta.get("kdf_salt") and current_meta.get("verifier")) and self.users_file.exists():
                with open(self.users_file, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, dict):
                    _, users_payload = self._split_users_payload(loaded)
                    new_meta = self._build_cookie_file_meta(cfg)
                    self._users_file_cookie_meta = new_meta
                    self._users_file_has_encrypted_cookies = True
                    payload = self._merge_users_payload(users_payload if isinstance(users_payload, dict) else {}, new_meta)
                    self._safe_write_json(self.users_file, payload)
        except Exception:
            pass
        return True

    def lock_cookie_encryption(self) -> None:
        self._set_cookie_entropy(None)

    def enable_cookie_encryption(self, password: str) -> bool:
        self._set_cookie_error("")
        if not _BCRYPT_AVAILABLE:
            self._set_cookie_error("Cookie encryption is not available on this system.")
            return False
        if self.cookie_encryption_enabled():
            self._set_cookie_error("Cookie encryption is already enabled.")
            return False
        salt = os.urandom(_COOKIE_KDF_SALT_LEN)
        cfg = self._get_cookie_encryption_settings()
        cfg.update({
            "enabled": True,
            "prompted": True,
            "kdf_salt": base64.b64encode(salt).decode("ascii"),
            "kdf_iters": _COOKIE_KDF_ITERS_DEFAULT,
            "version": 2,
        })
        entropy = self._derive_cookie_entropy(password, cfg)
        if entropy is None:
            return False
        verifier = self._make_cookie_verifier(entropy, cfg)
        if verifier is None:
            return False
        cfg["verifier"] = verifier

        settings = self.load_settings()
        raw = self._load_users_raw_from_disk()
        raw = self._ensure_new_format(raw)
        encrypted = self._encrypt_users_cookies(raw, entropy)
        if encrypted is None:
            return False
        meta = self._build_cookie_file_meta(cfg)
        old_meta = dict(self._users_file_cookie_meta)
        users_file_existed = self.users_file.exists()
        old_payload = None
        if users_file_existed:
            try:
                with open(self.users_file, "r", encoding="utf-8") as f:
                    old_payload = json.load(f)
            except Exception as e:
                self._set_cookie_error(f"Failed to read users.json before enabling encryption: {e}")
                return False
        try:
            payload = self._merge_users_payload(encrypted, meta)
            self._safe_write_json(self.users_file, payload)
        except Exception as e:
            self._set_cookie_error(f"Failed to write users.json: {e}")
            return False
        self._users_file_cookie_meta = meta
        self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(encrypted)
        if raw:
            self._write_users_backup_from_data(encrypted)
        old_entropy = self._get_cookie_entropy()
        self._set_cookie_entropy(entropy)
        settings["cookie_encryption"] = cfg
        if not self.save_settings(settings):
            try:
                if users_file_existed:
                    self._safe_write_json(self.users_file, old_payload)
                else:
                    self.users_file.unlink()
                self._users_file_cookie_meta = old_meta
                self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(raw)
            except Exception as e:
                self._set_cookie_error(f"Failed to restore users.json after settings save failed: {e}")
                self._set_cookie_entropy(old_entropy)
                return False
            self._set_cookie_entropy(old_entropy)
            self._settings_raw_encrypted_discord_token = self._raw_encrypted_discord_token_from_disk()
            self._users_cache_mtime = -1
            self._settings_cache_mtime = -1
            self._set_cookie_error("Failed to save encryption settings.")
            return False
        try:
            with self._cache_lock:
                self._update_raw_cookie_cache(encrypted)
                self._users_cache = self._apply_cookie_encryption_on_load(copy.deepcopy(encrypted))
                self._users_cache_mtime = self._file_mtime(self.users_file)
                self._users_cache_unlock_token = self._get_cookie_unlock_token()
                self._invalidate_users_signatures_locked()
        except Exception:
            pass
        return True

    def disable_cookie_encryption(self) -> bool:
        self._set_cookie_error("")
        if not self.cookie_encryption_enabled():
            self._set_cookie_error("Cookie encryption is not enabled.")
            return False
        entropy = self._get_cookie_entropy()
        if entropy is None:
            self._set_cookie_error("Cookies are locked. Unlock first.")
            return False
        raw = self._load_users_raw_from_disk()
        raw = self._ensure_new_format(raw)
        decrypted = self._decrypt_users_cookies(raw, entropy, blank_on_fail=False)
        if decrypted is None:
            return False
        if raw:
            self._create_users_backup()

        try:
            self._users_file_cookie_meta = {}
            self._users_file_has_encrypted_cookies = False
            self._safe_write_json(self.users_file, decrypted)
        except Exception as e:
            self._set_cookie_error(f"Failed to write users.json: {e}")
            return False
        settings = self.load_settings()
        cfg = self._get_cookie_encryption_settings(settings)
        cfg.update({
            "enabled": False,
            "kdf_salt": "",
            "kdf_iters": _COOKIE_KDF_ITERS_DEFAULT,
            "verifier": "",
            "version": 2,
            "prompted": True,
        })
        settings["cookie_encryption"] = cfg
        if not self.save_settings(settings):
            self._set_cookie_error("Failed to save encryption settings.")
            return False

        self._set_cookie_entropy(None)
        try:
            with self._cache_lock:
                self._update_raw_cookie_cache(decrypted)
                self._users_cache = dict(decrypted or {})
                self._users_cache_mtime = self._file_mtime(self.users_file)
                self._users_cache_unlock_token = self._get_cookie_unlock_token()
                self._invalidate_users_signatures_locked()
        except Exception:
            pass
        return True

    def reset_cookie_encryption(self) -> bool:
        """
        Emergency recovery: disables cookie encryption without the password.

        Because the cookies can't be decrypted without the password, any encrypted
        cookie values are cleared.
        """
        self._set_cookie_error("")
        if not self.cookie_encryption_enabled():
            self._set_cookie_error("Cookie encryption is not enabled.")
            return False

        raw = self._load_users_raw_from_disk()
        raw = self._ensure_new_format(raw)
        cleaned = copy.deepcopy(raw or {})
        for uid, info in (cleaned or {}).items():
            if not isinstance(info, dict):
                continue
            cookie = str(info.get("cookie") or "")
            if self._is_cookie_encrypted(cookie):
                info["cookie"] = ""

        try:
            # Preserve the on-disk encrypted file for potential later recovery.
            self._create_backup(self.users_file)
        except Exception:
            pass

        try:
            self._users_file_cookie_meta = {}
            self._users_file_has_encrypted_cookies = False
            self._safe_write_json(self.users_file, cleaned)
        except Exception as e:
            self._set_cookie_error(f"Failed to write users.json: {e}")
            return False

        settings = self.load_settings()
        credentials = settings.get("credentials") or {}
        hidden = set(credentials.pop(_CREDENTIAL_HIDDEN, []) or [])
        for name, value in list(credentials.items()):
            if name in hidden or str(value or "").startswith(_CREDENTIAL_ENC_PREFIX):
                credentials[name] = ""
        cfg = self._get_cookie_encryption_settings(settings)
        cfg.update({
            "enabled": False,
            "kdf_salt": "",
            "kdf_iters": _COOKIE_KDF_ITERS_DEFAULT,
            "verifier": "",
            "version": 2,
            "prompted": True,
        })
        settings["cookie_encryption"] = cfg
        if not self.save_settings(settings):
            self._set_cookie_error("Failed to save encryption settings.")
            return False

        self._set_cookie_entropy(None)
        try:
            with self._cache_lock:
                self._update_raw_cookie_cache(cleaned)
                self._users_cache = dict(cleaned or {})
                self._users_cache_mtime = self._file_mtime(self.users_file)
                self._users_cache_unlock_token = self._get_cookie_unlock_token()
                self._invalidate_users_signatures_locked()
        except Exception:
            pass
        return True

    def change_cookie_encryption_password(self, new_password: str) -> bool:
        self._set_cookie_error("")
        if not self._recover_pending_cookie_password_change():
            return False
        if not self.cookie_encryption_enabled():
            self._set_cookie_error("Cookie encryption is not enabled.")
            return False
        entropy = self._get_cookie_entropy()
        if entropy is None:
            self._set_cookie_error("Cookies are locked. Unlock first.")
            return False
        raw = self._load_users_raw_from_disk()
        raw = self._ensure_new_format(raw)
        decrypted = self._decrypt_users_cookies(raw, entropy, blank_on_fail=False)
        if decrypted is None:
            return False
        # Read the token before changing the key or file metadata.
        settings = self.load_settings()
        discord_cfg = settings.get("discord_control")
        if isinstance(discord_cfg, dict):
            if discord_cfg.get(_DISCORD_TOKEN_HIDDEN_SENTINEL):
                self._set_cookie_error("Cannot change the password while the Discord token cannot be decrypted.")
                return False
            if self._is_discord_token_encrypted(discord_cfg.get("token")):
                self._set_cookie_error("Cannot change the password while the Discord token is still encrypted.")
                return False

        credentials = settings.get("credentials") or {}
        if credentials.get(_CREDENTIAL_HIDDEN):
            self._set_cookie_error("Cannot change the password while credentials cannot be decrypted.")
            return False
        salt = os.urandom(_COOKIE_KDF_SALT_LEN)
        cfg = self._get_cookie_encryption_settings()
        try:
            if int(cfg.get("version") or 2) < 2:
                self._set_cookie_error(
                    "Legacy cookie encryption is no longer supported. Use Cookie Encryption -> Reset (Clear Cookies)."
                )
                return False
        except Exception:
            pass
        if not _BCRYPT_AVAILABLE:
            self._set_cookie_error("Cookie encryption is not available on this system.")
            return False
        cfg.update({
            "enabled": True,
            "kdf_salt": base64.b64encode(salt).decode("ascii"),
            "kdf_iters": _COOKIE_KDF_ITERS_DEFAULT,
            "version": 2,
        })
        new_entropy = self._derive_cookie_entropy(new_password, cfg)
        if new_entropy is None:
            return False
        verifier = self._make_cookie_verifier(new_entropy, cfg)
        if verifier is None:
            return False
        cfg["verifier"] = verifier

        encrypted = self._encrypt_users_cookies(decrypted, new_entropy)
        if encrypted is None:
            return False
        meta = self._build_cookie_file_meta(cfg)
        users_payload = self._merge_users_payload(encrypted, meta)
        cfg["prompted"] = True
        settings["cookie_encryption"] = cfg
        if isinstance(discord_cfg, dict):
            token = str(discord_cfg.get("token") or "")
            new_token = self._encrypt_discord_token_value(token, new_entropy)
            if new_token is None:
                return False
            discord_cfg["token"] = new_token
            discord_cfg.pop(_DISCORD_TOKEN_HIDDEN_SENTINEL, None)
        for name, value in list(credentials.items()):
            encrypted_key = self._encrypt_credential(name, str(value or ""), new_entropy)
            if encrypted_key is None:
                return False
            credentials[name] = encrypted_key
        journal = {
            "version": 1,
            "users": users_payload,
            "settings": settings,
            "users_sha256": self._cookie_rotation_digest(users_payload),
            "settings_sha256": self._cookie_rotation_digest(settings),
        }
        try:
            self._validate_cookie_rotation_journal(journal)
        except ValueError as e:
            self._set_cookie_error(str(e))
            return False

        if raw:
            self._create_users_backup()
        self._create_settings_backup(settings)
        try:
            if not self._safe_write_json(self.cookie_rotation_journal_file, journal):
                raise OSError("Could not write pending password change record.")
            with open(self.cookie_rotation_journal_file, "r+b") as f:
                os.fsync(f.fileno())
            self._sync_config_directory()
        except Exception as e:
            try:
                if self.cookie_rotation_journal_file.exists():
                    self.cookie_rotation_journal_file.unlink()
                    self._sync_config_directory()
            except Exception as cleanup_error:
                self._set_cookie_error(
                    f"Failed to stage cookie password change; pending record could not be removed: {cleanup_error}"
                )
                return False
            self._set_cookie_error(f"Failed to stage cookie password change: {e}")
            return False
        if not self._recover_pending_cookie_password_change():
            return False
        self._set_cookie_entropy(new_entropy)
        try:
            with self._cache_lock:
                self._update_raw_cookie_cache(encrypted)
                self._users_cache = self._apply_cookie_encryption_on_load(copy.deepcopy(encrypted))
                self._users_cache_mtime = self._file_mtime(self.users_file)
                self._users_cache_unlock_token = self._get_cookie_unlock_token()
                self._invalidate_users_signatures_locked()
        except Exception:
            pass
        return True

    def _file_mtime(self, file_path: Path) -> float:
        try:
            return float(file_path.stat().st_mtime)
        except Exception:
            return 0.0

    def _file_size(self, file_path: Path) -> int:
        try:
            return int(file_path.stat().st_size)
        except Exception:
            return 0

    def get_users_mtime(self) -> float:
        return self._file_mtime(self.users_file)

    def _invalidate_users_signatures_locked(self) -> None:
        """Invalidate derived indexes after a meaningful users cache replacement."""
        self._users_cache_generation += 1

    def get_users_runtime_signature(self) -> bytes:
        """Return a stable signature for manager-relevant account settings.

        ``last_launch`` is intentionally excluded. It is operational history, not
        manager configuration, and can change once per launch without requiring a
        500-account hot reload.
        """
        self.peek_users()
        with self._cache_lock:
            generation = self._users_cache_generation
            if self._users_runtime_signature_generation == generation:
                return self._users_runtime_signature
            digest = hashlib.sha256()
            users = self._users_cache if isinstance(self._users_cache, dict) else {}
            for uid in sorted(users, key=lambda value: str(value)):
                info = users.get(uid)
                if isinstance(info, dict):
                    relevant = {key: value for key, value in info.items() if key != "last_launch"}
                else:
                    relevant = info
                digest.update(str(uid).encode("utf-8", "surrogatepass"))
                digest.update(b"\0")
                digest.update(
                    json.dumps(
                        relevant,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                        default=str,
                    ).encode("utf-8", "surrogatepass")
                )
                digest.update(b"\0")
            self._users_runtime_signature = digest.digest()
            self._users_runtime_signature_generation = generation
            return self._users_runtime_signature

    def get_users_catalog_signature(self) -> tuple:
        """Return the lightweight identity/name signature used by account pickers."""
        self.peek_users()
        with self._cache_lock:
            generation = self._users_cache_generation
            if self._users_catalog_signature_generation == generation:
                return self._users_catalog_signature
            users = self._users_cache if isinstance(self._users_cache, dict) else {}
            signature = tuple(
                sorted(
                    (
                        str(uid),
                        str(info.get("username") or "") if isinstance(info, dict) else "",
                    )
                    for uid, info in users.items()
                )
            )
            self._users_catalog_signature = signature
            self._users_catalog_signature_generation = generation
            return signature

    def get_settings_mtime(self) -> float:
        return self._file_mtime(self.settings_file)

    def _load_users_uncached(self) -> dict:
        try:
            raw = self._load_users_raw_from_disk()
            if raw:
                return self._apply_cookie_encryption_on_load(raw)
            return self._migrate_old_config()
        except Exception:
            return {}

    def peek_users(self) -> dict:
        """
        Fast path: return the cached users.json mapping (read-only by convention).
        Use load_users() if you intend to mutate the returned dict.
        """
        try:
            self._require_cookie_password_change_recovered()
            mtime = self._file_mtime(self.users_file)
            size = self._file_size(self.users_file)
            unlock_token = self._get_cookie_unlock_token()
            with self._cache_lock:
                if (
                    mtime == self._users_cache_mtime
                    and isinstance(self._users_cache, dict)
                    and self._users_cache_unlock_token == unlock_token
                    and (bool(self._users_cache) or size <= 2)
                ):
                    return self._users_cache

            data = self._load_users_uncached()
            # migrations may create users.json; re-sample mtime after load
            mtime2 = self._file_mtime(self.users_file)
            size2 = self._file_size(self.users_file)
            with self._cache_lock:
                if (
                    not data
                    and size2 > 2
                    and isinstance(self._users_cache, dict)
                    and bool(self._users_cache)
                ):
                    self._users_cache_mtime = mtime2
                    self._users_cache_unlock_token = unlock_token
                    return self._users_cache
                self._users_cache_mtime = mtime2
                self._users_cache = data if isinstance(data, dict) else {}
                self._users_cache_unlock_token = unlock_token
                self._invalidate_users_signatures_locked()
            return self._users_cache
        except Exception:
            return {}

    def load_users(self):
        # Keep legacy semantics: callers may freely mutate the returned object.
        return copy.deepcopy(self.peek_users())

    def save_users(self, users_data):
        try:
            self._require_cookie_password_change_recovered()
            self._set_cookie_error("")
            formatted_data = self._ensure_new_format(users_data)
            cfg = self._get_cookie_encryption_settings()
            if cfg.get("enabled", False):
                entropy = self._get_cookie_entropy()
                if entropy is None:
                    raw_map = self._raw_cookie_cache or self._extract_raw_cookie_map(self._load_users_raw_from_disk())
                    if any(cookie and not self._is_cookie_encrypted(cookie) for cookie in raw_map.values()):
                        self._set_cookie_error("Unlock to protect plaintext cookies before saving users.")
                        return False
                    for uid, info in (formatted_data or {}).items():
                        if not isinstance(info, dict):
                            continue
                        new_cookie = str(info.get("cookie") or "")
                        raw_cookie = raw_map.get(str(uid))
                        if new_cookie and (raw_cookie is None or new_cookie != raw_cookie):
                            self._set_cookie_error("Cookies are locked. Unlock to update cookies.")
                            return False
                    for uid, info in (formatted_data or {}).items():
                        if not isinstance(info, dict):
                            continue
                        raw_cookie = raw_map.get(str(uid))
                        if raw_cookie is not None:
                            info["cookie"] = raw_cookie
                else:
                    encrypted = self._encrypt_users_cookies(formatted_data, entropy)
                    if encrypted is None:
                        return False
                    formatted_data = encrypted

            self._create_users_backup()
            payload = formatted_data
            if cfg.get("enabled", False):
                meta = self._build_cookie_file_meta(cfg)
                self._users_file_cookie_meta = meta
                payload = self._merge_users_payload(formatted_data, meta)
            else:
                self._users_file_cookie_meta = {}
            self._users_file_has_encrypted_cookies = self._users_data_has_encrypted_cookies(formatted_data)
            self._safe_write_json(self.users_file, payload)
            try:
                with self._cache_lock:
                    self._update_raw_cookie_cache(formatted_data)
                    self._users_cache = self._apply_cookie_encryption_on_load(copy.deepcopy(formatted_data))
                    self._users_cache_mtime = self._file_mtime(self.users_file)
                    self._users_cache_unlock_token = self._get_cookie_unlock_token()
                    self._invalidate_users_signatures_locked()
            except Exception:
                pass
            return True
        except Exception as e:
            return False

    def mark_user_launched(self, user_id: str, launched_at: Optional[float] = None) -> bool:
        uid = str(user_id or "").strip()
        if not uid:
            return False
        try:
            ts = float(time.time() if launched_at is None else launched_at)
        except Exception:
            ts = float(time.time())
        if ts <= 0:
            ts = float(time.time())

        try:
            self._set_cookie_error("")
            with self._json_write_lock:
                users_data = self._load_users_raw_from_disk()
                if not isinstance(users_data, dict):
                    return False
                info = users_data.get(uid)
                if not isinstance(info, dict):
                    return False
                info["last_launch"] = ts
                users_data[uid] = info

                meta = self._users_file_cookie_meta if isinstance(self._users_file_cookie_meta, dict) else {}
                payload = self._merge_users_payload(users_data, meta)
                if not self._safe_write_json(self.users_file, payload):
                    return False

                try:
                    with self._cache_lock:
                        raw_cookie = info.get("cookie")
                        if raw_cookie is not None:
                            self._raw_cookie_cache[uid] = str(raw_cookie)
                        cached_info = self._users_cache.get(uid) if isinstance(self._users_cache, dict) else None
                        if isinstance(cached_info, dict):
                            # This is the only field changed by this write. Preserve
                            # decrypted cookies and all cached signatures/indexes.
                            cached_info["last_launch"] = ts
                        else:
                            self._users_cache = self._apply_cookie_encryption_on_load(copy.deepcopy(users_data))
                            self._invalidate_users_signatures_locked()
                        self._users_cache_mtime = self._file_mtime(self.users_file)
                        self._users_cache_unlock_token = self._get_cookie_unlock_token()
                except Exception:
                    pass
                return True
        except Exception:
            return False

    def _load_settings_uncached(self) -> dict:
        self._require_cookie_password_change_recovered()
        try:
            if self.settings_file.exists():
                with open(self.settings_file, 'r', encoding='utf-8') as f:
                    loaded = json.load(f)

                loaded_has_alerts = isinstance(loaded.get("alerts"), dict)
                settings = copy.deepcopy(self.default_settings)
                if isinstance(loaded, dict):
                    misc = loaded.get("misc")
                    misc_dict = misc if isinstance(misc, dict) else {}
                    if "skip_webhook_unknown_context" not in misc_dict:
                        ocr = loaded.get("ocr")
                        if isinstance(ocr, dict) and "skip_webhook_unknown_context" in ocr:
                            loaded = dict(loaded)
                            misc_dict = dict(misc_dict)
                            misc_dict["skip_webhook_unknown_context"] = bool(
                                ocr.get("skip_webhook_unknown_context", False)
                            )
                            loaded["misc"] = misc_dict
                    if MISC_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY not in misc_dict:
                        legacy_bes = loaded.get("bes")
                        if (
                            isinstance(legacy_bes, dict)
                            and LEGACY_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY in legacy_bes
                        ):
                            loaded = dict(loaded)
                            misc_dict = dict(misc_dict)
                            misc_dict[MISC_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY] = bool(
                                legacy_bes.get(
                                    LEGACY_BES_WAIT_FOR_USERNAME_IN_LOGS_KEY,
                                    True,
                                )
                            )
                            loaded["misc"] = misc_dict
                    migrate_event_holds(loaded)
                    settings = self._deep_update(settings, loaded)
                    try:
                        alerts = settings.get("alerts", {}) or {}
                        if not isinstance(alerts, dict):
                            alerts = {}

                        if "blackout_ping" not in alerts and "ping_message" in alerts:
                            alerts["blackout_ping"] = str(alerts.get("ping_message") or "")

                        # Migration: older configs stored these under timeout_monitor or timeouts.
                        if not loaded_has_alerts:
                            tm_cfg = settings.get("timeout_monitor", {}) or {}
                            if not isinstance(tm_cfg, dict):
                                tm_cfg = {}
                            t_cfg = settings.get("timeouts", {}) or {}
                            if not isinstance(t_cfg, dict):
                                t_cfg = {}

                            if not str(alerts.get("webhook_url") or "").strip():
                                legacy_url = str(
                                    tm_cfg.get("webhook_url") or t_cfg.get("webhook_url") or ""
                                ).strip()
                                if legacy_url:
                                    alerts["webhook_url"] = legacy_url

                            if not str(alerts.get("blackout_ping") or "").strip():
                                legacy_ping = str(
                                    tm_cfg.get("ping_message") or t_cfg.get("ping_message") or ""
                                )
                                if legacy_ping:
                                    alerts["blackout_ping"] = legacy_ping

                        try:
                            interval_h = int(alerts.get("hourly_users_report_interval_hours", 1) or 1)
                        except Exception:
                            interval_h = 1
                        alerts["hourly_users_report_interval_hours"] = max(1, min(168, interval_h))
                        alerts["hourly_users_report_enabled"] = bool(
                            alerts.get("hourly_users_report_enabled", False)
                        )

                        settings["alerts"] = alerts
                    except Exception:
                        pass
                return self._apply_cookie_encryption_on_settings_load(settings)
            return self._apply_cookie_encryption_on_settings_load(copy.deepcopy(self.default_settings))
        except Exception:
            return self._apply_cookie_encryption_on_settings_load(copy.deepcopy(self.default_settings))

    def peek_settings(self) -> dict:
        """
        Fast path: return cached settings.json (read-only by convention).
        Use load_settings() if you intend to mutate the returned dict.
        """
        try:
            self._require_cookie_password_change_recovered()
            mtime = self._file_mtime(self.settings_file)
            unlock_token = self._get_cookie_unlock_token()
            with self._cache_lock:
                if (
                    mtime == self._settings_cache_mtime
                    and isinstance(self._settings_cache, dict)
                    and self._settings_cache_unlock_token == unlock_token
                ):
                    return self._settings_cache

            data = self._load_settings_uncached()
            mtime2 = self._file_mtime(self.settings_file)
            with self._cache_lock:
                self._settings_cache_mtime = mtime2
                self._settings_cache = data if isinstance(data, dict) else {}
                self._settings_cache_unlock_token = unlock_token
            return self._settings_cache
        except Exception:
            return copy.deepcopy(self.default_settings)

    def load_settings(self):
        # Keep legacy semantics: callers may freely mutate the returned object.
        return copy.deepcopy(self.peek_settings())

    def save_settings(self, settings_data):
        try:
            self._require_cookie_password_change_recovered()
            self._set_cookie_error("")

            # Most feature tabs use debounced saves.  Several live-apply paths
            # can legitimately request a save even when their values did not
            # change (for example while widgets are initialized).  Avoid a full
            # backup, JSON serialization and fsync for those no-op requests.
            try:
                current = self.peek_settings()
                if isinstance(settings_data, dict) and settings_data == current:
                    return True
            except Exception:
                pass

            prepared = self._prepare_settings_for_save(settings_data)
            if prepared is None:
                return False

            self._create_settings_backup(prepared)

            self._safe_write_json(self.settings_file, prepared)
            try:
                cached = self._apply_cookie_encryption_on_settings_load(prepared)
                with self._cache_lock:
                    self._settings_cache = dict(cached or {})
                    self._settings_cache_mtime = self._file_mtime(self.settings_file)
                    self._settings_cache_unlock_token = self._get_cookie_unlock_token()
            except Exception:
                pass
            return True
        except Exception as e:
            return False

    def load_manager_pause_state(self) -> Optional[dict]:
        try:
            if not self.manager_pause_state_file.exists():
                return None
            with open(self.manager_pause_state_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            return loaded if isinstance(loaded, dict) else None
        except Exception:
            return None

    def save_manager_pause_state(self, pause_state: Optional[dict]) -> bool:
        try:
            if not isinstance(pause_state, dict) or not pause_state:
                return False
            self._safe_write_json(self.manager_pause_state_file, pause_state)
            return True
        except Exception:
            return False

    def clear_manager_pause_state(self) -> bool:
        try:
            if self.manager_pause_state_file.exists():
                self.manager_pause_state_file.unlink()
            return True
        except Exception:
            return False

    def _migrate_old_config(self):
        old_config_path = Path("config.json")
        if old_config_path.exists():
            try:
                with open(old_config_path, 'r', encoding='utf-8') as f:
                    old_data = json.load(f)

                new_data = self._convert_to_new_format(old_data)

                if self.save_users(new_data):
                    return new_data
            except Exception as e:
                pass

        return {}

    def _convert_to_new_format(self, old_data):
        new_data = {}
        for user_id, cookie in old_data.items():
            if isinstance(cookie, str):

                new_data[user_id] = {
                    "username": f"User_{user_id}",  
                    "cookie": cookie,
                    "private_server_link": "",
                    "place": "",
                    "last_launch": 0.0,
                    "bad": False,
                    "cap": False,
                    "alternate_launch": False,
                    "skip_reconnect_on_log_disconnect": False,
                    "discord_user_ids": [],
                }
            else:

                new_data[user_id] = cookie
        return new_data

    def _ensure_new_format(self, users_data):
        if not users_data:
            return {}

        def _is_alternate_launch(user_info: dict) -> bool:
            if not isinstance(user_info, dict):
                return False
            mode = str(user_info.get("launch_mode", "") or "").strip().lower()
            if mode == "alternate":
                return True
            return bool(user_info.get("alternate_launch", user_info.get("alternate", False)))

        def _skip_reconnect_on_log_disconnect(user_info: dict) -> bool:
            if not isinstance(user_info, dict):
                return False
            return bool(
                user_info.get(
                    "skip_reconnect_on_log_disconnect",
                    user_info.get("dont_reconnect_on_log_disconnect", False),
                )
            )

        def _uid_sort_key(uid: str):
            uid_s = str(uid)
            if uid_s.isdigit():
                try:
                    return (0, int(uid_s))
                except Exception:
                    return (0, uid_s)
            return (1, uid_s)

        new_data = {}
        for user_id, user_info in users_data.items():
            if isinstance(user_info, str):

                new_data[user_id] = {
                    "username": f"User_{user_id}",
                    "cookie": user_info,
                    "private_server_link": "",
                    "place": "",
                    "server_type": "private",
                    "last_launch": 0.0,
                    "bad": False,
                    "cap": False,
                    "disabled": False,
                    "description": "",
                    "alternate_launch": False,
                    "launch_priority": DEFAULT_LAUNCH_PRIORITY,
                    "skip_reconnect_on_log_disconnect": False,
                    "discord_user_ids": [],
                }
            elif isinstance(user_info, dict):
                private_link = user_info.get("private_server_link", "")
                place = user_info.get("place", "") or user_info.get("place_id", "")
                server_type = str(user_info.get("server_type", "") or "").strip().lower()
                if server_type not in ("private", "public"):
                    if str(private_link).strip():
                        server_type = "private"
                    elif str(place).strip():
                        server_type = "public"
                    else:
                        server_type = "private"
                new_data[user_id] = {
                    "username": user_info.get("username", f"User_{user_id}"),
                    "cookie": user_info.get("cookie", ""),
                    "private_server_link": private_link,
                    "place": place,
                    "server_type": server_type,
                    "last_launch": _coerce_activity_timestamp(user_info.get("last_launch", user_info.get("last_launched", 0.0))),
                    "bad":  user_info.get("bad", False),
                    "cap":  user_info.get("cap", False),
                    "disabled": user_info.get("disabled", False),
                    "description": str(user_info.get("description", "") or ""),
                    "alternate_launch": _is_alternate_launch(user_info),
                    "launch_priority": coerce_launch_priority(user_info.get("launch_priority", DEFAULT_LAUNCH_PRIORITY)),
                    "skip_reconnect_on_log_disconnect": _skip_reconnect_on_log_disconnect(user_info),
                    "discord_user_ids": normalize_discord_ids(user_info.get("discord_user_ids")),
                }
            else:

                new_data[user_id] = {
                    "username": f"User_{user_id}",
                    "cookie": "",
                    "private_server_link": "",
                    "place": "",
                    "server_type": "private",
                    "last_launch": 0.0,
                    "bad":  False,
                    "cap": False,
                    "disabled": False,
                    "description": "",
                    "alternate_launch": False,
                    "launch_priority": DEFAULT_LAUNCH_PRIORITY,
                    "skip_reconnect_on_log_disconnect": False,
                    "discord_user_ids": [],
                }

        # Enforce: at most one account may have alternate launch enabled.
        try:
            alternates = [
                str(uid) for uid, info in new_data.items()
                if isinstance(info, dict) and bool(info.get("alternate_launch", False))
            ]
            if len(alternates) > 1:
                keep_uid = sorted(alternates, key=_uid_sort_key)[0]
                for uid in alternates:
                    if uid == keep_uid:
                        continue
                    try:
                        new_data[uid]["alternate_launch"] = False
                    except Exception:
                        pass
        except Exception:
            pass

        return new_data

    def auto_bad_marking_enabled(self) -> bool:
        try:
            settings = self.peek_settings()
            misc = settings.get("misc", {}) or {}
            if isinstance(misc, dict):
                return not bool(misc.get("disable_manager_bad_marking", False))
        except Exception:
            pass
        return True

    def mark_bad_cookie(self, user_id: str, state: bool) -> None:
        if state and not self.auto_bad_marking_enabled():
            return
        users = self.load_users()
        if user_id in users and users[user_id].get("bad", False) != state:
            username = ""
            try:
                info = users.get(user_id)
                if isinstance(info, dict):
                    username = str(info.get("username") or "")
            except Exception:
                username = ""
            users[user_id]["bad"] = state
            if self.save_users(users) and state:
                self._send_bad_alert_webhook(user_id, username)

    def _resolve_alert_webhook_url(self, settings: dict) -> str:
        webhook_url = ""
        try:
            alerts = settings.get("alerts", {}) or {}
            if isinstance(alerts, dict):
                webhook_url = str(alerts.get("webhook_url") or "").strip()
            if not webhook_url:
                tm = settings.get("timeout_monitor", {}) or {}
                if isinstance(tm, dict):
                    webhook_url = str(tm.get("webhook_url") or "").strip()
        except Exception:
            webhook_url = ""
        return webhook_url

    def _dispatch_alert_message(self, webhook_url: str, message: str) -> bool:
        webhook_url = str(webhook_url or "").strip()
        msg = str(message or "").strip()
        if not webhook_url or not msg:
            return False

        def _post():
            try:
                requests.post(webhook_url, json={"content": msg}, timeout=8)
            except Exception:
                pass

        try:
            threading.Thread(target=_post, daemon=True).start()
        except Exception:
            _post()
        return True

    def _linked_discord_ping_text_for_user(self, user_id: str) -> str:
        uid = str(user_id or "").strip()
        if not uid:
            return ""
        try:
            users = self.load_users()
            info = users.get(uid) if isinstance(users, dict) else None
            if not isinstance(info, dict):
                return ""
            discord_ids = normalize_discord_ids(info.get("discord_user_ids"))
        except Exception:
            discord_ids = []
        return " ".join(f"<@{discord_id}>" for discord_id in discord_ids if discord_id)

    def _build_user_alert_message(self, template: str, user_id: str, username: str = "") -> str:
        uid = str(user_id)
        uname = str(username or "").strip() or uid
        discord_ping = self._linked_discord_ping_text_for_user(uid)
        return (
            str(template or "")
            .replace("{username}", uname)
            .replace("{uid}", uid)
            .replace("{user_id}", uid)
            .replace("{discord_ping}", discord_ping)
            .replace("{discord_user_ping}", discord_ping)
            .replace("{discord_mention}", discord_ping)
            .strip()
        )

    def _send_cap_alert_webhook(self, user_id: str, username: str = "") -> None:
        """
        Fire-and-forget Discord webhook alert when a user is marked CAP.
        Uses settings.json -> alerts.{webhook_url, cap_message}.
        """
        try:
            settings = self.peek_settings() or {}
        except Exception:
            settings = {}

        template = ""
        try:
            alerts = settings.get("alerts", {}) or {}
            if isinstance(alerts, dict):
                template = str(alerts.get("cap_message") or "").strip()
        except Exception:
            return

        if not template:
            return

        webhook_url = self._resolve_alert_webhook_url(settings)
        msg = self._build_user_alert_message(template, str(user_id), username)
        self._dispatch_alert_message(webhook_url, msg)

    def _send_bad_alert_webhook(self, user_id: str, username: str = "") -> None:
        """
        Fire-and-forget Discord webhook alert when a user is marked BAD.
        Uses settings.json -> alerts.{webhook_url, bad_message}.
        """
        try:
            settings = self.peek_settings() or {}
        except Exception:
            settings = {}

        template = ""
        try:
            alerts = settings.get("alerts", {}) or {}
            if isinstance(alerts, dict):
                template = str(alerts.get("bad_message") or "").strip()
        except Exception:
            return

        if not template:
            return

        webhook_url = self._resolve_alert_webhook_url(settings)
        msg = self._build_user_alert_message(template, str(user_id), username)
        self._dispatch_alert_message(webhook_url, msg)

    def send_hourly_users_report_webhook(self, total_users: int, active_users: int) -> bool:
        try:
            settings = self.peek_settings() or {}
        except Exception:
            settings = {}
        webhook_url = self._resolve_alert_webhook_url(settings)
        msg = f"User report: Total Users = {int(total_users)}, Active Users = {int(active_users)}."
        return self._dispatch_alert_message(webhook_url, msg)

    def mark_cap_flag(self, user_id: str, state: bool) -> None:
        users = self.load_users()
        if user_id in users and users[user_id].get("cap", False) != state:
            username = ""
            try:
                info = users.get(user_id)
                if isinstance(info, dict):
                    username = str(info.get("username") or "")
            except Exception:
                username = ""
            users[user_id]["cap"] = state
            if self.save_users(users) and state:
                self._send_cap_alert_webhook(user_id, username)

    def clear_all_bad_flags(self):
        users = self.load_users()
        for info in users.values():
            info["bad"] = False
            info["cap"] = False
        self.save_users(users)

    def get_users_for_manager(self):
        users = self.peek_users()
        manager_format = {}
        for user_id, user_info in users.items():
            if isinstance(user_info, dict):

                manager_format[user_id] = dict(user_info)
            else:

                manager_format[user_id] = {
                    "username": f"User_{user_id}",
                    "cookie": user_info,
                    "private_server_link": "",
                    "place": "",
                    "bad": False,
                    "cap": False,
                    "disabled": False,
                    "alternate_launch": False,
                    "skip_reconnect_on_log_disconnect": False,
                    "discord_user_ids": [],
                }
        return manager_format

    def get_config_info(self):
        return {
            "config_dir": str(self.config_dir),
            "users_file": str(self.users_file),
            "settings_file": str(self.settings_file),
            "backup_dir": str(self.backup_dir)
        }
        
    def mark_user_bad_cookie(self, user_id):
        users = self.load_users()
        if user_id in users:
            users[user_id]["bad_cookie"] = True
            self.save_users(users)

    def clear_all_bad_cookies(self):
        users = self.load_users()
        for user in users.values():
            user["bad_cookie"] = False
        self.save_users(users)
