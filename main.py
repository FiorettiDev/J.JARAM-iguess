"""Account manager runtime, process operations, launching, and the manager worker."""

import copy
from datetime import datetime
import importlib
import json
import os
from pathlib import Path
import queue
import re
import threading
import time
from typing import Dict, Iterable, Optional, Sequence, Tuple

from PySide6.QtCore import QThread, Signal
import psutil
import requests
import win32gui
import win32process

from cap_watchdog import (
    DEFAULT_CAP_WATCHDOG_SETTINGS,
    increment_cap_counter,
    normalize_cap_watchdog_settings,
)
from config import (
    ConfigManager,
    _candidate_ocr_filters_from_cfg,
    _should_disable_log_based_merchant_detection,
)
from events import event_id_for_filter
from launch_priority import (
    LAUNCH_LAST_ONCE_STATE_KEY,
    consume_launch_last_once,
    launch_queue_sort_key,
    mark_launch_last_once,
    sort_user_ids_by_launch_priority,
    sort_user_items_by_launch_priority,
)
from log_utils import LogLookupResult, PreconnectTracker, find_log_match, get_roblox_log_index
from merchant_fix import get_merchant_fix_controller
from multiscope import _filter_multiscope_rows, _restore_multiscope_cached_state
from roblox_window_fixer import RobloxWindowGeometryFixer, WindowGeometry


def _get_optional_asset_request_filter_controller():
    """Load the removable development mode without making core startup depend on it."""

    try:
        module = importlib.import_module("dev_only.asset_request_filter")
        return module.get_asset_request_filter_controller()
    except Exception:
        return None

try:
    from roblox_cookie_utils import (
        extract_roblosecurity_from_requests_response,
        normalize_roblosecurity_cookie_value,
        persist_updated_cookie,
    )
except Exception:
    extract_roblosecurity_from_requests_response = None
    normalize_roblosecurity_cookie_value = None
    persist_updated_cookie = None


def limit_strap_helpers(max_age_seconds: float = 60.0, *, kill_all: bool = False) -> None:
    """Terminate ``*-strap.exe`` helpers older than one minute.

    ``kill_all`` is retained for callers that need to clear every helper
    immediately. In normal mode, each matching process is evaluated on its
    own lifetime; the number of helpers running does not matter.
    """
    now = time.time()
    try:
        helpers = psutil.process_iter(['name', 'create_time'])
    except Exception:
        return

    for process in helpers:
        try:
            name = process.info.get('name')
            if not name or not str(name).lower().endswith('strap.exe'):
                continue

            if kill_all:
                process.kill()
                continue

            created_at = process.info.get('create_time')
            if created_at is None or (now - float(created_at)) <= max_age_seconds:
                continue

            process.kill()
        except Exception:
            pass

def limit_roblox_crash_handlers(threshold: int = 2, *, kill_all: bool = False) -> None:
    """
    Trim RobloxCrashHandler*.exe processes.

    ƒ?› kill_all = False  ƒzo keep the **oldest** crash handler and terminate any
    extras once the running count reaches or exceeds *threshold*.
    ƒ?› kill_all = True   ƒzo terminate **every** crash handler.

    Pass threshold=2 to keep at most one; threshold=1 to trim unconditionally.
    """
    crash_handlers = []
    try:
        for p in psutil.process_iter(['name', 'create_time']):
            try:
                name = p.info.get('name')
                if not name:
                    continue
                n = str(name).lower()
                if n.startswith('robloxcrashhandler') and n.endswith('.exe'):
                    crash_handlers.append(p)
            except Exception:
                continue
    except Exception:
        return

    if not crash_handlers:
        return

    if kill_all:
        for p in crash_handlers:
            try:
                p.kill()
            except Exception:
                pass
        return

    if len(crash_handlers) < threshold:
        return

    crash_handlers.sort(key=lambda p: p.info.get('create_time') or 0)  # oldest first
    for p in crash_handlers[1:]:  # keep index-0
        try:
            p.kill()
        except Exception:
            pass

def limit_msedgewebview2_processes(threshold: int = 1, *, kill_all: bool = True) -> None:
    """
    Trim msedgewebview2.exe processes.

    - kill_all = True (default): terminate every msedgewebview2.exe process.
    - kill_all = False: keep the oldest process and terminate extras once the
      running count reaches or exceeds *threshold*.
    """
    webviews = []
    try:
        for p in psutil.process_iter(['name', 'create_time']):
            try:
                name = p.info.get('name')
                if name and str(name).lower() == 'msedgewebview2.exe':
                    webviews.append(p)
            except Exception:
                continue
    except Exception:
        return

    if not webviews:
        return

    if kill_all:
        for p in webviews:
            try:
                p.kill()
            except Exception:
                pass
        return

    if len(webviews) < threshold:
        return

    webviews.sort(key=lambda p: p.info.get('create_time') or 0)  # oldest first
    for p in webviews[1:]:  # keep index-0
        try:
            p.kill()
        except Exception:
            pass

# ──────────────────────────────────────────────────────────────
# 1-A. RobloxManager – strip presence monitor & shorter loop
# ──────────────────────────────────────────────────────────────
class RobloxManager:
    def __init__(self, config_manager: "ConfigManager" = None):
        # use the GUI’s instance if one is provided
        self.config_manager = config_manager or ConfigManager()
        self.settings        = self._load_settings()
        self.process_tracker = ProcessTracker()
        self.auth_handler    = AuthenticationHandler()

        # ⬇ delete: self.presence_monitor = PresenceMonitor()

        app_settings = self._load_app_settings()
        self.target_place = "15532962292"
        self.window_limit = app_settings.get("window_limit", 1)

        # presence key removed, default tick every 2 s
        self.check_intervals = {
            'window'   : 3,
            'cleanup'  : 30,
            'main_tick': 2
        }

        timeouts = app_settings.get("timeouts", {})

        self.timeouts = {
            "relaunch"     : 20,
            "launch_delay" : timeouts.get("launch_delay", 4),
            "offline"      : timeouts.get("offline",      35),
            "initial_delay": timeouts.get("initial_delay",4)
        }

        self.excluded_pid = 0
        from timeout_monitor import TimeoutMonitor   # top-level import

        tm_cfg = app_settings.get("timeout_monitor", {}) or {}
        if not isinstance(tm_cfg, dict):
            tm_cfg = {}
        alerts_cfg = app_settings.get("alerts", {}) or {}
        if not isinstance(alerts_cfg, dict):
            alerts_cfg = {}
        webhook_url = str(alerts_cfg.get("webhook_url") or tm_cfg.get("webhook_url") or "").strip()
        blackout_ping = str(
            alerts_cfg.get("blackout_ping")
            or alerts_cfg.get("ping_message")
            or tm_cfg.get(
                "ping_message",
                "<@YourPing> This message is sent whenever your active processes drop to 1 or 0, for debugging, leave webhook empty if not interested",
            )
            or ""
        ).strip()

        self.timeout_monitor = TimeoutMonitor(
            kill_timeout  = tm_cfg.get("kill_timeout", 1740),
            poll_interval = tm_cfg.get("poll_interval", 10),
            webhook_url   = webhook_url,
            ping_message  = blackout_ping,
            kill_enabled  = bool(tm_cfg.get("kill_enabled", True))
        )


    def _load_settings(self):
        try:

            if hasattr(self.config_manager, 'get_users_for_manager'):
                return self.config_manager.get_users_for_manager()   # keep ALL users

            elif not is_alternate:
                users = self.config_manager.load_users()

            if not users:
                return {}
            return users
        except Exception as error:
            return {}

    def _load_app_settings(self):
        try:
            if hasattr(self.config_manager, 'load_settings'):
                return self.config_manager.load_settings()
            else:

                return {
                    "window_limit": 1,
                    "timeouts": {
                        "offline": 35,
                        "launch_delay": 4
                    }
                }
        except Exception as error:
            return {
                "window_limit": 1,
                "timeouts": {
                    "offline": 35,
                    "launch_delay": 4
                }
            }

class ProcessTracker:
    def __init__(self):
        from collections import defaultdict
        self.user_processes = defaultdict(list)   # user_id -> [pids]
        self.process_owners = {}                  # pid -> user_id
        self.creation_timestamps = {}             # pid -> create_time
        self.user_server = {}                     # user_id -> human label of server joined
        # Per-user grace window used to avoid false "DISCONNECTED" during launch/PID handoff.
        self.pid_grace_until = {}                 # user_id -> epoch seconds
        self.protection_period = 60               # seconds to protect very new PIDs from aggression
        self.initialization_mode = False
    
        # NEW: per-user resolved private server OWNER username
        self.server_owner = {}                    # user_id -> owner username
        
        # NEW: cache the exact PS link code and place used at launch
        self.user_ps_code  = {}   # user_id -> full linkCode string
        self.user_ps_place = {}   # user_id -> placeId string
        # Tracks short-lived reservations so normal launches avoid in-flight handoffs
        self.reserved_servers = {}   # label -> {"by": uid, "type": "handoff"|"normal", "exp": epoch}
        # throttle normal-launch retries when a target server is occupied (per-user TTL)
        self.skip_until_by_user = {}   # uid -> epoch seconds
        # map share-code -> {"place": "...", "link": "..."} once any user resolves it
        self.share_to_link = {}   # e.g. {"A1B2C3D4": {"place": "15532962292", "link": "0669103657"}}


class AuthenticationHandler:
    def __init__(self):
        self.token_cache = {}
        self._token_cache_lock = threading.Lock()
        self._token_cache_limit = 2048

    def retrieve_csrf_token(self, cookie):
        cookie = str(cookie or "").strip()
        if normalize_roblosecurity_cookie_value is not None:
            try:
                cookie = normalize_roblosecurity_cookie_value(cookie)
            except Exception:
                cookie = str(cookie or "").strip()
        now = time.monotonic()
        with self._token_cache_lock:
            for key in list(self.token_cache):
                if self.token_cache[key]["expires"] <= now:
                    self.token_cache.pop(key, None)
            cached = self.token_cache.get(cookie)
            if cached is not None:
                return cached["token"]

        with requests.Session() as session:
            return self._retrieve_csrf_token_in_session(cookie, session)

    def _retrieve_csrf_token_in_session(self, cookie, session):
        session.cookies[".ROBLOSECURITY"] = cookie
        session.headers.update({
            "Referer": "https://www.roblox.com/",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
        })

        try:
            response = session.post("https://auth.roblox.com/v1/authentication-ticket", timeout=5)
            if response.status_code == 403 and "x-csrf-token" in response.headers:
                token = response.headers["x-csrf-token"]
                with self._token_cache_lock:
                    self.token_cache[cookie] = {
                        "token": token,
                        "expires": time.monotonic() + 1800
                    }
                    while len(self.token_cache) > self._token_cache_limit:
                        self.token_cache.pop(next(iter(self.token_cache)))
                return token
        except Exception as error:
            pass
        return None

    def obtain_auth_ticket(self, cookie):
        cookie = str(cookie or "").strip()
        if normalize_roblosecurity_cookie_value is not None:
            try:
                cookie = normalize_roblosecurity_cookie_value(cookie)
            except Exception:
                cookie = str(cookie or "").strip()
        with requests.Session() as session:
            return self._obtain_auth_ticket_in_session(cookie, session)

    def _obtain_auth_ticket_in_session(self, cookie, session):
        auth_meta = {"mark_bad": False, "failure_reason": "no_response"}
        session.headers.update(
            {
                "Referer": "https://www.roblox.com/",
                "User-Agent": "Roblox/WinInet",
            }
        )
        try:
            session.cookies.set(".ROBLOSECURITY", cookie, domain=".roblox.com", path="/")
        except Exception:
            try:
                session.cookies[".ROBLOSECURITY"] = cookie
            except Exception:
                pass

        def _maybe_update_cookie(resp) -> None:
            nonlocal cookie
            if not resp or extract_roblosecurity_from_requests_response is None:
                return
            try:
                updated = extract_roblosecurity_from_requests_response(resp, session=session)
            except Exception:
                updated = None
            if updated and updated != cookie:
                cookie = updated
                try:
                    session.cookies.set(".ROBLOSECURITY", cookie, domain=".roblox.com", path="/")
                except Exception:
                    pass

        try:
            response = session.post("https://auth.roblox.com/v1/authentication-ticket", timeout=5)
        except Exception:
            return None, cookie, auth_meta

        _maybe_update_cookie(response)

        try:
            ticket = response.headers.get("rbx-authentication-ticket")
        except Exception:
            ticket = None
        if ticket:
            return ticket, cookie, {"mark_bad": False, "failure_reason": ""}

        if response.status_code == 403:
            csrf_token = response.headers.get("x-csrf-token") or response.headers.get("X-CSRF-TOKEN")
            if csrf_token:
                session.headers.update(
                    {
                        "X-CSRF-TOKEN": csrf_token,
                        "Content-Type": "application/json",
                    }
                )
                try:
                    response = session.post("https://auth.roblox.com/v1/authentication-ticket", timeout=5)
                except Exception:
                    return None, cookie, auth_meta
                _maybe_update_cookie(response)
                try:
                    ticket = response.headers.get("rbx-authentication-ticket")
                except Exception:
                    ticket = None
                if ticket:
                    return ticket, cookie, {"mark_bad": False, "failure_reason": ""}

        status_code = getattr(response, "status_code", None)
        auth_meta = {
            "mark_bad": status_code in (401, 403),
            "failure_reason": f"http_{status_code}" if status_code is not None else "no_response",
        }
        return None, cookie, auth_meta

# ──────────────────────────────────────────────────────────────
# 1-B. presence monitor class – delete the whole class
#     (PresenceMonitor … end)
# ──────────────────────────────────────────────────────────────

class ProcessManager:
    def __init__(self, excluded_pid=0):
        self.excluded_pid = excluded_pid
        self.process_name = "RobloxPlayerBeta.exe"

    def is_game_active(self):
        for process in psutil.process_iter(['name', 'pid']):
            if process.info['name'] == self.process_name and process.info['pid'] != self.excluded_pid:
                return True
        return False

    def terminate_process(self, pid=None, tracker=None):
        """
        Kill RobloxPlayerBeta.exe processes without calling taskkill.exe.

        • If pid is given: kill that PID only.
        • If pid is None: kill all matching processes (except excluded_pid).
        """
        def _cleanup_tracker(_pid: int):
            if not tracker:
                return
            # Remove from per-user lists
            user_id = tracker.process_owners.get(_pid)
            if user_id:
                lst = tracker.user_processes.get(user_id, [])
                if _pid in lst:
                    lst.remove(_pid)
            tracker.process_owners.pop(_pid, None)
            tracker.creation_timestamps.pop(_pid, None)

        def _kill_one(_pid: int) -> bool:
            if _pid == self.excluded_pid:
                return False
            try:
                proc = psutil.Process(_pid)
            except psutil.NoSuchProcess:
                _cleanup_tracker(_pid)
                return False

            try:
                # Try a graceful terminate first
                proc.terminate()
                try:
                    proc.wait(5)
                except psutil.TimeoutExpired:
                    # Force kill if it doesn't die in 5s
                    proc.kill()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                # Nothing more we can do
                pass

            _cleanup_tracker(_pid)
            return True

        # --- Single PID branch ---------------------------------------------
        if pid is not None:
            return _kill_one(pid)

        # --- Kill all RobloxPlayerBeta.exe processes -----------------------
        terminated_any = False
        try:
            for process in psutil.process_iter(['pid', 'name']):
                try:
                    name = process.info.get('name')
                    _pid = process.info.get('pid')
                except (psutil.NoSuchProcess,
                        psutil.AccessDenied,
                        psutil.ZombieProcess):
                    continue

                if name == self.process_name and _pid != self.excluded_pid:
                    if _kill_one(_pid):
                        terminated_any = True
        except (OSError, psutil.Error):
            # If the system is under resource pressure, just bail out gracefully.
            pass

        return terminated_any
    
    def count_windows_by_process(self):
        """
        Count visible top-level windows belonging to RobloxPlayerBeta.exe PIDs.

        Hardened so that:
          • psutil.process_iter() OSError/WinError 8 is swallowed gracefully
          • per-process info errors (AccessDenied, disappeared PIDs) are ignored
          • EnumWindows failures don't crash the worker loop
        """
        from collections import defaultdict

        window_counts = defaultdict(int)
        active_pids = set()

        # --- Safely collect Roblox PIDs ------------------------------------
        try:
            for process in psutil.process_iter(['pid', 'name']):
                try:
                    name = process.info.get('name')
                    pid  = process.info.get('pid')
                except (psutil.NoSuchProcess,
                        psutil.AccessDenied,
                        psutil.ZombieProcess):
                    continue

                if name == self.process_name and pid != self.excluded_pid:
                    active_pids.add(pid)
        except (OSError, psutil.Error):
            # WinError 8 / resource issues → just skip this pass
            return window_counts

        if not active_pids:
            return window_counts

        # --- Count windows for those PIDs ----------------------------------
        def window_callback(hwnd, extra):
            try:
                if win32gui.IsWindowVisible(hwnd):
                    _, pid = win32process.GetWindowThreadProcessId(hwnd)
                    if pid in active_pids:
                        window_counts[pid] += 1
            except Exception:
                # Never let a bad window handle kill the loop
                pass

        try:
            win32gui.EnumWindows(window_callback, None)
        except Exception:
            # If EnumWindows itself fails, just return what we have
            pass

        return window_counts

    def verify_process_active(self, pid):
            try:
                process = psutil.Process(pid)
                return process.name() == self.process_name and pid != self.excluded_pid
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                return False
            except Exception:
                # Any unexpected psutil error => treat as inactive so the loop doesn't die
                return False


    def await_new_process(self, user_id, launch_timestamp, timeout, tracker):
        start_time = time.time()
        iters = 0
        last_err = None
        newer_candidates = []
        seen_candidate_pids = set()
        ignored_pids = set()

        stable_seconds = 3.0
        # Once we've seen a candidate process and it disappears, we enter a final
        # short handoff window where we will NOT fall back to the full `timeout`.
        handoff_deadline = None
        picked_pid = None
        picked_ct = None
        picked_at = None

        initial_deadline = start_time + float(timeout or 0)
        deadline = initial_deadline
        hard_deadline = initial_deadline + stable_seconds

        def _emit(msg: str) -> None:
            sink = getattr(tracker, "debug_log", None) if tracker is not None else None
            if not callable(sink):
                sink = print
            try:
                sink(msg)
            except Exception:
                try:
                    print(msg)
                except Exception:
                    pass

        while time.time() < deadline:
            iters += 1
            now = time.time()

            # If our currently picked PID vanished within the stabilization window, drop it.
            if picked_pid is not None:
                alive = False
                try:
                    alive = self.verify_process_active(picked_pid)
                except Exception as e:
                    err = f"{type(e).__name__}: {e}"
                    if err != last_err:
                        _emit(f"[PIDWAIT ERROR] uid={user_id} err={err}")
                    last_err = err
                    alive = False

                if not alive:
                    age = (now - picked_at) if picked_at is not None else None
                    _emit(f"[PIDWAIT DROP] uid={user_id} pid={picked_pid} ct={picked_ct} age={age}")
                    ignored_pids.add(picked_pid)
                    picked_pid = None
                    picked_ct = None
                    picked_at = None

                    # Final handoff timeout: after the first disappearance, only give
                    # `stable_seconds` to find another suitable process.
                    if handoff_deadline is None:
                        handoff_deadline = now + stable_seconds
                        deadline = handoff_deadline
                        _emit(
                            f"[PIDWAIT HANDOFF] uid={user_id} final_deadline={handoff_deadline} "
                            f"dt={handoff_deadline - start_time}"
                        )

            # Scan for the newest candidate created after launch_timestamp.
            best_pid = None
            best_ct = None
            try:
                for process in psutil.process_iter(['pid', 'name', 'create_time']):
                    try:
                        info = process.info or {}
                        if info.get('name') != self.process_name:
                            continue

                        pid = info.get('pid')
                        if not pid or pid == self.excluded_pid:
                            continue

                        create_time = info.get('create_time')
                        if not create_time or create_time <= launch_timestamp:
                            continue

                        owned = False
                        try:
                            owned = pid in tracker.process_owners
                        except Exception:
                            owned = False

                        if pid not in seen_candidate_pids and len(newer_candidates) < 8:
                            seen_candidate_pids.add(pid)
                            newer_candidates.append((pid, create_time, bool(owned)))

                        if owned or pid in ignored_pids:
                            continue

                        if (
                            best_ct is None
                            or create_time > best_ct
                            or (create_time == best_ct and (best_pid is None or pid > best_pid))
                        ):
                            best_pid = pid
                            best_ct = create_time
                    except Exception as e:
                        err = f"{type(e).__name__}: {e}"
                        if err != last_err:
                            _emit(f"[PIDWAIT ERROR] uid={user_id} err={err}")
                        last_err = err
                        continue
            except Exception as e:
                err = f"{type(e).__name__}: {e}"
                if err != last_err:
                    _emit(f"[PIDWAIT ERROR] uid={user_id} err={err}")
                last_err = err

            # Always prefer the newest process. If a newer one appears, switch and restart the stability window.
            if best_pid is not None and (picked_ct is None or best_ct > picked_ct):
                picked_pid = best_pid
                picked_ct = best_ct
                picked_at = now
                # Only extend the deadline to allow stabilization while we're still
                # in the initial wait; once we enter the handoff window, its deadline
                # is final.
                if handoff_deadline is None:
                    try:
                        deadline = max(deadline, min(hard_deadline, picked_at + stable_seconds))
                    except Exception:
                        pass
                try:
                    grace_map = getattr(tracker, "pid_grace_until", None)
                    if grace_map is None:
                        tracker.pid_grace_until = grace_map = {}
                    grace_map[user_id] = picked_at + stable_seconds
                except Exception:
                    pass
                _emit(f"[PIDWAIT PICK] uid={user_id} pid={picked_pid} ct={picked_ct}")

            # If the current pick survives for stable_seconds, accept it as the launch PID.
            required_alive = stable_seconds if handoff_deadline is None else 0.0
            if picked_pid is not None and picked_at is not None and (now - picked_at) >= required_alive:
                stable_alive = False
                try:
                    stable_alive = self.verify_process_active(picked_pid)
                except Exception as e:
                    err = f"{type(e).__name__}: {e}"
                    if err != last_err:
                        _emit(f"[PIDWAIT ERROR] uid={user_id} err={err}")
                    last_err = err
                    stable_alive = False

                if stable_alive:
                    try:
                        owned = picked_pid in tracker.process_owners
                    except Exception:
                        owned = False

                    if not owned:
                        try:
                            tracker.process_owners[picked_pid] = user_id
                        except Exception:
                            pass
                        try:
                            if picked_pid not in tracker.user_processes[user_id]:
                                tracker.user_processes[user_id].append(picked_pid)
                        except Exception:
                            pass
                    try:
                        tracker.creation_timestamps[picked_pid] = picked_ct
                    except Exception:
                        pass

                    _emit(
                        f"[PIDWAIT OK] uid={user_id} pid={picked_pid} ct={picked_ct} "
                        f"iters={iters} dt={now - start_time}"
                    )
                    return picked_pid

            time.sleep(0.5)

        _emit(
            f"[PIDWAIT TIMEOUT] uid={user_id} timeout={timeout} iters={iters} launch_ts={launch_timestamp} "
            f"newer_candidates={newer_candidates} last_err={last_err}"
        )
        return None

    def cleanup_dead_processes(self, tracker):
        def _emit(msg: str) -> None:
            sink = getattr(tracker, "debug_log", None) if tracker is not None else None
            if not callable(sink):
                sink = print
            try:
                sink(msg)
            except Exception:
                try:
                    print(msg)
                except Exception:
                    pass

        active_pids = set()
        for process in psutil.process_iter(['pid', 'name']):
            if process.info['name'] == self.process_name and process.info['pid'] != self.excluded_pid:
                active_pids.add(process.info['pid'])

        dead_pids = set(tracker.process_owners.keys()) - active_pids

        for pid in dead_pids:
            user_id = tracker.process_owners[pid]
            try:
                ct = tracker.creation_timestamps.get(pid)
            except Exception:
                ct = None
            _emit(f"[PID DEAD] pid={pid} uid={user_id} ct={ct}")
            if pid in tracker.user_processes.get(user_id, []):
                tracker.user_processes[user_id].remove(pid)
            del tracker.process_owners[pid]
            if pid in tracker.creation_timestamps:
                del tracker.creation_timestamps[pid]
        
        # NEW: move users with no live processes into the disconnected pool
        for uid, lst in list(tracker.user_processes.items()):
            if not lst:
                grace_until = 0
                try:
                    grace_until = (tracker.pid_grace_until or {}).get(uid, 0)
                except Exception:
                    grace_until = 0
                if grace_until and time.time() < grace_until:
                    continue
                tracker.user_server[uid] = "DISCONNECTED"

    def eliminate_orphaned_processes(self, tracker, valid_users):
        eliminated = False
        current_time = time.time()

        if tracker.initialization_mode:
            return False

        for process in psutil.process_iter(['pid', 'name', 'create_time']):
            if process.info['name'] == self.process_name and process.info['pid'] != self.excluded_pid:
                pid = process.info['pid']
                process_create_time = process.info['create_time']

                if current_time - process_create_time < tracker.protection_period:
                    continue

                if pid not in tracker.process_owners:
                    self.terminate_process(pid, tracker)
                    eliminated = True
                elif tracker.process_owners[pid] not in valid_users:
                    self.terminate_process(pid, tracker)
                    eliminated = True

        return eliminated

class GameLauncher:
    # Guards all GameLauncher instances in this Python process. The instance-level
    # guard below is not enough when a manual launcher, old ramp thread, or resumed
    # worker owns a different GameLauncher object.
    _global_launch_inflight_lock = threading.Lock()
    _global_launch_inflight = set()
    _global_launch_attempt_lock = threading.Lock()
    _global_window_geometry_lock = threading.Lock()
    _global_window_geometry_jobs = {}

    def __init__(self,
                 target_place,
                 process_mgr,
                 auth_handler,
                 process_tracker,
                 config_mgr,
                 launch_delay=4,
                 initial_delay=4,
                 log_fn=None):
        self.target_place     = target_place
        self.process_manager  = process_mgr
        self.auth_handler     = auth_handler
        self.tracker          = process_tracker
        self.cfg              = config_mgr

        self.launch_delay  = launch_delay
        self.initial_delay = initial_delay
        self.process_timeout = 20
        self.process_timeout = 20
        self.log = log_fn or print
        self._skip_log_until = {}  # (uid, label) -> epoch seconds

        # Prevent duplicate launches of the same uid from concurrent callers (ramp-up thread,
        # relaunch scheduler, disconnect handling, manual restarts, etc.).
        self._launch_inflight_lock = threading.Lock()
        self._launch_inflight = set()

    def _record_account_launch_activity(self, user_id, launched_at=None) -> None:
        marker = getattr(self.cfg, "mark_user_launched", None)
        if callable(marker):
            try:
                marker(str(user_id), launched_at if launched_at is not None else time.time())
            except Exception:
                pass


    def _extract_private_server_info(self, private_server_link, cookie=None):
        import re
        if not private_server_link:
            return None, None, "direct", cookie

        link = str(private_server_link or "").strip()

        pattern1 = r'roblox\.com/games/(\d+)/[^?]*\?privateServerLinkCode=([A-Za-z0-9_-]+)'
        m1 = re.search(pattern1, link)
        if m1:
            return m1.group(1), m1.group(2), "direct", cookie

        pattern2 = r'roblox\.com/share\?code=([A-Za-z0-9_-]+)&type=Server'
        m2 = re.search(pattern2, link)
        if m2:
            share_code = m2.group(1)
            if cookie:
                p, code, updated_cookie = self._convert_share_link(share_code, cookie)
                if updated_cookie:
                    cookie = updated_cookie
                if p and code:
                    return p, code, "resolved", cookie
                return None, share_code, "share", cookie
            return None, share_code, "share", cookie

        # Allow pasting just a linkCode value (privateServerLinkCode).
        if re.fullmatch(r"[A-Za-z0-9_-]{5,}", link):
            return None, link, "code", cookie

        return None, None, "invalid", cookie
    
    # main.py — inside class GameLauncher
    def log_skip(self, user_id: str, server_label: str, reason: str, throttle: float = 8.0) -> None:
        """
        Consistent, throttled [LAUNCH SKIP] logging usable from preflight checks.
        Keyed by (uid, label, reason) so you still see different reasons.
        """
        now = time.time()
        key = (user_id, server_label, reason)
        if self._skip_log_until.get(key, 0.0) <= now:
            self._skip_log_until[key] = now + float(throttle or 0)
            self.log(f"[LAUNCH SKIP] {user_id} -> {server_label} {reason}")


    def _maybe_enforce_roblox_window_geometry(self, user_id: str, pid: int) -> None:
        """Start a verified, launch-scoped geometry fixer in the background."""
        uid = str(user_id)
        # A new launch supersedes any watcher for the same account even when the
        # feature was just disabled or its saved settings became invalid.
        with GameLauncher._global_window_geometry_lock:
            previous = GameLauncher._global_window_geometry_jobs.get(uid)
            if previous is not None:
                try:
                    previous[1].set()
                except Exception:
                    pass

        try:
            if hasattr(self.cfg, "peek_settings"):
                settings = self.cfg.peek_settings() or {}
            elif hasattr(self.cfg, "load_settings"):
                settings = self.cfg.load_settings() or {}
            else:
                settings = {}
        except Exception:
            settings = {}

        rwg = settings.get("roblox_window_geometry", {}) or {}
        if not isinstance(rwg, dict):
            return
        if not bool(rwg.get("enforce_on_launch", False)):
            return

        try:
            geometry = WindowGeometry.from_settings(rwg)
        except (TypeError, ValueError, OverflowError):
            geometry = WindowGeometry(0, 0, 0, 0)
        if not geometry.is_valid:
            try:
                self.log(f"[WINPOS SKIP] uid={user_id} pid={pid} reason=invalid_geometry")
            except Exception:
                pass
            return

        cancel_event = threading.Event()
        job_token = object()
        with GameLauncher._global_window_geometry_lock:
            previous = GameLauncher._global_window_geometry_jobs.get(uid)
            if previous is not None:
                try:
                    previous[1].set()
                except Exception:
                    pass
            GameLauncher._global_window_geometry_jobs[uid] = (job_token, cancel_event, int(pid))

        def run_fixer() -> None:
            try:
                result = RobloxWindowGeometryFixer().fix(
                    int(pid),
                    geometry,
                    cancel_event=cancel_event,
                )
                if result.success:
                    self.log(
                        f"[WINPOS] uid={uid} pid={pid} hwnd={result.hwnd} "
                        f"attempts={result.attempts} -> x={geometry.x} y={geometry.y} "
                        f"w={geometry.width} h={geometry.height}"
                    )
                elif result.reason != "cancelled":
                    self.log(
                        f"[WINPOS FAIL] uid={uid} pid={pid} reason={result.reason} "
                        f"attempts={result.attempts} target=x={geometry.x} y={geometry.y} "
                        f"w={geometry.width} h={geometry.height} actual={result.actual_rect}"
                    )
            except Exception as exc:
                try:
                    self.log(f"[WINPOS FAIL] uid={uid} pid={pid} err={exc!r}")
                except Exception:
                    pass
            finally:
                with GameLauncher._global_window_geometry_lock:
                    current = GameLauncher._global_window_geometry_jobs.get(uid)
                    if current is not None and current[0] is job_token:
                        GameLauncher._global_window_geometry_jobs.pop(uid, None)

        try:
            thread = threading.Thread(
                target=run_fixer,
                name=f"roblox-window-fixer-{uid}",
                daemon=True,
            )
            thread.start()
        except Exception as exc:
            with GameLauncher._global_window_geometry_lock:
                current = GameLauncher._global_window_geometry_jobs.get(uid)
                if current is not None and current[0] is job_token:
                    GameLauncher._global_window_geometry_jobs.pop(uid, None)
            try:
                self.log(f"[WINPOS FAIL] uid={uid} pid={pid} reason=worker_start err={exc!r}")
            except Exception:
                pass


    def _convert_share_link(self, share_code, cookie):
        import requests, json
        cookie = str(cookie or "")
        if normalize_roblosecurity_cookie_value is not None:
            try:
                cookie = normalize_roblosecurity_cookie_value(cookie)
            except Exception:
                cookie = str(cookie or "")
        if not share_code or not cookie:
            return None, None, cookie
        with requests.Session() as session:
            return self._convert_share_link_in_session(share_code, cookie, session)

    def _convert_share_link_in_session(self, share_code, cookie, s):
        url = "https://apis.roblox.com/sharelinks/v1/resolve-link"
        payload = {"linkId": share_code, "linkType": "Server"}
        try:
            s.cookies.set(".ROBLOSECURITY", cookie, domain=".roblox.com", path="/")
        except Exception:
            s.cookies[".ROBLOSECURITY"] = cookie
        s.headers.update({
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0",
            "Referer": "https://www.roblox.com/"
        })

        def _maybe_update_cookie(resp) -> None:
            nonlocal cookie
            if not resp or extract_roblosecurity_from_requests_response is None:
                return
            try:
                updated = extract_roblosecurity_from_requests_response(resp, session=s)
            except Exception:
                updated = None
            if updated and updated != cookie:
                cookie = updated
                try:
                    s.cookies.set(".ROBLOSECURITY", cookie, domain=".roblox.com", path="/")
                except Exception:
                    pass
        try:
            r = s.post(url, json=payload, timeout=10)
            _maybe_update_cookie(r)
            if r.status_code == 403:
                csrf = r.headers.get("X-CSRF-TOKEN")
                if csrf:
                    s.headers["X-CSRF-TOKEN"] = csrf
                    r = s.post(url, json=payload, timeout=10)
                    _maybe_update_cookie(r)
            if r.status_code == 200:
                data = r.json()
                invite = data.get("privateServerInviteData") or {}
                place = str(invite.get("placeId") or "")
                link  = invite.get("linkCode")
                # NEW: remember this mapping globally so other users can compare labels
                try:
                    if link:
                        self.tracker.share_to_link[share_code] = {"place": place, "link": link}
                except Exception:
                    pass
                return place, link, cookie
        except Exception:
            pass
        return None, None, cookie

    def _get_share_resolver_cookies(self, *, prefer_cookie: str = "", exclude_uid: str = "") -> list[str]:
        """
        Return a prioritized list of cookies that can be used to resolve a Server share link.

        Share link resolution requires an authenticated request; alternate launch accounts may not
        have a cookie, so we can borrow any other stored cookie for the one-time resolve.
        """
        cookies: list[str] = []
        seen: set[str] = set()

        def _add(c: str) -> None:
            c = str(c or "").strip()
            if not c or c in seen:
                return
            seen.add(c)
            cookies.append(c)

        _add(prefer_cookie)

        try:
            peek = getattr(self.cfg, "peek_users", None)
            users = (peek() if callable(peek) else self.cfg.load_users()) or {}
        except Exception:
            users = {}

        if not isinstance(users, dict) or not users:
            return cookies

        # Prefer cookies from enabled, non-flagged, non-alternate accounts first.
        for uid, info in users.items():
            if exclude_uid and str(uid) == str(exclude_uid):
                continue
            if not isinstance(info, dict):
                continue
            if bool(info.get("alternate_launch", False)):
                continue
            if bool(info.get("disabled", False)) or bool(info.get("bad", False)) or bool(info.get("cap", False)):
                continue
            _add(info.get("cookie", ""))

        # Fallback: include any remaining cookies (even if flagged/disabled).
        for uid, info in users.items():
            if exclude_uid and str(uid) == str(exclude_uid):
                continue
            if not isinstance(info, dict):
                continue
            if bool(info.get("alternate_launch", False)):
                continue
            _add(info.get("cookie", ""))

        return cookies
    
    def compute_server_label(self, user_info: dict, cookie: str) -> str:
        """
        Return the exact server label we use at launch time:
        - Private server => first 10 chars of *linkCode* (not share code)
        - Public => 'Public:<placeId>'
        """
        psl = (user_info.get("private_server_link") or "").strip() if isinstance(user_info, dict) else ""
        place_cfg = user_info.get("place") if isinstance(user_info, dict) else None

        is_alternate = bool((user_info or {}).get("alternate_launch", False))

        # Parse quickly
        p, code, ltype, updated_cookie = self._extract_private_server_info(psl, cookie if not is_alternate else None)
        if (
            updated_cookie
            and cookie
            and updated_cookie != cookie
            and persist_updated_cookie is not None
        ):
            try:
                persist_updated_cookie(self.cfg, old_cookie=cookie, new_cookie=updated_cookie)
            except Exception:
                pass
            cookie = updated_cookie

        # If it's a SHARE link, prefer any previously learned mapping → linkCode
        if ltype == "share" and code:
            try:
                m = self.tracker.share_to_link.get(code)
            except Exception:
                m = None
            if m and m.get("link"):
                # adopt mapped values (now equivalent to a resolved direct link)
                p, code, ltype = (m.get("place") or ""), (m.get("link") or ""), "resolved"
            else:
                # try to resolve with the current cookie (may fail — that's fine)
                rp, rc, new_cookie = self._convert_share_link(code, cookie)
                if (
                    new_cookie
                    and cookie
                    and new_cookie != cookie
                    and persist_updated_cookie is not None
                ):
                    try:
                        persist_updated_cookie(self.cfg, old_cookie=cookie, new_cookie=new_cookie)
                    except Exception:
                        pass
                    cookie = new_cookie
                if rp and rc:
                    p, code, ltype = rp, rc, "resolved"
                elif is_alternate:
                    for resolver_cookie in self._get_share_resolver_cookies(prefer_cookie=cookie):
                        rp, rc, new_resolver_cookie = self._convert_share_link(code, resolver_cookie)
                        if (
                            new_resolver_cookie
                            and resolver_cookie
                            and new_resolver_cookie != resolver_cookie
                            and persist_updated_cookie is not None
                        ):
                            try:
                                persist_updated_cookie(self.cfg, old_cookie=resolver_cookie, new_cookie=new_resolver_cookie)
                            except Exception:
                                pass
                        if rp and rc:
                            p, code, ltype = rp, rc, "resolved"
                            break

        target_place = str(p or place_cfg or self.target_place)
        return (code[:10] if code else f"Public:{target_place}")


    def start_game_session(self, user_id, cookie, user_info=None, skip_cleanup=False):
        import os, time, random

        launch_ts = time.time()
        uid_key = str(user_id)
        original_cookie = str(cookie or "")

        # Fast-path: if this uid is already mid-launch, skip BEFORE any network/auth work or logs.
        with GameLauncher._global_launch_inflight_lock:
            if uid_key in GameLauncher._global_launch_inflight:
                server_label = "Unknown"
                try:
                    us = getattr(self.tracker, "user_server", {}) or {}
                    server_label = str(us.get(user_id) or us.get(uid_key) or server_label)
                except Exception:
                    pass
                try:
                    self.log_skip(uid_key, server_label, "launch_inflight_global", throttle=2.0)
                except Exception:
                    try:
                        self.log(f"[LAUNCH SKIP] {uid_key} -> {server_label} launch_inflight_global")
                    except Exception:
                        pass
                return False

        with self._launch_inflight_lock:
            if uid_key in self._launch_inflight:
                server_label = "Unknown"
                try:
                    us = getattr(self.tracker, "user_server", {}) or {}
                    server_label = str(us.get(user_id) or us.get(uid_key) or server_label)
                except Exception:
                    pass
                try:
                    self.log_skip(uid_key, server_label, "launch_inflight", throttle=2.0)
                except Exception:
                    try:
                        self.log(f"[LAUNCH SKIP] {uid_key} -> {server_label} launch_inflight")
                    except Exception:
                        pass
                return False

        # pull original config
        psl = ""
        if user_info and isinstance(user_info, dict):
            psl = user_info.get("private_server_link", "")

        is_alternate = bool((user_info or {}).get("alternate_launch", False))

        # parse target place / link-code (resolve share links early)
        place_id, private_code, link_type, updated_cookie = self._extract_private_server_info(
            psl, cookie if not is_alternate else None
        )
        if updated_cookie and cookie and updated_cookie != cookie:
            cookie = updated_cookie
            if persist_updated_cookie is not None and original_cookie and cookie != original_cookie:
                try:
                    persist_updated_cookie(self.cfg, user_id=str(user_id), new_cookie=cookie)
                    original_cookie = cookie
                except Exception:
                    pass
        if link_type == "share" and private_code:
            try:
                m = self.tracker.share_to_link.get(private_code)
            except Exception:
                m = None
            if m and m.get("place") and m.get("link"):
                place_id, private_code, link_type = str(m.get("place") or ""), str(m.get("link") or ""), "resolved"
            else:
                if is_alternate:
                    for resolver_cookie in self._get_share_resolver_cookies(prefer_cookie=cookie, exclude_uid=str(user_id)):
                        rp, rc, new_resolver_cookie = self._convert_share_link(private_code, resolver_cookie)
                        if (
                            new_resolver_cookie
                            and resolver_cookie
                            and new_resolver_cookie != resolver_cookie
                            and persist_updated_cookie is not None
                        ):
                            try:
                                persist_updated_cookie(self.cfg, old_cookie=resolver_cookie, new_cookie=new_resolver_cookie)
                            except Exception:
                                pass
                        if rp and rc:
                            place_id, private_code, link_type = rp, rc, "resolved"
                            break
                else:
                    rp, rc, new_cookie = self._convert_share_link(private_code, cookie)
                    if new_cookie and cookie and new_cookie != cookie:
                        cookie = new_cookie
                        if persist_updated_cookie is not None and original_cookie and cookie != original_cookie:
                            try:
                                persist_updated_cookie(self.cfg, user_id=str(user_id), new_cookie=cookie)
                                original_cookie = cookie
                            except Exception:
                                pass
                    if rp and rc:
                        place_id, private_code, link_type = rp, rc, "resolved"

        user_place_cfg = user_info.get("place") if isinstance(user_info, dict) else None
        target_place = place_id or user_place_cfg or self.target_place

        # server label (keep short-code for PS; public = place)
        server_label = (f"{(private_code or '')[:10]}" if private_code else f"Public:{target_place}")
        is_public = server_label.startswith("Public:")

        # High-signal launch attempt log (works in GUI + console)
        self.log(
            f"[LAUNCH] uid={user_id} place={target_place} label={server_label} "
            f"private={'yes' if private_code else 'no'} link_type={link_type} "
            f"mode={'alternate' if is_alternate else 'cookie'} "
            f"skip_cleanup={'yes' if skip_cleanup else 'no'}"
        )

        # ---- Reservation guard (prevents races vs handoff pre-joins) --------------
        allow_shared = bool((user_info or {}).get("allow_shared_server"))
        r = None  # IMPORTANT: always initialize so allow_shared=True doesn't break
        if not allow_shared:
            rs = getattr(self.tracker, "reserved_servers", {})
            r = rs.get(server_label)
        if r is not None and r.get("by") != user_id and r.get("exp", 0) > time.time():
            # throttle logging & backoff
            now = time.time()
            key = (user_id, server_label)
            if self._skip_log_until.get(key, 0) <= now:
                self._skip_log_until[key] = now + 8
                self.log(f"[LAUNCH SKIP] {user_id} -> {server_label} reserved by {r.get('by')} ({r.get('type')})")
            try:
                self.tracker.skip_until_by_user[user_id] = now + 10
            except Exception:
                pass
            return False

        # ---- One-per-server guard (live occupants) --------------------------------
        if not allow_shared and not is_public:
            for other_uid, other_label in (self.tracker.user_server or {}).items():
                if other_uid != user_id and other_label == server_label:
                    now = time.time()
                    key = (user_id, server_label)
                    if self._skip_log_until.get(key, 0) <= now:
                        self._skip_log_until[key] = now + 8
                        self.log(f"[LAUNCH SKIP] {user_id} -> {server_label} already occupied by {other_uid}")
                    try:
                        self.tracker.skip_until_by_user[user_id] = now + 30
                    except Exception:
                        pass
                    return False
        # ---- Build URL --------------------------------------------------------------
        if is_alternate:
            # Alternate mode: no cookies/auth ticket; launch via roblox:// protocol.
            # Public:  roblox://placeId=<place>
            # Private: roblox://placeId=<place>&linkCode=<code>
            if link_type == "share":
                self.log(f"[LAUNCH FAIL] uid={user_id} label={server_label} reason=share_link_unresolved")
                return False
            game_url = f"roblox://placeId={target_place}"
            if private_code:
                game_url += f"&linkCode={private_code}"
        else:
            auth_ticket, new_cookie, auth_meta = self.auth_handler.obtain_auth_ticket(cookie)
            if new_cookie and cookie and new_cookie != cookie:
                cookie = new_cookie
                if persist_updated_cookie is not None and original_cookie and cookie != original_cookie:
                    try:
                        persist_updated_cookie(self.cfg, user_id=str(user_id), new_cookie=cookie)
                        original_cookie = cookie
                    except Exception:
                        pass
            if not auth_ticket:
                auth_meta = auth_meta or {}
                failure_reason = str(auth_meta.get("failure_reason") or "no_response")
                should_mark_bad = bool(auth_meta.get("mark_bad", False))
                if should_mark_bad:
                    try:
                        should_mark_bad = bool(self.cfg.auto_bad_marking_enabled())
                    except Exception:
                        should_mark_bad = True
                self.log(
                    f"[LAUNCH FAIL] uid={user_id} label={server_label} "
                    f"reason=no_auth_ticket auth={failure_reason}"
                )
                if should_mark_bad:
                    self.cfg.mark_bad_cookie(user_id, True)
                if user_info is not None and should_mark_bad:
                    user_info["bad"] = True
                    user_info["inactive_since"] = time.time()
                return False

            browser_id = f"{random.randint(100000,130000)}{random.randint(100000,900000)}"
            if private_code:
                launcher_url = (
                    "https://assetgame.roblox.com/game/PlaceLauncher.ashx"
                    f"?request=RequestPrivateGame&placeId={target_place}&linkCode={private_code}"
                )
            else:
                launcher_url = (
                    "https://assetgame.roblox.com/game/PlaceLauncher.ashx"
                    f"?request=RequestGame&placeId={target_place}"
                )

            game_url = (
                "roblox-player://1/1+launchmode:play"
                f"+gameinfo:{auth_ticket}"
                f"+launchtime:{int(launch_ts * 1000)}"
                f"+browsertrackerid:{browser_id}"
                f"+placelauncherurl:{launcher_url}"
                "+robloxLocale:en_us+gameLocale:en_us"
            )

        # Per-user "inflight" launch guard: avoids double os.startfile()/PID waits for the same uid.
        with GameLauncher._global_launch_inflight_lock:
            if uid_key in GameLauncher._global_launch_inflight:
                try:
                    self.log_skip(uid_key, server_label, "launch_inflight_global", throttle=2.0)
                except Exception:
                    try:
                        self.log(f"[LAUNCH SKIP] {uid_key} -> {server_label} launch_inflight_global")
                    except Exception:
                        pass
                return False
            GameLauncher._global_launch_inflight.add(uid_key)

        with self._launch_inflight_lock:
            if uid_key in self._launch_inflight:
                with GameLauncher._global_launch_inflight_lock:
                    GameLauncher._global_launch_inflight.discard(uid_key)
                try:
                    self.log_skip(uid_key, server_label, "launch_inflight", throttle=2.0)
                except Exception:
                    try:
                        self.log(f"[LAUNCH SKIP] {uid_key} -> {server_label} launch_inflight")
                    except Exception:
                        pass
                return False
            self._launch_inflight.add(uid_key)

        asset_filter_prelaunch_applied = False
        asset_filter_controller = _get_optional_asset_request_filter_controller()
        merchant_prelaunch_applied = False
        merchant_controller = get_merchant_fix_controller()
        try:
            with GameLauncher._global_launch_attempt_lock:
                if not skip_cleanup:
                    for pid in self.tracker.user_processes.get(user_id, []).copy():
                        if pid != self.process_manager.excluded_pid:
                            self.process_manager.terminate_process(pid, self.tracker)

                if (
                    asset_filter_controller is not None
                    and asset_filter_controller.enabled
                ):
                    asset_filter_prelaunch_applied = bool(
                        asset_filter_controller.before_roblox_launch(
                            user_id, game_url
                        )
                    )
                else:
                    merchant_prelaunch_applied = bool(
                        merchant_controller.before_roblox_launch(user_id)
                    )
                pid_launch_ts = time.time()
                if asset_filter_prelaunch_applied:
                    self.log(
                        f"[LAUNCH] uid={user_id} label={server_label} "
                        "starting through Asset Request Filter"
                    )
                    asset_filter_controller.launch_roblox(game_url)
                else:
                    self.log(f"[LAUNCH] uid={user_id} label={server_label} calling os.startfile()")
                    os.startfile(game_url)
                self.log(f"[LAUNCH] uid={user_id} label={server_label} launcher returned, waiting for PID...")

                # Allow ProcessManager.await_new_process to emit into the same log sink
                if getattr(self, "tracker", None) is not None:
                    try:
                        self.tracker.debug_log = self.log
                    except Exception:
                        pass

                new_pid = self.process_manager.await_new_process(user_id, pid_launch_ts, self.process_timeout, self.tracker)
                if new_pid and asset_filter_prelaunch_applied:
                    try:
                        process_created_at = float(psutil.Process(int(new_pid)).create_time())
                        asset_filter_controller.on_roblox_process_created(
                            int(new_pid), user_id, process_created_at
                        )
                        asset_filter_prelaunch_applied = False
                    except Exception:
                        try:
                            self.process_manager.terminate_process(int(new_pid), self.tracker)
                        except Exception:
                            pass
                        raise
                elif new_pid and merchant_prelaunch_applied:
                    try:
                        process_created_at = float(psutil.Process(int(new_pid)).create_time())
                        merchant_controller.on_roblox_process_created(
                            int(new_pid), user_id, process_created_at
                        )
                        merchant_prelaunch_applied = False
                    except Exception:
                        try:
                            self.process_manager.terminate_process(int(new_pid), self.tracker)
                        except Exception:
                            pass
                        raise
            if new_pid:
                # clear bad flag if we just launched fine
                if user_info and user_info.get("bad", False):
                    self.cfg.mark_bad_cookie(user_id, False)
                    user_info["bad"] = False

                # record the live server label/code/place
                self.tracker.user_server[user_id]    = server_label
                self.tracker.user_ps_place[user_id]  = str(target_place)
                self.tracker.user_ps_code[user_id]   = private_code or ""

                # cache resolved owner
                owner_username = self._find_ps_owner_username(psl, private_code)
                if not owner_username and isinstance(user_info, dict):
                    owner_username = (user_info.get("username") or "").strip()
                self.tracker.server_owner[user_id] = owner_username or ""

                # release any reservation held by this uid (if present)
                try:
                    rs = getattr(self.tracker, "reserved_servers", {})
                    for lbl, meta in list(rs.items()):
                        if meta.get("by") == user_id:
                            rs.pop(lbl, None)
                except Exception:
                    pass

                try:
                    self._maybe_enforce_roblox_window_geometry(str(user_id), int(new_pid))
                except Exception:
                    pass

                try:
                    self._record_account_launch_activity(user_id, time.time())
                except Exception:
                    pass

                return True

            # failed to see a process — leave cleanup to caller/TTL
            self.log(
                f"[LAUNCH FAIL] uid={user_id} label={server_label} reason=pid_not_found "
                f"timeout={self.process_timeout}"
            )
            return False

        except Exception as e:
            # on exception, do nothing; TTL will prune any stale reservations
            try:
                self.log(f"[LAUNCH ERROR] uid={user_id} label={server_label} err={e!r}")
                import traceback
                self.log(f"[LAUNCH TRACE] uid={user_id} label={server_label}\n{traceback.format_exc()}")
            except Exception:
                pass
            return False
        finally:
            if asset_filter_prelaunch_applied and asset_filter_controller is not None:
                asset_filter_controller.cancel_prelaunch(
                    user_id,
                    "launch did not produce a usable Roblox process",
                )
            if merchant_prelaunch_applied:
                merchant_controller.cancel_prelaunch(user_id, "launch did not produce a usable Roblox process")
            with self._launch_inflight_lock:
                self._launch_inflight.discard(uid_key)
            with GameLauncher._global_launch_inflight_lock:
                GameLauncher._global_launch_inflight.discard(uid_key)


    def initialize_all_sessions(self, user_configs: dict):
        import time
        self.tracker.initialization_mode = True
        try:
            ordered_configs = sort_user_items_by_launch_priority((user_configs or {}).items())
            for idx, (user_id, user_info) in enumerate(ordered_configs):
                if user_info.get("bad", False) or user_info.get("cap", False):
                    continue
                cookie = user_info.get("cookie", "") if isinstance(user_info, dict) else user_info
                for pid in self.tracker.user_processes.get(user_id, []).copy():
                    if self.process_manager.verify_process_active(pid):
                        self.process_manager.terminate_process(pid, self.tracker)
                self.start_game_session(user_id, cookie, user_info, skip_cleanup=True)
                if idx < len(ordered_configs) - 1:
                    time.sleep(self.initial_delay)
        finally:
            self.tracker.initialization_mode = False
        # --- PS owner resolution helpers ----------------------------------------

    def _extract_code_quick(self, link: str) -> str:
        """Best-effort parse of a private server code from a link (no network)."""
        if not link:
            return ""
        import re
        # Direct link: ...?privateServerLinkCode=XXXXXXXX
        m = re.search(r'privateServerLinkCode=([A-Za-z0-9_-]+)', link)
        if m:
            return m.group(1)
        # Share link: .../share?code=XXXXXXXX&type=Server
        m = re.search(r'/share\?code=([A-Za-z0-9_-]+)&type=Server', link)
        if m:
            return m.group(1)
        return ""

    def _find_ps_owner_username(self, psl: str, private_code: str = "") -> str:
        """
        Determine the PS owner by comparing the current link/code to the users.json entries.
        Rule: the user whose configured private_server_link matches (by exact link OR by code)
              is considered the owner.
        """
        try:
            peek = getattr(self.cfg, "peek_users", None)
            users = (peek() if callable(peek) else self.cfg.load_users()) or {}
        except Exception:
            users = {}

        # Normalize target
        target_code = (private_code or self._extract_code_quick(psl) or "").strip()
        target_link = (psl or "").strip()

        # 1) Exact link match
        if target_link:
            for _, info in users.items():
                if isinstance(info, dict) and (info.get("private_server_link") or "").strip() == target_link:
                    return (info.get("username") or "").strip()

        # 2) Code match
        if target_code:
            for _, info in users.items():
                link = (info.get("private_server_link") or "").strip()
                if not link:
                    continue
                code = self._extract_code_quick(link)
                if code and code == target_code:
                    return (info.get("username") or "").strip()

        return ""


# ──────────────────────────────────────────────────────────────
# 1-C. execute_main_loop – new “process-only” heartbeat
# ──────────────────────────────────────────────────────────────
def execute_main_loop():
    manager      = RobloxManager()
    process_mgr  = ProcessManager(manager.excluded_pid)
    launcher = GameLauncher(
        manager.target_place,
        process_mgr,
        manager.auth_handler,
        manager.process_tracker,
        manager.config_manager,
        launch_delay=manager.timeouts["launch_delay"],
        initial_delay=manager.timeouts["initial_delay"]
)


    # track the last launch so we honour launch_delay
    user_state = {
        uid: {"last_launch": 0,
              "log_miss_streak": 0,
              "log_generation_baseline": "",
              "user_info" : info}
        for uid, info in sort_user_items_by_launch_priority(manager.settings.items())
    }

    for uid, st in user_state.items():
        uname = str((st.get("user_info") or {}).get("username", "") or "").strip().lower()
        if uname:
            baseline = find_log_match(uname).match
            st["log_generation_baseline"] = baseline.generation_id if baseline else ""

    # fire everything once on boot
    launcher.initialize_all_sessions(manager.settings)
    for uid in user_state:
        user_state[uid]["last_launch"] = time.time()
    last_global_launch_at = time.time()

    # ───── main loop ─────
    tickers = {'window': 0, 'cleanup': 0}
    cap_watchdog_cfg = normalize_cap_watchdog_settings(
        (manager.config_manager.load_settings() or {}).get("cap_watchdog")
    )
    preconnect_tracker = PreconnectTracker(
        grace_seconds=cap_watchdog_cfg["missing_username_timeout_seconds"]
    )
    while True:
        now = time.time()

        # housekeeping
        if now - tickers['cleanup'] >= manager.check_intervals['cleanup']:
            process_mgr.cleanup_dead_processes(manager.process_tracker)
            process_mgr.eliminate_orphaned_processes(
                manager.process_tracker, set(manager.settings.keys())
            )
            tickers['cleanup'] = now

        if now - tickers['window'] >= manager.check_intervals['window']:
            for pid, nwin in process_mgr.count_windows_by_process().items():
                if nwin > manager.window_limit and pid != manager.excluded_pid:
                    process_mgr.terminate_process(pid, manager.process_tracker)
            tickers['window'] = now
            
        # --- NEW: pre-connect watchdog (headless) -----------------------------
        now = time.time()

        for uid, pids in list(manager.process_tracker.user_processes.items()):
            uid_s = str(uid)
            live_pids = [pid for pid in pids if process_mgr.verify_process_active(pid)]
            if not live_pids:
                preconnect_tracker.reset(uid_s)
                continue

            info = manager.settings.get(uid_s, {}) or {}
            uname = str(info.get("username", "")).lower()
            if not uname:
                preconnect_tracker.reset(uid_s)
                continue  # nothing to check

            process_ct = max(manager.process_tracker.creation_timestamps.get(pid, now) for pid in live_pids)
            lookup = find_log_match(uname, not_before=float(process_ct) - 15.0)
            baseline_generation = str(
                (user_state.get(uid_s, {}) or {}).get("log_generation_baseline", "") or ""
            )
            if lookup.match and baseline_generation == lookup.match.generation_id:
                lookup = LogLookupResult("conclusively_missing", health=lookup.health)
            decision = preconnect_tracker.observe(
                uid_s,
                launch_token=float(process_ct),
                live=True,
                lookup=lookup,
            )
            if decision == "confirmed":
                try:
                    user_state[uid_s]["log_miss_streak"] = 0
                    user_state[uid_s]["log_generation_baseline"] = ""
                except Exception:
                    pass
            elif decision == "timed_out":
                    st0 = user_state.get(uid_s, {})
                    mark_launch_last_once(st0)
                    user_state[uid_s] = st0
                    # failed to ever attach to a log with the username — recycle it
                    if not bool(info.get("cap", False)):
                        try:
                            streak, _counted, reached_limit = increment_cap_counter(
                                st0,
                                enabled=cap_watchdog_cfg["missing_username_increments_cap"],
                                limit=cap_watchdog_cfg["cap_counter_limit"],
                            )
                            user_state[uid_s] = st0
                        except Exception:
                            streak = 0
                            reached_limit = False

                        if reached_limit:
                            try:
                                manager.config_manager.mark_cap_flag(uid_s, True)
                            except Exception:
                                pass
                            try:
                                info["cap"] = True
                                manager.settings[uid_s]["cap"] = True
                                user_state[uid_s]["user_info"]["cap"] = True
                            except Exception:
                                pass
                    for pid in live_pids:
                        process_mgr.terminate_process(pid, manager.process_tracker)
                    manager.process_tracker.user_server[uid_s] = "DISCONNECTED"
                    preconnect_tracker.reset(uid_s)
        # --- END new watchdog --------------------------------------------------

        # --- build eligible candidates for this tick ---------------------------------
        eligible = []   # list of tuples (uid, st, cookie, info, server_label)

        # snapshot once for speed/readability
        servers_live = dict(manager.process_tracker.user_server or {})
        skip_ttl     = dict(manager.process_tracker.skip_until_by_user or {})
        reserved     = dict(manager.process_tracker.reserved_servers or {})

        for uid, st in user_state.items():
            # 1) live process? then skip (but keep 'Disconnected' marker fresh)
            live_pids = [pid for pid in manager.process_tracker.user_processes.get(uid, [])
                        if process_mgr.verify_process_active(pid)]
            if not live_pids:
                grace_until = 0
                try:
                    grace_until = (manager.process_tracker.pid_grace_until or {}).get(uid, 0)
                except Exception:
                    grace_until = 0
                if not (grace_until and now < grace_until):
                    manager.process_tracker.user_server[uid] = "DISCONNECTED"
            if live_pids:
                continue

            # 2) honor this account's launch_delay
            if (now - st["last_launch"]) < manager.timeouts['launch_delay']:
                continue

            # 3) per-user backoff after a skip
            if now < skip_ttl.get(uid, 0):
                continue

            # 4) compute target label exactly as launcher will
            info   = st["user_info"] if isinstance(st["user_info"], dict) else {}
            if isinstance(info, dict) and (info.get("bad", False) or info.get("cap", False) or info.get("disabled", False)):
                continue
            cookie = info.get("cookie", "") if isinstance(info, dict) else info
            server_label = launcher.compute_server_label(info, cookie)
            is_public = server_label.startswith("Public:")

            # 5) preflight checks with LOGGING (do NOT bump last_launch on skips)
            #    (a) already occupied by someone else?
            if not is_public:
                occupied_by = next(
                    (other_uid for other_uid, other_label in servers_live.items()
                    if other_uid != uid and other_label == server_label),
                    None
                )
                if occupied_by:
                    manager.process_tracker.skip_until_by_user[uid] = now + 30
                    launcher.log_skip(uid, server_label, f"already occupied by {occupied_by}")
                    continue

            #    (b) reserved by an in-flight handoff/normal?
            r = reserved.get(server_label)
            if r and r.get("by") != uid and r.get("exp", 0) > now:
                manager.process_tracker.skip_until_by_user[uid] = now + 10
                launcher.log_skip(uid, server_label, f"reserved by {r.get('by')} ({r.get('type')})")
                continue

            #    (c) same-owner guard (avoid launching into a PS whose owner is already active)
            pslink = (info.get("private_server_link") or "").strip()
            owner  = launcher._find_ps_owner_username(
                pslink, "" if server_label.startswith("Public:") else server_label
            )
            if owner:
                owner_lc = owner.strip().lower()
                same_owner_live = any(
                    (other_uid != uid) and
                    ((manager.settings.get(other_uid, {}).get("username") or "").strip().lower() == owner_lc)
                    for other_uid in servers_live
                )
                if same_owner_live:
                    manager.process_tracker.skip_until_by_user[uid] = now + 30
                    launcher.log_skip(uid, server_label, "same owner already active")
                    continue

            # if we got here, this uid is a valid candidate for launching this tick
            eligible.append((uid, st, cookie, info, server_label))

        # --- deterministic: one-shot demotions last, then launch priority ---
        eligible = [
            row
            for _idx, row in sorted(
                enumerate(eligible),
                key=lambda pair: launch_queue_sort_key(
                    pair[1][0],
                    pair[1][3] if isinstance(pair[1][3], dict) else {},
                    pair[1][1] if isinstance(pair[1][1], dict) else {},
                    pair[0],
                ),
            )
        ]

        global_launch_delay = max(
            0.0,
            float(manager.timeouts.get('launch_delay', 0) or 0),
        )
        if (now - last_global_launch_at) < global_launch_delay:
            eligible = []

        for uid, st, cookie, info, server_label in eligible:
            uname = str(info.get("username", "") or "").strip().lower() if isinstance(info, dict) else ""
            baseline = find_log_match(uname).match if uname else None
            st["log_generation_baseline"] = baseline.generation_id if baseline else ""
            attempt_started = time.time()
            last_global_launch_at = attempt_started
            consume_launch_last_once(st)
            ok = launcher.start_game_session(uid, cookie, info)
            st["last_launch"] = attempt_started  # every attempt consumes the slot
            preconnect_tracker.reset(uid)
            if not ok:
                break
            if ok:
                break                         # launched one → stop this tick

        time.sleep(manager.check_intervals['main_tick'])


class WorkerThread(QThread):
    log_signal     = Signal(str)
    status_signal  = Signal(object)
    process_signal = Signal(object)
    multiscope_signal = Signal(object)   # drives the Multiscope tab
    multiscope_diagnostics_signal = Signal(object)
    multiscope_log_signal = Signal(str)
    merchant_signal = Signal(str, str)   # uid, merchant for Auto-Actions triggers
    ready_signal = Signal()

    def __init__(self, cfg_manager, resume_state: Optional[dict] = None):
        super().__init__()
        self.cfg_manager      = cfg_manager
        self._resume_state    = resume_state
        self.development_service_handler = None
        self.running          = False
        self._stop_event      = threading.Event()
        self._resuming_from_snapshot = isinstance(resume_state, dict) and bool(resume_state)
        self.manager          = None
        self.process_mgr      = None
        self.launcher         = None
        self._ramp_thread     = None


        self.user_states      = {}
        self.timing_trackers  = {}
        
        # cooldown map: uid -> expiry epoch
        self._recent_handoffs = {}
        # seconds to protect the spare after we swap pools
        self.handoff_grace = 20

        self.restart_threshold = 0
        self.initial_delay     = 0
        self.launch_wait_for_log_mode = False
        self.msedgewebview2_limiter_enabled = True
        self._launch_tracking_lock = threading.Lock()
        self._launch_slot_lock = threading.Lock()
        self._latest_launch_pending_uid: Optional[str] = None
        self._launch_gate_uid: Optional[str] = None
        self._launch_gate_started_at: float = 0.0
        self._launch_gate_min_delay_s: float = 0.0
        self._launch_gate_log_confirmed_uid: Optional[str] = None
        self._launch_gate_log_baseline: Optional[dict] = None
        self._launch_gate_debug_last_key: str = ""
        self._launch_gate_debug_last_ts: float = 0.0
        self._msedge_timed_loop_active: bool = False
        self._msedge_timed_loop_next_at: float = 0.0
        self._msedge_timed_loop_interval_s: float = 2.0

        # Spare / handoff controls
        self.spares_mode       = False
        self.handoff_lead      = 25
        self.early_join_window = 90
        
        self._spares_num = 1    # numerator for fraction like 1/2, 3/4, 4/5
        self._spares_den = 2

        self.active_pool = set()      # type: Set[str]
        self.spare_pool  = set()      # type: Set[str]
        self.active_pool_order = []   # type: List[str]
        self.spare_pool_order = []    # type: List[str]
        self._last_pool_log_signature = None
        self.handoff_for = {}         # type: Dict[str, str]     # donor_uid -> spare_uid
        self.last_launch = {}         # type: Dict[str, float]   # uid -> epoch of last launch
        self._skip_until_by_user = {}   # uid -> epoch (per-user backoff after a conflict)
        self._restart_cursor = 0        # round-robin pointer into the restartables ring


        self._last_proc_count = 0
        self._last_growth_ts  = time.time()
        self._active_pids_by_uid: Dict[str, Tuple[int, ...]] = {}
        self._last_process_snapshot: Optional[dict] = None
        self._server_context_by_label: Dict[str, Tuple[str, str]] = {}
        self._private_server_owner_by_code: Dict[str, str] = {}
        self._username_uid_index: Dict[str, str] = {}
        self.log_inactivity_timeout = DEFAULT_CAP_WATCHDOG_SETTINGS["in_menu_none_timeout_seconds"]
        self._action_queue = queue.Queue()
        self._antiafk_action_lock = threading.Lock()
        self._antiafk_last_action_by_uid: Dict[str, float] = {}

        # Multiscope
        self.ms = None  # ← NEW: MultiScopeEngine instance
        
        self._multiscope_user_grace_until: Dict[str, float] = {}
        self._multiscope_synced_user_ids: Tuple[str, ...] = ()
        self._last_good_set = set()  # tracks which users are currently 'good' (flagged/disabled == False)
        self._reservations_ttl = 60  # seconds a server is "held" by a handoff pre-join
        self.preconnect_grace = DEFAULT_CAP_WATCHDOG_SETTINGS["missing_username_timeout_seconds"]
        self._preconnect_tracker = PreconnectTracker(grace_seconds=float(self.preconnect_grace))
        self.missing_username_increments_cap = bool(
            DEFAULT_CAP_WATCHDOG_SETTINGS["missing_username_increments_cap"]
        )
        self.in_menu_none_increments_cap = bool(
            DEFAULT_CAP_WATCHDOG_SETTINGS["in_menu_none_increments_cap"]
        )
        self.cap_counter_limit = int(DEFAULT_CAP_WATCHDOG_SETTINGS["cap_counter_limit"])
        self._waiting_usernames_since = {}  # uid -> epoch; cleaned up automatically
        self._boot_phase = True  # use initial_delay for any launches during ramp

        self._bootstrap_multiscope_rows: Optional[list] = None
        self._bootstrap_multiscope_deadline: float = 0.0
        try:
            if isinstance(resume_state, dict):
                rows = resume_state.get("multiscope_rows")
                if isinstance(rows, list) and rows:
                    self._bootstrap_multiscope_rows = rows
                    self._bootstrap_multiscope_deadline = time.time() + 12.0
        except Exception:
            self._bootstrap_multiscope_rows = None
            self._bootstrap_multiscope_deadline = 0.0

    def record_antiafk_action(self, uid: str, ts: Optional[float] = None) -> None:
        uid_s = str(uid or "").strip()
        if not uid_s:
            return
        try:
            ts_f = time.time() if ts is None else float(ts)
        except Exception:
            ts_f = time.time()
        try:
            with self._antiafk_action_lock:
                self._antiafk_last_action_by_uid[uid_s] = max(
                    float(self._antiafk_last_action_by_uid.get(uid_s, 0.0) or 0.0), ts_f,
                )
        except Exception:
            pass

    def _get_antiafk_last_action_at(self, uid: str) -> float:
        uid_s = str(uid or "").strip()
        if not uid_s:
            return 0.0
        try:
            with self._antiafk_action_lock:
                return float(self._antiafk_last_action_by_uid.get(uid_s, 0.0) or 0.0)
        except Exception:
            return 0.0

    def _current_launch_gate_delay(self) -> float:
        try:
            if bool(getattr(self, "_boot_phase", False)):
                delay = float(getattr(self, "initial_delay", 0) or 0)
            else:
                timeouts = (getattr(self.manager, "timeouts", {}) or {})
                delay = float(timeouts.get("launch_delay", 0) or 0)
        except Exception:
            delay = 0.0

        if delay <= 0:
            try:
                delay = float(getattr(getattr(self, "launcher", None), "launch_delay", 0) or 0)
            except Exception:
                delay = 0.0
        return max(0.0, delay)

    def _last_recorded_launch_at(self) -> float:
        latest = 0.0

        try:
            latest = max(latest, float((getattr(self, "timing_trackers", {}) or {}).get("relaunch", 0) or 0))
        except Exception:
            pass

        try:
            for st in (getattr(self, "user_states", {}) or {}).values():
                if not isinstance(st, dict):
                    continue
                try:
                    latest = max(latest, float(st.get("last_launch", 0) or 0))
                except Exception:
                    continue
        except Exception:
            pass

        try:
            for ts in (getattr(self, "last_launch", {}) or {}).values():
                try:
                    latest = max(latest, float(ts or 0))
                except Exception:
                    continue
        except Exception:
            pass

        return max(0.0, latest)

    def _sync_global_launch_timer(self, launched_at: Optional[float] = None) -> None:
        try:
            ts = time.time() if launched_at is None else float(launched_at)
        except Exception:
            ts = time.time()
        if ts <= 0:
            return

        try:
            if not isinstance(getattr(self, "timing_trackers", None), dict):
                self.timing_trackers = {}
            current = float(self.timing_trackers.get("relaunch", 0) or 0)
            self.timing_trackers["relaunch"] = max(current, ts)
        except Exception:
            pass

    def _seconds_until_launch_delay_ready(self, now: Optional[float] = None) -> float:
        delay = self._current_launch_gate_delay()
        if delay <= 0:
            return 0.0
        try:
            ts = time.time() if now is None else float(now)
        except Exception:
            ts = time.time()
        last_launch_at = self._last_recorded_launch_at()
        if last_launch_at <= 0:
            return 0.0
        return max(0.0, (last_launch_at + delay) - ts)

    def _wait_for_launch_delay_ready(self, reason: str = "launch") -> bool:
        last_log_at = 0.0
        reason_s = str(reason or "launch")
        while self.running and not self._stop_event.is_set():
            remain = self._seconds_until_launch_delay_ready()
            if remain <= 0.0:
                return True

            now = time.time()
            if last_log_at <= 0.0 or (now - last_log_at) >= 5.0:
                try:
                    self._log(f"[LaunchDelay] {reason_s}: waiting {remain:.1f}s before next launch")
                except Exception:
                    pass
                last_log_at = now

            if self._stop_event.wait(min(1.0, max(0.1, remain))):
                break
        return False

    def _wait_for_launch_slot_ready(self, reason: str = "launch") -> bool:
        while self.running and not self._stop_event.is_set():
            if not self._wait_for_launch_delay_ready(reason):
                return False
            if not self._wait_for_launch_gate_ready():
                return False
            if self._try_reserve_launch_slot():
                return True
            # Another launch path won the slot between the two checks.  Loop
            # through the normal wait so concurrent ramp/manual work cannot
            # start two accounts in the same delay window.
        return False

    def _try_reserve_launch_slot(
        self,
        *,
        now: Optional[float] = None,
        strict_log_matches: Optional[dict] = None,
        live_by_uid: Optional[dict] = None,
    ) -> bool:
        try:
            ts = time.time() if now is None else float(now)
        except Exception:
            ts = time.time()
        with self._launch_slot_lock:
            if self._seconds_until_launch_delay_ready(ts) > 0.0:
                return False
            if not self._is_launch_gate_ready(
                now=ts,
                strict_log_matches=strict_log_matches,
                live_by_uid=live_by_uid,
            ):
                return False
            # Reserve before network/auth/PID work begins.  Failed and
            # false-negative attempts must consume the same delay as success.
            self._sync_global_launch_timer(ts)
            return True

    def _clear_launch_gate(self, uid: Optional[str] = None) -> None:
        try:
            with self._launch_tracking_lock:
                if uid is not None and self._launch_gate_uid != str(uid):
                    return
                self._launch_gate_uid = None
                self._launch_gate_started_at = 0.0
                self._launch_gate_min_delay_s = 0.0
                self._launch_gate_log_confirmed_uid = None
                self._launch_gate_log_baseline = None
        except Exception:
            pass

    def _capture_user_log_baseline(self, uid: str) -> dict:
        uid_s = str(uid)
        baseline = {"path": "", "generation_id": "", "session_started_at": 0.0, "marker_offset": -1}
        try:
            st = self.user_states.get(uid_s, {}) or {}
            info = st.get("user_info", {}) if isinstance(st, dict) else {}
            if not isinstance(info, dict):
                info = {}
            uname = str(info.get("username", "") or "").strip().lower()
            if not uname:
                return baseline
            lookup = find_log_match(uname)
            match = lookup.match
            if match is None:
                return baseline
            baseline.update({
                "path": str(match.path),
                "generation_id": str(match.generation_id),
                "session_started_at": float(match.session_started_at),
                "marker_offset": int(match.marker_offset),
            })
        except Exception:
            pass
        return baseline

    def _register_successful_launch(
        self,
        uid: str,
        launched_at: Optional[float] = None,
        *,
        log_baseline: Optional[dict] = None,
    ) -> None:
        uid_s = str(uid)
        # A prior process may already have reached the confirmed state.  Reset
        # explicitly here instead of relying solely on a new PID creation time;
        # PID registration can lag and timestamps may be temporarily missing.
        try:
            self._preconnect_tracker.reset(uid_s)
        except Exception:
            pass
        try:
            self.user_states.setdefault(uid_s, {})["log_generation_baseline"] = str(
                (log_baseline or {}).get("generation_id") or ""
            )
        except Exception:
            pass
        try:
            ts = time.time() if launched_at is None else float(launched_at)
        except Exception:
            ts = time.time()
        min_delay = self._current_launch_gate_delay()
        try:
            with self._launch_tracking_lock:
                self._latest_launch_pending_uid = uid_s
                if self.launch_wait_for_log_mode:
                    self._launch_gate_uid = uid_s
                    self._launch_gate_started_at = ts
                    self._launch_gate_min_delay_s = max(0.0, float(min_delay))
                    self._launch_gate_log_confirmed_uid = None
                    self._launch_gate_log_baseline = dict(log_baseline or {})
                else:
                    self._launch_gate_uid = None
                    self._launch_gate_started_at = 0.0
                    self._launch_gate_min_delay_s = 0.0
                    self._launch_gate_log_confirmed_uid = None
                    self._launch_gate_log_baseline = None
        except Exception:
            pass
        try:
            st = self.user_states.get(uid_s, {})
            if isinstance(st, dict):
                st["multiscope_log_recovered"] = False
                st["multiscope_log_recover_retry_after"] = 0.0
        except Exception:
            pass
        self._sync_global_launch_timer(ts)
        if self.launch_wait_for_log_mode:
            self._log_launch_gate_debug(
                f"set:{uid_s}",
                f"set gate uid={uid_s} min_delay={max(0.0, float(min_delay)):.1f}s",
                min_interval_s=0.0,
            )

    def _mark_user_log_confirmed(self, uid: str) -> None:
        uid_s = str(uid)
        try:
            with self._launch_tracking_lock:
                if self._launch_gate_uid != uid_s:
                    return
                if self._launch_gate_log_confirmed_uid == uid_s:
                    return
                gate_started = float(self._launch_gate_started_at or 0.0)
                baseline = dict(self._launch_gate_log_baseline or {})
        except Exception:
            return

        if not self._user_has_strict_log_match(uid_s, baseline=baseline, gate_started=gate_started):
            return

        marked = False
        try:
            with self._launch_tracking_lock:
                if self._launch_gate_uid == uid_s and self._launch_gate_log_confirmed_uid != uid_s:
                    self._launch_gate_log_confirmed_uid = uid_s
                    marked = True
        except Exception:
            pass
        if marked:
            self._log_launch_gate_debug(
                f"confirm:{uid_s}",
                f"uid={uid_s} strict log confirmed",
                min_interval_s=0.0,
            )

    def _log_launch_gate_debug(self, key: str, message: str, *, min_interval_s: float = 1.0) -> None:
        key_s = str(key or "")
        try:
            now = float(time.time())
        except Exception:
            now = 0.0

        try:
            last_key = str(getattr(self, "_launch_gate_debug_last_key", "") or "")
            last_ts = float(getattr(self, "_launch_gate_debug_last_ts", 0.0) or 0.0)
        except Exception:
            last_key = ""
            last_ts = 0.0

        try:
            gate_s = max(0.0, float(min_interval_s))
        except Exception:
            gate_s = 0.0

        if key_s and last_key == key_s and gate_s > 0 and (now - last_ts) < gate_s:
            return

        try:
            self._launch_gate_debug_last_key = key_s
            self._launch_gate_debug_last_ts = now
        except Exception:
            pass

        try:
            self._log(f"[LaunchGate] {message}")
        except Exception:
            pass

    def _user_has_strict_log_match(
        self,
        uid: str,
        *,
        baseline: Optional[dict] = None,
        gate_started: Optional[float] = None,
    ) -> bool:
        matched, _status = self._strict_log_observation(
            uid,
            baseline=baseline,
            gate_started=gate_started,
        )
        return matched

    def _strict_log_observation(
        self,
        uid: str,
        *,
        baseline: Optional[dict] = None,
        gate_started: Optional[float] = None,
    ) -> tuple[bool, str]:
        try:
            st = self.user_states.get(str(uid), {}) or {}
            info = st.get("user_info", {}) if isinstance(st, dict) else {}
            if not isinstance(info, dict):
                info = {}
            uname = str(info.get("username", "") or "").strip().lower()
            if not uname:
                return False, "conclusively_missing"
            started = float(gate_started or 0.0)
            lookup = find_log_match(uname, not_before=(started - 15.0) if started > 0 else None)
            match = lookup.match
            if match is None:
                return False, str(lookup.status)

            baseline = baseline if isinstance(baseline, dict) else None
            if baseline:
                base_generation = str(baseline.get("generation_id") or "")
                if base_generation and base_generation == match.generation_id:
                    return False, "conclusively_missing"
            if started > 0:
                valid = float(match.session_started_at) >= (started - 15.0)
                return valid, "matched" if valid else "conclusively_missing"
            return True, "matched"
        except Exception:
            return False, "unhealthy"

    def _is_user_live(self, uid: str) -> bool:
        try:
            pids = list(self.manager.process_tracker.user_processes.get(str(uid), []) or [])
        except Exception:
            pids = []
        for pid in pids:
            try:
                if self.process_mgr.verify_process_active(pid):
                    return True
            except Exception:
                continue
        return False

    def _is_launch_gate_ready(
        self,
        *,
        now: Optional[float] = None,
        strict_log_matches: Optional[dict] = None,
        live_by_uid: Optional[dict] = None,
    ) -> bool:
        if not self.launch_wait_for_log_mode:
            return True

        try:
            with self._launch_tracking_lock:
                gate_uid = self._launch_gate_uid
                gate_started = float(self._launch_gate_started_at or 0.0)
                gate_min = float(self._launch_gate_min_delay_s or 0.0)
                gate_confirmed = (self._launch_gate_log_confirmed_uid == self._launch_gate_uid)
                gate_baseline = dict(self._launch_gate_log_baseline or {})
        except Exception:
            gate_uid = None
            gate_started = 0.0
            gate_min = 0.0
            gate_confirmed = False
            gate_baseline = {}

        if not gate_uid:
            return True

        ts = time.time() if now is None else float(now)
        elapsed = max(0.0, ts - gate_started)

        st = self.user_states.get(gate_uid, {}) if isinstance(self.user_states, dict) else {}
        info = st.get("user_info", {}) if isinstance(st, dict) else {}
        if not isinstance(info, dict):
            info = {}
        if (not st) or bool(info.get("bad", False) or info.get("cap", False) or info.get("disabled", False)):
            self._log_launch_gate_debug(
                f"open:invalid:{gate_uid}",
                f"open uid={gate_uid} reason=state_invalid_or_flagged",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        # The configured spacing is unconditional.  A process which exits or
        # has not been registered yet may fail open for log verification only
        # after the launch-delay window has elapsed.
        if elapsed < max(0.0, gate_min):
            remain = max(0.0, gate_min - elapsed)
            self._log_launch_gate_debug(
                f"wait:min_delay:{gate_uid}:{int(remain)}",
                f"wait uid={gate_uid} reason=min_delay elapsed={elapsed:.1f}s remain={remain:.1f}s",
                min_interval_s=1.0,
            )
            return False

        live = None
        if isinstance(live_by_uid, dict):
            try:
                live = bool(live_by_uid.get(gate_uid, False))
            except Exception:
                live = None
        if live is None:
            live = self._is_user_live(gate_uid)
        if not live:
            # Don't deadlock launches if the "latest launched" process died before log confirmation.
            self._log_launch_gate_debug(
                f"open:not_live:{gate_uid}",
                f"open uid={gate_uid} reason=not_live",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        if gate_confirmed:
            self._log_launch_gate_debug(
                f"open:confirmed:{gate_uid}",
                f"open uid={gate_uid} reason=confirmed",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        # Hard failsafe: never let the gate block beyond preconnect_grace.
        try:
            grace_s = float(getattr(self, "preconnect_grace", 0) or 0)
        except Exception:
            grace_s = 0.0
        if grace_s > 0 and elapsed >= grace_s:
            self._log_launch_gate_debug(
                f"open:failsafe:{gate_uid}",
                f"open uid={gate_uid} reason=preconnect_grace elapsed={elapsed:.1f}s grace={grace_s:.1f}s",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        seen, observation_status = self._strict_log_observation(
            gate_uid,
            baseline=gate_baseline,
            gate_started=gate_started,
        )

        if not seen and observation_status in {"pending", "unhealthy"}:
            self._log_launch_gate_debug(
                f"open:reader_{observation_status}:{gate_uid}",
                f"open uid={gate_uid} reason=reader_{observation_status}",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        if bool(seen):
            self._log_launch_gate_debug(
                f"open:strict_seen:{gate_uid}",
                f"open uid={gate_uid} reason=strict_log_match elapsed={elapsed:.1f}s",
                min_interval_s=0.0,
            )
            self._clear_launch_gate(gate_uid)
            return True

        grace_text = f"{grace_s:.1f}s" if grace_s > 0 else "off"
        self._log_launch_gate_debug(
            f"wait:strict_missing:{gate_uid}:{int(elapsed)}",
            f"wait uid={gate_uid} reason=strict_log_missing elapsed={elapsed:.1f}s grace={grace_text}",
            min_interval_s=1.0,
        )
        return False

    def _wait_for_launch_gate_ready(self) -> bool:
        if not self.launch_wait_for_log_mode:
            return True
        if self._is_launch_gate_ready():
            return True
        wait_started = time.time()
        self._log_launch_gate_debug(
            "wait_loop:start",
            "blocking launch until latest launched user is confirmed in logs",
            min_interval_s=0.0,
        )
        while self.running and not self._stop_event.is_set():
            if self._is_launch_gate_ready():
                waited = max(0.0, time.time() - wait_started)
                self._log_launch_gate_debug(
                    f"wait_loop:release:{int(waited)}",
                    f"release after {waited:.1f}s",
                    min_interval_s=0.0,
                )
                return True
            if self._stop_event.wait(0.1):
                break
        self._log_launch_gate_debug(
            "wait_loop:stop",
            "aborted while waiting because worker stopped",
            min_interval_s=0.0,
        )
        return False

    def _maybe_trigger_msedge_kill_for_user(self, uid: str, *, strict_log_seen: bool) -> None:
        if not strict_log_seen:
            return
        if not bool(getattr(self, "msedgewebview2_limiter_enabled", True)):
            return
        should_kill = False
        uid_s = str(uid)
        try:
            with self._launch_tracking_lock:
                if self._latest_launch_pending_uid == uid_s:
                    self._latest_launch_pending_uid = None
                    should_kill = True
        except Exception:
            should_kill = False

        if not should_kill:
            return
        try:
            limit_msedgewebview2_processes(threshold=1, kill_all=True)
        except Exception:
            pass

    def _maybe_recover_multiscope_user_log(self, uid: str, *, strict_log_seen: bool) -> None:
        uid_s = str(uid or "").strip()
        if not uid_s:
            return

        st = self.user_states.get(uid_s, {})
        if not isinstance(st, dict):
            return

        if not strict_log_seen:
            st["multiscope_log_recovered"] = False
            st["multiscope_log_recover_retry_after"] = 0.0
            return

        if bool(st.get("multiscope_log_recovered", False)):
            return

        try:
            now_t = float(time.time())
        except Exception:
            now_t = 0.0
        try:
            retry_after = float(st.get("multiscope_log_recover_retry_after", 0.0) or 0.0)
        except Exception:
            retry_after = 0.0
        if retry_after > 0.0 and now_t < retry_after:
            return

        ms = getattr(self, "ms", None)
        async_fn = getattr(ms, "recover_user_log_tracking_async", None)
        sync_fn = getattr(ms, "recover_user_log_tracking", None)
        if not callable(async_fn) and not callable(sync_fn):
            return

        try:
            st["multiscope_log_recover_retry_after"] = now_t + 1.5
        except Exception:
            pass

        ok = False
        try:
            process_created_at = 0.0
            tracker = getattr(getattr(self, "manager", None), "process_tracker", None)
            if tracker is not None:
                for pid in (tracker.user_processes.get(uid_s, []) or []):
                    try:
                        created_at = float(tracker.creation_timestamps.get(pid, 0.0) or 0.0)
                    except Exception:
                        created_at = 0.0
                    if created_at <= 0.0:
                        try:
                            import psutil
                            created_at = float(psutil.Process(int(pid)).create_time())
                        except Exception:
                            created_at = 0.0
                    if created_at > process_created_at:
                        process_created_at = created_at
            fn = async_fn if callable(async_fn) else sync_fn
            ok = bool(
                fn(
                    uid_s,
                    process_created_at=process_created_at if process_created_at > 0.0 else None,
                )
            )
        except Exception:
            ok = False

        if ok:
            st["multiscope_log_recovered"] = True
            st["multiscope_log_recover_retry_after"] = 0.0

    def _all_live_users_in_menu_false(
        self,
        *,
        live_by_uid: Optional[dict],
        multiscope_rows: Optional[list],
        strict_log_matches: Optional[dict] = None,
    ) -> bool:
        if not isinstance(live_by_uid, dict):
            return False
        live_uids = {str(uid) for uid, is_live in live_by_uid.items() if bool(is_live)}
        if not live_uids:
            return False
        if not isinstance(multiscope_rows, list) or not multiscope_rows:
            return False

        in_menu_by_uid: Dict[str, Optional[bool]] = {}
        for row in multiscope_rows:
            if not isinstance(row, dict):
                continue
            users = row.get("users", [])
            if not isinstance(users, (list, tuple, set)):
                continue
            row_menu_by_uid = row.get("in_menu_by_uid")
            if not isinstance(row_menu_by_uid, dict):
                row_menu_by_uid = {}
            for uid in users:
                uid_s = str(uid or "").strip()
                if uid_s and uid_s in row_menu_by_uid:
                    value = row_menu_by_uid.get(uid_s, None)
                    in_menu_by_uid[uid_s] = None if value is None else bool(value)

        strict_by_uid = None
        if isinstance(strict_log_matches, dict):
            strict_by_uid = {}
            for uid, seen in strict_log_matches.items():
                uid_s = str(uid or "").strip()
                if uid_s:
                    strict_by_uid[uid_s] = bool(seen)

        for uid_s in live_uids:
            # A reconnecting session is still "unknown" until its username is
            # seen in the current Roblox logs again.
            if strict_by_uid is not None and strict_by_uid.get(uid_s, False) is not True:
                return False
            if in_menu_by_uid.get(uid_s, None) is not False:
                return False
        return True

    def _drive_msedge_kill_timed_loop(
        self,
        *,
        live_by_uid: Optional[dict],
        multiscope_rows: Optional[list],
        strict_log_matches: Optional[dict] = None,
        now: Optional[float] = None,
    ) -> None:
        if not bool(getattr(self, "msedgewebview2_limiter_enabled", True)):
            self._msedge_timed_loop_active = False
            self._msedge_timed_loop_next_at = 0.0
            return

        try:
            ts = time.time() if now is None else float(now)
        except Exception:
            ts = time.time()

        launched_all_configured = False
        eligible_uids: List[str] = []
        if isinstance(self.user_states, dict) and self.user_states:
            for uid, st in self.user_states.items():
                _st = st if isinstance(st, dict) else {}
                info = _st.get("user_info", {}) if isinstance(_st, dict) else {}
                if not isinstance(info, dict):
                    info = {}
                if bool(info.get("disabled", False) or info.get("bad", False) or info.get("cap", False)):
                    continue
                eligible_uids.append(str(uid))

        if eligible_uids:
            launched_all_configured = True
            live_map = live_by_uid if isinstance(live_by_uid, dict) else {}
            for uid_s in eligible_uids:
                if not bool(live_map.get(uid_s, False)):
                    launched_all_configured = False
                    break

        all_in_menu_false = self._all_live_users_in_menu_false(
            live_by_uid=live_by_uid,
            multiscope_rows=multiscope_rows,
            strict_log_matches=strict_log_matches,
        )

        should_run = bool(launched_all_configured and all_in_menu_false)
        if not should_run:
            self._msedge_timed_loop_active = False
            self._msedge_timed_loop_next_at = 0.0
            return

        if not bool(self._msedge_timed_loop_active):
            self._msedge_timed_loop_active = True
            self._msedge_timed_loop_next_at = 0.0

        try:
            next_at = float(getattr(self, "_msedge_timed_loop_next_at", 0.0) or 0.0)
        except Exception:
            next_at = 0.0
        if ts < next_at:
            return

        try:
            limit_msedgewebview2_processes(threshold=1, kill_all=True)
        except Exception:
            pass

        try:
            interval = max(0.25, float(getattr(self, "_msedge_timed_loop_interval_s", 2.0) or 2.0))
        except Exception:
            interval = 2.0
        self._msedge_timed_loop_next_at = ts + interval

    def _is_log_disconnect_payload(self, payload: str) -> bool:
        p = str(payload or "").strip().lower()
        if not p:
            return False
        if p.startswith("reason="):
            return True
        return p in ("connection lost", "detected in log")

    def _is_in_menu_none_disconnect_payload(self, payload: str) -> bool:
        p = str(payload or "").strip().lower()
        if not p:
            return False
        return p.startswith("in_menu_none_timeout")

    def _handle_user_log_match(self, uid: str) -> None:
        st = self.user_states.get(uid, {})
        # A username match does not prove that the next session will stay connected.
        # Keep the shared counter across retries when log disconnects are counted.
        if not bool(getattr(self, "log_disconnect_increments_cap", False)):
            st["log_miss_streak"] = 0
        st["log_generation_baseline"] = ""
        self._mark_user_log_confirmed(uid)
        self._maybe_recover_multiscope_user_log(uid, strict_log_seen=True)
        self._maybe_trigger_msedge_kill_for_user(uid, strict_log_seen=True)

    def _handle_multiscope_disconnect(self, uid: str, payload: str) -> None:
        payload_text = str(payload or "")
        info = self.manager.settings.get(uid, {}) or {}
        uname = info.get("username", uid)
        st = self.user_states.get(uid)
        if not isinstance(st, dict):
            return

        is_log_disconnect = self._is_log_disconnect_payload(payload_text)
        cap_source = ""
        count_enabled = False
        if is_log_disconnect:
            mark_launch_last_once(st)
            cap_source = "log disconnect"
            count_enabled = bool(getattr(self, "log_disconnect_increments_cap", False))
        elif self._is_in_menu_none_disconnect_payload(payload_text):
            cap_source = "in_menu_none"
            count_enabled = bool(getattr(self, "in_menu_none_increments_cap", True))

        cap_triggered = bool(info.get("cap", False))
        if cap_source and not cap_triggered:
            cap_limit = int(getattr(self, "cap_counter_limit", 3) or 3)
            streak, counted, reached_limit = increment_cap_counter(
                st,
                enabled=count_enabled,
                limit=cap_limit,
            )
            if reached_limit:
                cap_triggered = True
                self._log(f"[CAP] {uname} {cap_source} {streak}/{cap_limit}; marking CAP.")
                try:
                    self.cfg_manager.mark_cap_flag(uid, True)
                except Exception:
                    pass
                info["cap"] = True
                st.setdefault("user_info", {})["cap"] = True
                self.active_pool.discard(uid)
                self.spare_pool.discard(uid)
            elif counted:
                self._log(f"[CAP] {uname} {cap_source} {streak}/{cap_limit}; retrying.")
            elif not is_log_disconnect:
                self._log(
                    f"[CAP] {uname} in-menu-none counting disabled; "
                    "recycling without increasing the CAP counter."
                )

        skip_reconnect = bool(info.get("skip_reconnect_on_log_disconnect", False)) and is_log_disconnect
        if skip_reconnect:
            self._log(
                f"[Disconnect] {uname} - {payload_text}; auto-reconnect disabled for this account."
            )
        elif cap_triggered:
            cap_limit = int(getattr(self, "cap_counter_limit", 3) or 3)
            self._log(
                f"[Disconnect] {uname} - {payload_text}; "
                f"CAP counter reached ({cap_limit}/{cap_limit})."
            )
        else:
            self._log(f"[Disconnect] {uname} - {payload_text}; restarting now.")
        try:
            self.kill_user_processes(uid)
        except Exception:
            pass
        st["skip_reconnect_on_disconnect"] = skip_reconnect
        st["requires_restart"] = not (skip_reconnect or cap_triggered)
        st["inactive_since"] = None
        st["status"] = "Offline"

    def _handle_user_menu_exit(self, uid: str, payload: str) -> None:
        if not bool(getattr(self, "log_disconnect_increments_cap", False)):
            return
        st = self.user_states.get(uid)
        if not isinstance(st, dict):
            return
        tracker = self.manager.process_tracker
        pids = tracker.user_processes.get(uid, ())
        if not pids:
            return
        try:
            menu_ts = float(payload)
            process_created_at = max(
                float(tracker.creation_timestamps.get(pid, 0.0) or 0.0)
                for pid in pids
            )
        except (TypeError, ValueError, OverflowError):
            return
        # Reject events from an earlier session that arrive after a relaunch.
        if not (0.0 < menu_ts < float("inf")) or process_created_at <= 0.0:
            return
        if menu_ts < process_created_at - 0.5:
            return
        previous_counter = st.get("log_miss_streak", 0)
        st["log_miss_streak"] = 0
        if previous_counter:
            uname = (st.get("user_info") or {}).get("username", uid)
            self._log(f"[CAP] {uname} exited main menu; counter reset.")

    def export_state(self) -> dict:
        """
        Snapshot enough in-memory state to allow a later Pause -> Resume without
        losing PID<->user mappings, pool/handoff state, and log scan offsets.
        """
        state: dict = {"version": 1, "ts": time.time()}

        try:
            state["user_states"] = copy.deepcopy(getattr(self, "user_states", {}) or {})
        except Exception:
            state["user_states"] = {}

        try:
            state["timing_trackers"] = dict(getattr(self, "timing_trackers", {}) or {})
        except Exception:
            state["timing_trackers"] = {}

        try:
            state["active_pool"] = list(getattr(self, "active_pool", set()) or [])
        except Exception:
            state["active_pool"] = []

        try:
            state["spare_pool"] = list(getattr(self, "spare_pool", set()) or [])
        except Exception:
            state["spare_pool"] = []

        try:
            state["active_pool_order"] = list(getattr(self, "active_pool_order", []) or [])
        except Exception:
            state["active_pool_order"] = []

        try:
            state["spare_pool_order"] = list(getattr(self, "spare_pool_order", []) or [])
        except Exception:
            state["spare_pool_order"] = []

        try:
            state["handoff_for"] = dict(getattr(self, "handoff_for", {}) or {})
        except Exception:
            state["handoff_for"] = {}

        try:
            state["recent_handoffs"] = dict(getattr(self, "_recent_handoffs", {}) or {})
        except Exception:
            state["recent_handoffs"] = {}

        try:
            state["skip_until_by_user"] = dict(getattr(self, "_skip_until_by_user", {}) or {})
        except Exception:
            state["skip_until_by_user"] = {}

        try:
            state["restart_cursor"] = int(getattr(self, "_restart_cursor", 0) or 0)
        except Exception:
            state["restart_cursor"] = 0

        try:
            state["last_launch"] = dict(getattr(self, "last_launch", {}) or {})
        except Exception:
            state["last_launch"] = {}

        try:
            state["last_global_launch_at"] = self._last_recorded_launch_at()
        except Exception:
            state["last_global_launch_at"] = 0.0

        try:
            with self._antiafk_action_lock:
                state["antiafk_last_touch_by_uid"] = dict(self._antiafk_last_action_by_uid)
        except Exception:
            state["antiafk_last_touch_by_uid"] = {}

        try:
            state["spares_mode"] = bool(getattr(self, "spares_mode", False))
        except Exception:
            state["spares_mode"] = False

        try:
            state["spares_fraction"] = f"{int(getattr(self, '_spares_num', 1))}/{int(getattr(self, '_spares_den', 2))}"
        except Exception:
            state["spares_fraction"] = "1/2"

        try:
            tracker = getattr(getattr(self, "manager", None), "process_tracker", None)
            if tracker is not None:
                state["process_tracker"] = {
                    "user_processes": {
                        str(uid): list(pids)
                        for uid, pids in dict(getattr(tracker, "user_processes", {}) or {}).items()
                    },
                    "process_owners": dict(getattr(tracker, "process_owners", {}) or {}),
                    "creation_timestamps": dict(getattr(tracker, "creation_timestamps", {}) or {}),
                    "user_server": dict(getattr(tracker, "user_server", {}) or {}),
                    "pid_grace_until": dict(getattr(tracker, "pid_grace_until", {}) or {}),
                    "protection_period": int(getattr(tracker, "protection_period", 60) or 60),
                    "server_owner": dict(getattr(tracker, "server_owner", {}) or {}),
                    "user_ps_code": dict(getattr(tracker, "user_ps_code", {}) or {}),
                    "user_ps_place": dict(getattr(tracker, "user_ps_place", {}) or {}),
                    "reserved_servers": dict(getattr(tracker, "reserved_servers", {}) or {}),
                    "skip_until_by_user": dict(getattr(tracker, "skip_until_by_user", {}) or {}),
                    "share_to_link": dict(getattr(tracker, "share_to_link", {}) or {}),
                }
            else:
                state["process_tracker"] = {}
        except Exception:
            state["process_tracker"] = {}

        try:
            ms = getattr(self, "ms", None)
            if ms:
                try:
                    state["multiscope_rows"] = ms.snapshot()
                except Exception:
                    state["multiscope_rows"] = []
                try:
                    exporter = getattr(ms, 'pause_and_export_state', ms.export_state)
                    state["multiscope_state"] = exporter()
                except Exception:
                    state["multiscope_state"] = {}
            else:
                state["multiscope_rows"] = []
                state["multiscope_state"] = {}
        except Exception:
            state["multiscope_rows"] = []
            state["multiscope_state"] = {}

        # If the RPC export failed (e.g. multiscope process was busy), synthesize a minimal
        # import_state payload from the last snapshot so UI values don't reset on resume.
        try:
            ms_state = state.get("multiscope_state") or {}
            rows = state.get("multiscope_rows") or []
            if (not ms_state) and isinstance(rows, list) and rows:
                now = time.time()
                scopes: dict = {}
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    key = str(row.get("server_key") or row.get("server") or "").strip()
                    if not key:
                        continue
                    users_raw = row.get("users") or []
                    if not isinstance(users_raw, (list, tuple, set)):
                        users_raw = []
                    biome = str(row.get("last_biome", row.get("biome", "")) or "").strip()
                    merchant = str(row.get("last_merchant", row.get("merchant", "")) or "").strip()
                    in_menu = row.get("in_menu", None)
                    in_menu_by_uid = row.get("in_menu_by_uid")
                    if not isinstance(in_menu_by_uid, dict):
                        in_menu_by_uid = {}
                    last_menu_ts_by_uid = row.get("last_menu_ts_by_uid")
                    if not isinstance(last_menu_ts_by_uid, dict):
                        last_menu_ts_by_uid = {}

                    # Try to preserve ages if present (snapshot provides seconds-since).
                    try:
                        b_age = row.get("biome_age", None)
                        b_age = None if b_age is None else int(b_age)
                    except Exception:
                        b_age = None
                    try:
                        m_age = row.get("merchant_age", None)
                        m_age = None if m_age is None else int(m_age)
                    except Exception:
                        m_age = None

                    try:
                        events = int(row.get("events", 0) or 0)
                    except Exception:
                        events = 0

                    scopes[key] = {
                        "key": key,
                        "users": [str(u) for u in users_raw if str(u).strip()],
                        "last_biome": biome,
                        "last_biome_ts": (now - b_age) if b_age is not None else 0.0,
                        "last_merchant": merchant,
                        "last_merchant_ts": (now - m_age) if m_age is not None else 0.0,
                        "in_menu": in_menu,
                        "last_menu_ts": now if in_menu is not None else 0.0,
                        "in_menu_by_uid": {
                            str(uid): (None if value is None else bool(value))
                            for uid, value in in_menu_by_uid.items()
                            if str(uid).strip()
                        },
                        "last_menu_ts_by_uid": {
                            str(uid): float(last_menu_ts_by_uid.get(str(uid), 0.0) or 0.0)
                            for uid in in_menu_by_uid
                            if str(uid).strip()
                        },
                        "events": events,
                    }

                if scopes:
                    state["multiscope_state"] = {"version": 2, "ts": now, "scopes": scopes, "cursors": {}}
        except Exception:
            pass

        return state

    def _restore_process_tracker_snapshot(self, snapshot: dict) -> None:
        if not self.manager or not hasattr(self.manager, "process_tracker"):
            return
        if not isinstance(snapshot, dict) or not snapshot:
            return

        try:
            from collections import defaultdict

            t = self.manager.process_tracker

            saved_creation_times: dict[int, float] = {}
            for pid, ts in (snapshot.get("creation_timestamps") or {}).items():
                try:
                    saved_creation_times[int(pid)] = float(ts)
                except Exception:
                    continue

            import psutil

            def _validate_saved_pid(pid: int) -> Optional[float]:
                """Reject dead/reused PIDs before exposing a restored mapping."""
                try:
                    proc = psutil.Process(int(pid))
                    if str(proc.name()).lower() != "robloxplayerbeta.exe":
                        return None
                    actual_created = float(proc.create_time())
                    expected_created = float(saved_creation_times.get(int(pid), 0.0) or 0.0)
                    if expected_created > 0.0 and abs(actual_created - expected_created) > 0.01:
                        return None
                    return actual_created
                except Exception:
                    return None

            user_processes = defaultdict(list)
            proc_owners: dict[int, str] = {}
            cts: dict[int, float] = {}
            rejected = 0

            for uid, raw_pids in (snapshot.get("user_processes") or {}).items():
                if uid is None:
                    continue
                uid_s = str(uid)
                pids = raw_pids if isinstance(raw_pids, (list, tuple, set)) else [raw_pids]
                for raw_pid in pids:
                    try:
                        pid = int(raw_pid)
                    except Exception:
                        rejected += 1
                        continue
                    actual_created = _validate_saved_pid(pid)
                    if actual_created is None:
                        rejected += 1
                        continue
                    if pid not in user_processes[uid_s]:
                        user_processes[uid_s].append(pid)
                    proc_owners[pid] = uid_s
                    cts[pid] = actual_created

            # Older/partial snapshots can contain an owner entry without the
            # matching per-user list. Recover that record after the same PID
            # identity validation instead of silently dropping it.
            for raw_pid, raw_uid in (snapshot.get("process_owners") or {}).items():
                try:
                    pid = int(raw_pid)
                    uid_s = str(raw_uid)
                except Exception:
                    continue
                if pid in proc_owners:
                    continue
                actual_created = _validate_saved_pid(pid)
                if actual_created is None:
                    rejected += 1
                    continue
                user_processes[uid_s].append(pid)
                proc_owners[pid] = uid_s
                cts[pid] = actual_created

            t.user_processes = user_processes
            t.process_owners = proc_owners
            t.creation_timestamps = cts
            try:
                self._log(
                    f"[Resume] restored {len(proc_owners)} live PID mapping(s)"
                    + (f"; rejected {rejected} stale mapping(s)" if rejected else "")
                )
            except Exception:
                pass

            t.user_server = {str(uid): str(lbl) for uid, lbl in (snapshot.get("user_server") or {}).items() if uid is not None}
            t.pid_grace_until = {str(uid): float(ts) for uid, ts in (snapshot.get("pid_grace_until") or {}).items() if uid is not None}

            try:
                t.protection_period = int(snapshot.get("protection_period", getattr(t, "protection_period", 60)))
            except Exception:
                pass

            t.server_owner = {str(uid): str(owner) for uid, owner in (snapshot.get("server_owner") or {}).items() if uid is not None}
            t.user_ps_code = {str(uid): str(code) for uid, code in (snapshot.get("user_ps_code") or {}).items() if uid is not None}
            t.user_ps_place = {str(uid): str(place) for uid, place in (snapshot.get("user_ps_place") or {}).items() if uid is not None}

            t.reserved_servers = dict(snapshot.get("reserved_servers") or {})
            t.skip_until_by_user = {str(uid): float(ts) for uid, ts in (snapshot.get("skip_until_by_user") or {}).items() if uid is not None}
            t.share_to_link = dict(snapshot.get("share_to_link") or {})

            try:
                t.initialization_mode = False
            except Exception:
                pass
        except Exception:
            return

    def _publish_restored_process_snapshot(self) -> None:
        """Publish validated resume data before log/MultiScope reconciliation."""
        if not self.manager or not self.process_mgr:
            return

        tracker = getattr(self.manager, "process_tracker", None)
        if tracker is None:
            return

        now = time.time()
        try:
            kill_timeout = float(self.manager.timeout_monitor.kill_timeout)
        except Exception:
            kill_timeout = 0.0

        status: dict[str, dict] = {}
        proc_info: dict[int, dict] = {}
        for uid, st in list((self.user_states or {}).items()):
            uid_s = str(uid)
            state = st if isinstance(st, dict) else {}
            info = state.get("user_info", {}) if isinstance(state, dict) else {}
            if not isinstance(info, dict):
                info = {}

            live: list[int] = []
            for raw_pid in list((tracker.user_processes or {}).get(uid_s, []) or []):
                try:
                    pid = int(raw_pid)
                    if not self.process_mgr.verify_process_active(pid):
                        continue
                except Exception:
                    continue
                live.append(pid)
                try:
                    created_at = float((tracker.creation_timestamps or {}).get(pid, now) or now)
                except Exception:
                    created_at = now
                proc_info[pid] = {
                    "user_id": uid_s,
                    "created": datetime.fromtimestamp(created_at).strftime("%H:%M:%S"),
                }

            is_bad = bool(info.get("bad", False))
            is_cap = bool(info.get("cap", False))
            is_disabled = bool(info.get("disabled", False))
            if is_bad or is_cap or is_disabled:
                display_status = "Disabled" if is_disabled else ("CAP" if is_cap else "Bad")
                visible_pids: list[int] = []
                needs_restart = False
            elif live:
                saved_status = str(state.get("status", "") or "")
                display_status = saved_status if saved_status.startswith("Standby") else "Active"
                visible_pids = live
                needs_restart = False
            else:
                display_status = "Offline"
                visible_pids = []
                needs_restart = bool(state.get("requires_restart", False))

            ttl = []
            for pid in visible_pids:
                try:
                    created_at = float((tracker.creation_timestamps or {}).get(pid, now) or now)
                    ttl.append(max(0, int(kill_timeout - (now - created_at))))
                except Exception:
                    ttl.append(0)

            status[uid_s] = {
                "status": display_status,
                "pids": visible_pids,
                "needs_restart": needs_restart,
                "last_active": state.get("last_active", 0),
                "inactive_since": state.get("inactive_since"),
                "ttl": ttl,
                "server": (tracker.user_server or {}).get(uid_s, ""),
                "ps_link": "",
                "server_owner": (tracker.server_owner or {}).get(uid_s, ""),
                "antiafk_last_action_at": self._get_antiafk_last_action_at(uid_s),
            }

        self.status_signal.emit(status)
        self.process_signal.emit(proc_info)
        try:
            self._log(
                f"[Resume] published {len(proc_info)} validated PID(s) before log reconciliation"
            )
        except Exception:
            pass

    def _apply_resume_state(self, resume_state: dict) -> None:
        if not isinstance(resume_state, dict) or not resume_state:
            return
        if not self.manager:
            return

        valid_uids = set(getattr(self.manager, "settings", {}) or {})
        now = time.time()

        snap_antiafk = resume_state.get("antiafk_last_touch_by_uid")
        if not isinstance(snap_antiafk, dict):
            snap_antiafk = resume_state.get("antiafk_last_action_by_uid")
        if isinstance(snap_antiafk, dict):
            restored_antiafk: Dict[str, float] = {}
            for uid, ts in snap_antiafk.items():
                uid_s = str(uid)
                if uid_s not in valid_uids:
                    continue
                try:
                    ts_f = min(float(ts), now)
                except Exception:
                    continue
                if ts_f > 0.0:
                    restored_antiafk[uid_s] = ts_f
            try:
                with self._antiafk_action_lock:
                    for uid_s, ts_f in restored_antiafk.items():
                        self._antiafk_last_action_by_uid[uid_s] = max(
                            float(self._antiafk_last_action_by_uid.get(uid_s, 0.0) or 0.0), ts_f,
                        )
            except Exception:
                pass

        snap_states = resume_state.get("user_states") or {}
        if isinstance(snap_states, dict) and getattr(self, "user_states", None):
            for uid, snap in snap_states.items():
                uid_s = str(uid)
                if uid_s not in self.user_states or not isinstance(snap, dict):
                    continue
                st = self.user_states[uid_s]
                for k in (
                    "last_active",
                    "inactive_since",
                    "requires_restart",
                    "status",
                    "last_launch",
                    "log_miss_streak",
                    LAUNCH_LAST_ONCE_STATE_KEY,
                ):
                    if k in snap:
                        st[k] = snap.get(k)
                try:
                    info = self.manager.settings.get(uid_s, {})
                    st["user_info"] = info if isinstance(info, dict) else {}
                except Exception:
                    pass

        snap_tt = resume_state.get("timing_trackers") or {}
        if isinstance(snap_tt, dict):
            if not getattr(self, "timing_trackers", None):
                self.timing_trackers = {}
            for k, v in snap_tt.items():
                try:
                    self.timing_trackers[str(k)] = float(v)
                except Exception:
                    continue

        snap_skip = resume_state.get("skip_until_by_user") or {}
        if isinstance(snap_skip, dict):
            self._skip_until_by_user = {
                str(uid): float(ts) for uid, ts in snap_skip.items() if str(uid) in valid_uids
            }

        snap_recent = resume_state.get("recent_handoffs") or {}
        if isinstance(snap_recent, dict):
            self._recent_handoffs = {
                str(uid): float(exp)
                for uid, exp in snap_recent.items()
                if str(uid) in valid_uids and float(exp) > now
            }

        try:
            self._restart_cursor = int(resume_state.get("restart_cursor", self._restart_cursor))
        except Exception:
            pass

        snap_ll = resume_state.get("last_launch") or {}
        if isinstance(snap_ll, dict):
            self.last_launch = {str(uid): float(ts) for uid, ts in snap_ll.items() if str(uid) in valid_uids}

        try:
            restored_global_launch = float(resume_state.get("last_global_launch_at", 0) or 0)
        except Exception:
            restored_global_launch = 0.0
        try:
            latest_launch = max(restored_global_launch, self._last_recorded_launch_at())
            if latest_launch > 0:
                self._sync_global_launch_timer(latest_launch)
        except Exception:
            pass

        snap_active = resume_state.get("active_pool")
        snap_spare = resume_state.get("spare_pool")
        if isinstance(snap_active, (list, tuple, set)):
            self.active_pool = {str(uid) for uid in snap_active if str(uid) in valid_uids}
        if isinstance(snap_spare, (list, tuple, set)):
            self.spare_pool = {str(uid) for uid in snap_spare if str(uid) in valid_uids}
        snap_active_order = resume_state.get("active_pool_order")
        snap_spare_order = resume_state.get("spare_pool_order")
        if isinstance(snap_active_order, (list, tuple)):
            self.active_pool_order = [
                str(uid) for uid in snap_active_order
                if str(uid) in valid_uids and str(uid) in self.active_pool
            ]
        if isinstance(snap_spare_order, (list, tuple)):
            self.spare_pool_order = [
                str(uid) for uid in snap_spare_order
                if str(uid) in valid_uids and str(uid) in self.spare_pool
            ]
        try:
            missing_active = [uid for uid in self.active_pool if uid not in set(self.active_pool_order)]
            self.active_pool_order.extend(
                sort_user_ids_by_launch_priority(
                    missing_active,
                    lambda u: (self.user_states.get(str(u), {}) or {}).get("user_info", {}),
                )
            )
            missing_spare = [uid for uid in self.spare_pool if uid not in set(self.spare_pool_order)]
            self.spare_pool_order.extend(
                sort_user_ids_by_launch_priority(
                    missing_spare,
                    lambda u: (self.user_states.get(str(u), {}) or {}).get("user_info", {}),
                )
            )
        except Exception:
            pass

        snap_handoff = resume_state.get("handoff_for") or {}
        if isinstance(snap_handoff, dict):
            self.handoff_for = {
                str(d): str(s)
                for d, s in snap_handoff.items()
                if str(d) in valid_uids and str(s) in valid_uids
            }

        try:
            overlap = set(self.active_pool) & set(self.spare_pool)
            if overlap:
                self.spare_pool -= overlap
        except Exception:
            pass

        try:
            for uid, st in list(self.user_states.items()):
                uid_s = str(uid)
                if uid_s not in valid_uids or not isinstance(st, dict):
                    continue
                info = st.get("user_info", {}) if isinstance(st, dict) else {}
                if not isinstance(info, dict):
                    info = {}
                if bool(info.get("bad", False) or info.get("cap", False) or info.get("disabled", False)):
                    continue
                status_s = str(st.get("status", "") or "").strip().lower()
                if status_s in ("initializing", "restarting") and not self._is_user_live(uid_s):
                    st["requires_restart"] = True
                    st["inactive_since"] = None
                    st["status"] = "Offline"
        except Exception:
            pass

        self._boot_phase = False

    # -------------- utilities -----------------
    def _log(self, msg: str):
        self.log_signal.emit(msg)

    def _log_multiscope(self, msg: str):
        self.multiscope_log_signal.emit(str(msg))

    def submit_action(self, action_name: str, *args, **kwargs) -> bool:
        try:
            self._action_queue.put((str(action_name or ""), args, kwargs or {}))
            return True
        except Exception:
            return False

    def _drain_action_queue(self, max_actions: int = 8) -> None:
        for _ in range(max(1, int(max_actions or 1))):
            try:
                action_name, args, kwargs = self._action_queue.get_nowait()
            except queue.Empty:
                break
            except Exception as e:
                self._log(f"[WorkerAction] queue error: {e!r}")
                break

            try:
                if action_name == "restart_user_session":
                    self.restart_user_session(*args, **kwargs)
                elif action_name == "ensure_user_session":
                    self.ensure_user_session(*args, **kwargs)
                elif action_name == "launch_user_session_custom":
                    self.launch_user_session_custom(*args, **kwargs)
                elif action_name == "kill_user_processes":
                    self.kill_user_processes(*args, **kwargs)
                elif action_name == "kill_all_processes":
                    self.kill_all_processes(*args, **kwargs)
                elif action_name == "cleanup_dead_processes":
                    self.cleanup_dead_processes(*args, **kwargs)
                else:
                    self._log(f"[WorkerAction] unknown action: {action_name}")
            except Exception as e:
                self._log(f"[WorkerAction] {action_name} failed: {e!r}")
            finally:
                try:
                    self._action_queue.task_done()
                except Exception:
                    pass

    @staticmethod
    def _private_server_code_from_link(link: str) -> str:
        text = str(link or "")
        match = re.search(r"privateServerLinkCode=([A-Za-z0-9_-]+)", text)
        if match:
            return match.group(1)
        match = re.search(r"/share\?code=([A-Za-z0-9_-]+)&type=Server", text)
        return match.group(1) if match else ""

    def _rebuild_account_lookup_indexes(self) -> None:
        """Build O(1) indexes used by every-user heartbeat lookups."""
        owners: Dict[str, str] = {}
        usernames: Dict[str, str] = {}
        settings = getattr(self.manager, "settings", {}) if self.manager else {}
        if not isinstance(settings, dict):
            settings = {}
        for raw_uid, raw_info in settings.items():
            uid = str(raw_uid)
            info = raw_info if isinstance(raw_info, dict) else {}
            username = str(info.get("username") or "").strip()
            if username:
                usernames[username.lower()] = uid
            code = self._private_server_code_from_link(info.get("private_server_link", ""))
            if code:
                owners.setdefault(code, username)
        self._private_server_owner_by_code = owners
        self._username_uid_index = usernames

    def _refresh_process_server_context_index(self) -> None:
        """Index one usable private-server context per live server label."""
        contexts: Dict[str, Tuple[str, str]] = {}
        tracker = getattr(self.manager, "process_tracker", None) if self.manager else None
        if tracker is not None:
            labels = getattr(tracker, "user_server", {}) or {}
            codes = getattr(tracker, "user_ps_code", {}) or {}
            places = getattr(tracker, "user_ps_place", {}) or {}
            for uid, label in labels.items():
                code = str(codes.get(uid, "") or "").strip()
                if label and code:
                    contexts.setdefault(str(label), (code, str(places.get(uid, "") or "")))
        self._server_context_by_label = contexts

    def _get_ps_link_for_user_fast(self, uid: str) -> str:
        uid = str(uid)
        state = self.user_states.get(uid, {}) if isinstance(self.user_states, dict) else {}
        state_info = state.get("user_info", {}) if isinstance(state, dict) else {}
        settings = getattr(self.manager, "settings", {}) if self.manager else {}
        cfg_info = settings.get(uid, {}) if isinstance(settings, dict) else {}
        if bool(
            (isinstance(state_info, dict) and (state_info.get("bad", False) or state_info.get("cap", False)))
            or (isinstance(cfg_info, dict) and (cfg_info.get("bad", False) or cfg_info.get("cap", False)))
        ):
            return ""
        tracker = self.manager.process_tracker
        code = str((tracker.user_ps_code or {}).get(uid, "") or "").strip()
        place = str((tracker.user_ps_place or {}).get(uid, "") or "").strip()
        if not code:
            label = str((tracker.user_server or {}).get(uid, "") or "")
            code, place = self._server_context_by_label.get(label, ("", ""))
        if not code:
            return ""
        place = str(place or self.manager.target_place or "15532962292").strip()
        return f"https://www.roblox.com/games/{place}/join?privateServerLinkCode={code}"

    def _get_owner_for_user_fast(self, uid: str) -> str:
        uid = str(uid)
        tracker = self.manager.process_tracker
        owner = str((tracker.server_owner or {}).get(uid, "") or "").strip()
        if owner:
            return owner
        code = str((tracker.user_ps_code or {}).get(uid, "") or "").strip()
        if not code:
            label = str((tracker.user_server or {}).get(uid, "") or "")
            match = re.search(r"PS[:\s\u2022-]*([A-Za-z0-9_-]{5,})", label, re.I)
            code = match.group(1) if match else ""
        owner = self._private_server_owner_by_code.get(code, "")
        if owner:
            return owner
        info = (getattr(self.manager, "settings", {}) or {}).get(uid, {})
        return str(info.get("username", "") if isinstance(info, dict) else "").strip()

    def _snapshot_active_tracked_processes(self) -> Dict[str, Tuple[int, ...]]:
        """Verify each tracked PID at most once during a manager heartbeat."""
        active: Dict[str, Tuple[int, ...]] = {}
        verified: Dict[int, bool] = {}
        tracker = getattr(self.manager, "process_tracker", None) if self.manager else None
        user_processes = getattr(tracker, "user_processes", {}) if tracker is not None else {}
        for raw_uid, raw_pids in list((user_processes or {}).items()):
            live: List[int] = []
            for raw_pid in list(raw_pids or []):
                try:
                    pid = int(raw_pid)
                except Exception:
                    continue
                is_active = verified.get(pid)
                if is_active is None:
                    try:
                        is_active = bool(self.process_mgr.verify_process_active(pid))
                    except Exception:
                        is_active = False
                    verified[pid] = is_active
                if is_active:
                    live.append(pid)
            if live:
                active[str(raw_uid)] = tuple(live)
        self._active_pids_by_uid = active
        return active

    # -------------- pools ---------------------
    def _recompute_pools(self):
        previous_pool_state = (
            tuple(getattr(self, "active_pool_order", []) or []),
            tuple(getattr(self, "spare_pool_order", []) or []),
            frozenset(getattr(self, "active_pool", set()) or set()),
            frozenset(getattr(self, "spare_pool", set()) or set()),
        )

        # Prefer live user_states (reflects in-memory flag/disabled flips immediately)
        if getattr(self, "user_states", None):
            source_items = [
                (uid, st.get("user_info", {}))
                for uid, st in self.user_states.items()
            ]
        else:
            # Fallback during very early init
            source_items = list(self.manager.settings.items())

        total_users = len(source_items)
        flagged_count = sum(1 for _uid, info in source_items if info.get("bad", False) or info.get("cap", False))
        disabled_count = sum(1 for _uid, info in source_items if info.get("disabled", False))

        good_sorted = [
            str(uid)
            for uid, info in sort_user_items_by_launch_priority(source_items)
            if isinstance(info, dict)
            and not (info.get("bad", False) or info.get("cap", False))
            and not info.get("disabled", False)
        ]

        if self.spares_mode:
            n = len(good_sorted)
            # ceil(n * num/den) without importing math
            target_active = max(1, (n * self._spares_num + self._spares_den - 1) // self._spares_den)
        else:
            target_active = len(good_sorted)

        self.active_pool_order = list(good_sorted[:target_active])
        self.spare_pool_order = list(good_sorted[target_active:])
        self.active_pool = set(self.active_pool_order)
        self.spare_pool  = set(self.spare_pool_order)

        current_pool_state = (
            tuple(self.active_pool_order),
            tuple(self.spare_pool_order),
            frozenset(self.active_pool),
            frozenset(self.spare_pool),
        )
        log_signature = (
            bool(self.spares_mode),
            current_pool_state,
            int(total_users),
            int(flagged_count),
            int(disabled_count),
        )
        if (
            current_pool_state != previous_pool_state
            or log_signature != getattr(self, "_last_pool_log_signature", None)
        ):
            self._last_pool_log_signature = log_signature
            self._log(
                f"Pools set - spares_mode={self.spares_mode} active={len(self.active_pool)} "
                f"spare={len(self.spare_pool)} total={total_users} flagged={flagged_count} disabled={disabled_count}"
            )


    def _eligible_spares(self):
        now = time.time()
        ordered_spares = [uid for uid in getattr(self, "spare_pool_order", []) if uid in self.spare_pool]
        missing_spares = [uid for uid in self.spare_pool if uid not in set(ordered_spares)]
        ordered_spares.extend(
            sort_user_ids_by_launch_priority(
                missing_spares,
                lambda u: (self.user_states.get(str(u), {}) or {}).get("user_info", {}),
            )
        )
        ordered_spares = [
            uid
            for _idx, uid in sorted(
                enumerate(ordered_spares),
                key=lambda pair: launch_queue_sort_key(
                    pair[1],
                    (self.user_states.get(str(pair[1]), {}) or {}).get("user_info", {}),
                    self.user_states.get(str(pair[1]), {}) or {},
                    pair[0],
                ),
            )
        ]
        for uid in ordered_spares:
            st = self.user_states.get(uid)
            # Skip if flagged in live state OR in settings (covers recent flips + reloads)
            is_bad_live = bool(st and st.get("user_info", {}).get("bad", False))
            is_cap_live = bool(st and st.get("user_info", {}).get("cap", False))
            is_bad_cfg  = bool(self.manager.settings.get(uid, {}).get("bad", False))
            is_cap_cfg  = bool(self.manager.settings.get(uid, {}).get("cap", False))
            is_disabled_live = bool(st and st.get("user_info", {}).get("disabled", False))
            is_disabled_cfg  = bool(self.manager.settings.get(uid, {}).get("disabled", False))
            if is_bad_live or is_cap_live or is_bad_cfg or is_cap_cfg or is_disabled_live or is_disabled_cfg:
                continue

            cached_live = getattr(self, "_active_pids_by_uid", None)
            if isinstance(cached_live, dict):
                live = list(cached_live.get(uid, ()))
            else:
                live = [
                    pid for pid in self.manager.process_tracker.user_processes.get(uid, [])
                    if self.process_mgr.verify_process_active(pid)
                ]
            if live:
                continue

            if now - st.get("last_launch", 0) < self.manager.timeouts["launch_delay"]:
                continue

            yield uid
    
    def _pick_spare_for(self, target_owner: str, target_code: str) -> str | None:
        """
        Return a spare uid, *preferring* the one that OWNS the target server.
        Ownership is determined by users.json private_server_linkCode -> uid.
        Falls back to any eligible spare if the owner is unavailable.
        """
        target_owner = (target_owner or "").strip().lower()
        target_code  = (target_code  or "").strip()

        elig = list(self._eligible_spares())
        if not elig:
            return None

        # Resolve owner UID by code first, then by username
        owner_uid = None
        if target_code:
            owner_name = self._private_server_owner_by_code.get(target_code, "")
            owner_uid = self._username_uid_index.get(owner_name.lower()) if owner_name else None
        if not owner_uid and target_owner:
            owner_uid = self._username_uid_index.get(target_owner)

        owners, others = [], []
        for uid in elig:
            info  = users_cfg.get(uid, {}) if isinstance(users_cfg, dict) else {}
            uname = (info.get("username") or "").strip().lower()
            code  = _code_from_link((info.get("private_server_link") or "").strip())

            if (owner_uid and uid == owner_uid) or \
            (target_owner and uname == target_owner) or \
            (target_code and code == target_code):
                owners.append(uid)
            else:
                others.append(uid)

        return (owners[0] if owners else (others[0] if others else None))

    def _compute_server_label_gui(self, info: dict) -> str:
        """
        Compute the exact server label the launcher will use:
        - Private server => first 10 chars of resolved linkCode
        - Public => 'Public:<placeId>'
        Prefer the launcher's helper if it exists; else resolve here.
        """
        cookie = (info or {}).get("cookie", "")
        # If the launcher exposes a canonical helper, use it (best case)
        if hasattr(self.launcher, "compute_server_label"):
            try:
                return self.launcher.compute_server_label(info or {}, cookie)
            except Exception:
                pass

        # Fallback: local resolve, matching launcher's behavior
        ps_link = (info or {}).get("private_server_link", "")
        place   = (info or {}).get("place", "") or str(self.manager.target_place)

        place_id, code, link_type = self.launcher._extract_private_server_info(ps_link, cookie=None)
        if link_type == "share" and code:
            rp, rc = self.launcher._convert_share_link(code, cookie)
            if rp and rc:
                place_id, code, link_type = rp, rc, "resolved"

        target_place = str(place_id or place or self.manager.target_place)
        return (f"{(code or '')[:10]}" if code else f"Public:{target_place}")

    @staticmethod
    def _is_disconnected_like_server_label(label: str) -> bool:
        u = str(label or "").strip().upper()
        return u.startswith("DISCONNECTED") or u.startswith("OFFLINE")

    def _restore_live_user_server_label(self, uid: str, info: Optional[dict] = None) -> str:
        """
        Repair stale tracker labels after a reconnect. MultiScope treats
        DISCONNECTED/OFFLINE as authoritative and will drop log tracking, so if
        a live Roblox PID exists we rebuild the launch label from tracker cache
        (preferred) or from launch settings.
        """
        tracker = getattr(self.manager, "process_tracker", None)
        if tracker is None:
            return ""

        uid_s = str(uid)
        try:
            current = str((tracker.user_server or {}).get(uid_s, "") or "").strip()
        except Exception:
            current = ""
        if current and current.upper() != "UNKNOWN" and not self._is_disconnected_like_server_label(current):
            return current

        info_dict = info if isinstance(info, dict) else {}
        label = ""

        try:
            code = str((getattr(tracker, "user_ps_code", {}) or {}).get(uid_s, "") or "").strip()
        except Exception:
            code = ""
        try:
            place = str((getattr(tracker, "user_ps_place", {}) or {}).get(uid_s, "") or "").strip()
        except Exception:
            place = ""

        if code:
            label = code[:10]
        elif place:
            label = f"Public:{place}"
        else:
            try:
                label = str(self._compute_server_label_gui(info_dict) or "").strip()
            except Exception:
                label = ""

        if not label or self._is_disconnected_like_server_label(label):
            return current

        try:
            tracker.user_server[uid_s] = label
        except Exception:
            return current

        if current != label:
            try:
                uname = str(info_dict.get("username", uid_s) or uid_s)
            except Exception:
                uname = uid_s
            try:
                self._log(f"[ServerLabel] Restored {uname} server label: {current or 'empty'} -> {label}")
            except Exception:
                pass

        return label

    def _normal_launch_conflict(self, uid: str, info: dict) -> tuple[bool, str, str]:
        """
        Preflight: would a *normal* launch for this user collide with a server already active
        or currently reserved by someone else (e.g., a handoff pre-join)?
        Returns (True/False, server_label, conflicting_uid_or_empty).
        """
        server_label = self._compute_server_label_gui(info)
        is_public = server_label.startswith("Public:")

        # 1) Live occupant check
        if not is_public:
            for other_uid, other_label in (self.manager.process_tracker.user_server or {}).items():
                if other_uid == uid or not other_label:
                    continue
                if other_label == server_label:
                    return True, server_label, other_uid

        # 2) Reservation check (blocks races during handoffs)
        rs = getattr(self.manager.process_tracker, "reserved_servers", {})
        r  = rs.get(server_label)
        if r and r.get("by") != uid and r.get("exp", 0) > time.time():
            return True, server_label, (r.get("by") or "")

        # 3) Owner-based fallback (same PS under a different label variant)
        ps_link = (info or {}).get("private_server_link", "")
        # When label is public we pass empty code; when private we pass the short code (label itself).
        owner = self.launcher._find_ps_owner_username(ps_link, "" if server_label.startswith("Public:") else server_label)
        if owner:
            owner_lc = owner.strip().lower()
            for other_uid, _ in (self.manager.process_tracker.user_server or {}).items():
                if other_uid == uid:
                    continue
                o_name = (self.manager.settings.get(other_uid, {}).get("username") or "").strip().lower()
                if o_name and o_name == owner_lc:
                    return True, server_label, other_uid

        return False, server_label, ""

    # -------------- handoff -------------------
    def _launch_spare_into_donors_server(self, donor_uid: str, donor_info: dict) -> bool:
        """
        Launch a spare to pre-join donor's exact server.
        Preference: pick a spare that owns that server.
        Also reserves the server so normal launches won't collide during the race.
        """
        # Determine donor's live place+code (authoritative if captured at launch)
        donor_live_code  = self.manager.process_tracker.user_ps_code.get(donor_uid, "")
        donor_live_place = self.manager.process_tracker.user_ps_place.get(donor_uid, "") \
                        or donor_info.get("place", "") \
                        or str(self.manager.target_place)

        # Owner (from tracker, already resolved by launcher)
        donor_owner = (self.manager.process_tracker.server_owner.get(donor_uid, "") or "").strip()

        # Pick a spare (prefer real owner, else any eligible)
        spare_uid = self._pick_spare_for(donor_owner, donor_live_code)
        if not spare_uid:
            return False

        # Build override to force joining donor's exact server
        spare_info = self.user_states[spare_uid]["user_info"]
        override   = dict(spare_info)
        override["allow_shared_server"] = True  # handoff exception: joining donor’s live server

        # Double-check disk flags
        users_cfg = self.cfg_manager.peek_users() or {}
        if users_cfg.get(spare_uid, {}).get("bad", False) or users_cfg.get(spare_uid, {}).get("cap", False):
            self._log(f"Skip spare {spare_uid}: marked flagged in users.json")
            return False

        if donor_live_code:
            override["private_server_link"] = (
                f"https://www.roblox.com/games/{donor_live_place}/_/join"
                f"?privateServerLinkCode={donor_live_code}"
            )
            override["place"] = str(donor_live_place)
            server_label = donor_live_code[:10]
        else:
            override["private_server_link"] = ""
            override["place"] = str(donor_live_place)
            server_label = f"Public:{donor_live_place}"

        if not self._wait_for_launch_slot_ready(f"handoff spare uid={spare_uid}"):
            return False

        # Reserve this server while the spare is spinning up
        self._reserve_server(server_label, spare_uid, "handoff")

        cookie = override.get("cookie", "")
        launch_started = time.time()
        log_baseline = self._capture_user_log_baseline(spare_uid)
        consume_launch_last_once(self.user_states.get(spare_uid, {}))
        ok = self.launcher.start_game_session(spare_uid, cookie, override)
        if ok:
            self.handoff_for[donor_uid] = spare_uid
            now2 = time.time()
            self.user_states[spare_uid]["last_launch"] = now2
            self._register_successful_launch(spare_uid, launch_started, log_baseline=log_baseline)
            self._log(
                f"Spare {spare_uid} pre-joined {donor_uid}'s server"
                + (f" (owner-pref: {donor_owner})" if donor_owner else "")
            )
            if self.ms:
                self.ms.begin_handoff(donor_uid, spare_uid)
            return True

        # If failed, drop the reservation immediately
        try:
            rs = getattr(self.manager.process_tracker, "reserved_servers", {})
            meta = rs.get(server_label)
            if meta and meta.get("by") == spare_uid:
                rs.pop(server_label, None)
        except Exception:
            pass
        return False


    def _complete_handoff(self, donor_uid: str, spare_uid: str):
        """Swap pools once donor is down and spare is up."""
        if donor_uid in self.active_pool:
            self.active_pool.remove(donor_uid)
            self.spare_pool.add(donor_uid)
        if spare_uid in self.spare_pool:
            self.spare_pool.remove(spare_uid)
            self.active_pool.add(spare_uid)
        try:
            self.active_pool_order = [u for u in getattr(self, "active_pool_order", []) if u != donor_uid and u in self.active_pool]
            self.spare_pool_order = [u for u in getattr(self, "spare_pool_order", []) if u != spare_uid and u in self.spare_pool]
            if spare_uid in self.active_pool and spare_uid not in self.active_pool_order:
                self.active_pool_order.append(spare_uid)
            if donor_uid in self.spare_pool and donor_uid not in self.spare_pool_order:
                self.spare_pool_order.append(donor_uid)
        except Exception:
            pass
        self.handoff_for.pop(donor_uid, None)
        st = self.user_states.get(donor_uid, {})
        if st:
            st["requires_restart"] = False
            st["inactive_since"] = None
            st["status"] = "Standby"
        self._log(f"Completed handoff: {spare_uid} replaced {donor_uid}")

        # Multiscope: tell engine donor is done
        if self.ms:
            self.ms.complete_handoff(donor_uid)
        # NEW: protect the new active user for a short window so dedupe never snipes it
        self._recent_handoffs[spare_uid] = time.time() + self.handoff_grace
        


    # -------------- manager init --------------
    def _apply_multiscope_webhook_settings(self, cfg: dict) -> None:
        if not self.ms or not isinstance(cfg, dict):
            return
        ms_cfg = cfg.get("multiscope") or {}
        if not isinstance(ms_cfg, dict):
            ms_cfg = {}
        misc_cfg = cfg.get("misc") or {}
        if not isinstance(misc_cfg, dict):
            misc_cfg = {}
        ocr_cfg = cfg.get("ocr") or {}
        if not isinstance(ocr_cfg, dict):
            ocr_cfg = {}
        cap_watchdog_cfg = normalize_cap_watchdog_settings(cfg.get("cap_watchdog"))
        self.ms.configure_webhooks(
            biome_webhooks=cfg.get("webhooks", []),
            event_webhooks=cfg.get("event_webhooks", []),
            disabled_log_events=[
                event_id_for_filter(spec)
                for spec in _candidate_ocr_filters_from_cfg(ocr_cfg)
                if bool(ocr_cfg.get("enabled", False)) and bool(spec.get("enabled", True))
                and str(spec.get("behavior") or "") == "event" and event_id_for_filter(spec)
            ],
            merchant_hook=ms_cfg.get("merchant_webhook", ""),
            enable_jester=ms_cfg.get("enable_jester", True),
            enable_mari=ms_cfg.get("enable_mari", True),
            enable_rin=ms_cfg.get("enable_rin", True),
            jester_ping=ms_cfg.get("jester_ping", ""),
            mari_ping=ms_cfg.get("mari_ping", ""),
            rin_ping=ms_cfg.get("rin_ping", ""),
            merchant_detection_mode=ms_cfg.get("merchant_detection_mode", "asset_id"),
            disable_log_based_merchant_detection=_should_disable_log_based_merchant_detection(cfg),
            merchant_rate_limit=float(ms_cfg.get("merchant_rate_limit", 15)),
            biome_min_interval=float(ms_cfg.get("biome_min_interval", 2)),
            skip_webhook_unknown_context=bool(
                misc_cfg.get(
                    "skip_webhook_unknown_context",
                    ocr_cfg.get("skip_webhook_unknown_context", False),
                )
            ),
            in_menu_none_timeout_seconds=cap_watchdog_cfg["in_menu_none_timeout_seconds"],
        )

        try:
            from dev_only.runtime import runtime_settings
            self.ms.configure_development(runtime_settings(cfg))
        except ImportError:
            pass
        bes_cfg = cfg.get("bes") or {}
        event_holds = bes_cfg.get("event_holds") or {}
        self.ms.configure_bes_event_holds(event_holds if bes_cfg.get("enabled") else {})

    def refresh_multiscope_settings(self, cfg: dict) -> None:
        try:
            self._apply_multiscope_webhook_settings(cfg)
        except Exception:
            pass

    def _sync_multiscope_user_list(
        self,
        active_pids_by_uid: Optional[Dict[str, Sequence[int]]] = None,
        *,
        force: bool = False,
    ) -> None:
        if not self.ms or not isinstance(getattr(self, "user_states", None), dict):
            return
        try:
            settings = getattr(self.manager, "settings", {}) if self.manager else {}
            if not isinstance(settings, dict):
                settings = {}
            eligible_uids = {
                str(uid) for uid, info in settings.items()
                if str(uid) in self.user_states and isinstance(info, dict)
                and not any(info.get(flag, False) for flag in ("disabled", "bad", "cap"))
            }
            if active_pids_by_uid is None:
                cached = getattr(self, "_active_pids_by_uid", None)
                if isinstance(cached, dict):
                    active_pids_by_uid = cached
                else:
                    tracker = getattr(self.manager, "process_tracker", None) if self.manager else None
                    active_pids_by_uid = getattr(tracker, "user_processes", {}) if tracker else {}
            # Keep a short post-exit grace for final buffered log lines while
            # excluding the hundreds of configured users that have no process.
            now_mono = time.monotonic()
            grace = getattr(self, "_multiscope_user_grace_until", None)
            if not isinstance(grace, dict):
                grace = {}
                self._multiscope_user_grace_until = grace
            live_uids = {
                str(uid)
                for uid, pids in (active_pids_by_uid or {}).items()
                if pids and str(uid) in eligible_uids
            }
            for uid in live_uids:
                grace[uid] = now_mono + 6.0
            for uid, expires_at in list(grace.items()):
                if uid not in eligible_uids or (uid not in live_uids and float(expires_at) <= now_mono):
                    grace.pop(uid, None)
            user_ids = sorted(grace)
            self._multiscope_synced_user_ids = tuple(user_ids)
            usernames_by_uid: dict[str, str] = {}
            cookies_by_uid: dict[str, str] = {}
            for uid in user_ids:
                info = settings.get(uid, {})
                if not isinstance(info, dict):
                    info = {}
                usernames_by_uid[uid] = str(info.get("username") or "")
                cookies_by_uid[uid] = str(info.get("cookie") or "")
            sync_signature = tuple(
                sorted((uid, usernames_by_uid.get(uid, ""), cookies_by_uid.get(uid, "")) for uid in user_ids)
            )
            if not force and getattr(self, "_last_multiscope_user_sync_signature", None) == sync_signature:
                return
            try:
                accepted = self.ms.update_users(
                    user_ids,
                    usernames_by_uid=usernames_by_uid,
                    cookies_by_uid=cookies_by_uid,
                )
            except TypeError:
                accepted = self.ms.update_users(user_ids)
            # A failed enqueue must not suppress every later attempt to sync
            # this same roster. Older in-process engines return None on success.
            if accepted is not False:
                self._last_multiscope_user_sync_signature = sync_signature
        except Exception:
            pass

    def _report_multiscope_runtime(self, status: dict, rows: list, *, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now < getattr(self, "_next_multiscope_report_at", 0.0):
            return
        self._next_multiscope_report_at = now + 5.0
        try:
            from multiscope import runtime_report, write_report
            report = runtime_report(
                saved_users=self.cfg_manager.peek_users(), manager_users=self.manager.settings,
                user_states=self.user_states, active_pids=self._active_pids_by_uid,
                status=status, requested_users=self._multiscope_synced_user_ids, rows=rows,
                reader=self.ms.reader_diagnostics(),
            )
            signal = getattr(self, 'multiscope_diagnostics_signal', None)
            if signal is not None:
                signal.emit(report)
            write_report(self.cfg_manager.config_dir, "multiscope_runtime.json", report)
        except Exception as exc:
            self._log(f"[Multiscope] Runtime report failed: {exc!r}")

    def initialize_manager(self) -> bool:
        try:
            resume_state = getattr(self, "_resume_state", None) or None

            self.manager = RobloxManager(config_manager=self.cfg_manager)
            if resume_state:
                try:
                    self._restore_process_tracker_snapshot(resume_state.get("process_tracker") or {})
                except Exception:
                    pass
            self.manager.timeout_monitor.start()

            self.restart_threshold = self.manager.timeouts["offline"]
            self.initial_delay     = self.manager.timeouts["initial_delay"]

            self.process_mgr = ProcessManager(self.manager.excluded_pid)
            self.launcher = GameLauncher(
                self.manager.target_place,
                self.process_mgr,
                self.manager.auth_handler,
                self.manager.process_tracker,
                self.manager.config_manager,
                launch_delay=self.manager.timeouts["launch_delay"],
                initial_delay=self.manager.timeouts["initial_delay"],
                log_fn=self._log,   # <-- add this
            )
            


            now = time.time()
            while not self.manager.timeout_monitor.msg_q.empty():
                self.log_signal.emit(self.manager.timeout_monitor.msg_q.get_nowait())

            self.user_states = {
                uid: {
                    "last_active"    : now,
                    "inactive_since" : None,
                    "user_info"      : info,
                    "requires_restart": False,
                    "status"         : "Initializing"
                } for uid, info in self.manager.settings.items()
            }
            self._rebuild_account_lookup_indexes()
            try:
                self._users_runtime_signature_seen = self.cfg_manager.get_users_runtime_signature()
            except Exception:
                self._users_runtime_signature_seen = None
            self.timing_trackers = {'window': 0, 'cleanup': 0, 'relaunch': 0}

            # Restore and publish process ownership before starting the cold
            # MultiScope child. Dashboard/PID visibility must not wait for log
            # discovery, cursor imports, or webhook initialization.
            cfg = self.cfg_manager.load_settings() or {}
            self.apply_new_settings(cfg)
            if resume_state:
                try:
                    self._apply_resume_state(resume_state)
                    self._publish_restored_process_snapshot()
                except Exception as e:
                    self._log(f"[Resume] early process publication failed: {e!r}")

            # ───────────── Multiscope: run out-of-process ─────────────
            from multiscope import MultiScopeProcessProxy

            def _get_username(uid: str) -> str:
                info = self.manager.settings.get(uid, {})
                return str(info.get("username", ""))

            def _get_ps_link(uid: str) -> str:
                return self._get_ps_link_for_user_fast(uid)
                # Hide link if this account is currently flagged
                st = self.user_states.get(uid, {}) if hasattr(self, "user_states") else {}
                is_flagged = bool(
                    st.get("user_info", {}).get("bad", False)
                    or st.get("user_info", {}).get("cap", False)
                    or self.manager.settings.get(uid, {}).get("bad", False)
                    or self.manager.settings.get(uid, {}).get("cap", False)
                )
                if is_flagged:
                    return ""

                # 1) Prefer the live code/place captured at launch for THIS uid
                code  = (self.manager.process_tracker.user_ps_code or {}).get(uid, "")  # e.g., ABCDEFGH
                place = (self.manager.process_tracker.user_ps_place or {}).get(uid, "") # e.g., "15532962292"

                # 2) If missing, try to borrow from any teammate currently on the same server label
                if not code:
                    my_label = self.manager.process_tracker.user_server.get(uid, "")
                    if my_label:
                        for other_uid, other_label in (self.manager.process_tracker.user_server or {}).items():
                            if other_uid == uid:
                                continue
                            if other_label == my_label:
                                oc = (self.manager.process_tracker.user_ps_code or {}).get(other_uid, "")
                                op = (self.manager.process_tracker.user_ps_place or {}).get(other_uid, "")
                                if oc:
                                    code, place = oc, op
                                    break

                # 3) If we still have no code, there’s no private link to show
                if not code:
                    return ""

                # 4) Build a canonical PS join link
                place = str(place or self.manager.target_place or "15532962292").strip()
                return f"https://www.roblox.com/games/{place}/join?privateServerLinkCode={code}"

            # Prefer owner from main.py tracker; fallback to users.json by matching PS code
            def _get_owner_for_ms(uid: str) -> str:
                return self._get_owner_for_user_fast(uid)
                # 1) main.py authoritative owner (separate path)
                owner = self.manager.process_tracker.server_owner.get(uid, "")
                if owner:
                    return owner.strip()

                # 2) fallback: derive from users.json via current PS label code
                import re
                server_label = self.manager.process_tracker.user_server.get(uid, "")
                m = re.search(r"PS[:\s•-]*([A-Za-z0-9_-]{5,})", server_label, re.I)
                label_code = m.group(1) if m else ""

                try:
                    users_cfg = self.cfg_manager.load_users() or {}
                except Exception:
                    users_cfg = {}

                def _code_from_link(link: str) -> str:
                    if not link:
                        return ""
                    m1 = re.search(r'privateServerLinkCode=([A-Za-z0-9_-]+)', link)
                    if m1:
                        return m1.group(1)
                    m2 = re.search(r'/share\?code=([A-Za-z0-9_-]+)&type=Server', link)
                    if m2:
                        return m2.group(1)
                    return ""

                if label_code:
                    for _uid, info in users_cfg.items():
                        link = (info.get("private_server_link") or "").strip()
                        if _code_from_link(link) == label_code:
                            return (info.get("username") or "").strip()

                # 3) last resort
                info = self.manager.settings.get(uid, {})
                return str(info.get("username", "")).strip()
            
            def _get_cookie(uid: str) -> str:
                info = self.manager.settings.get(uid, {}) or {}
                return str(info.get("cookie") or "")

            # Expose helpers for other workers (OCR, etc.)
            self.get_ps_link_for_user = _get_ps_link
            self.get_owner_for_user = _get_owner_for_ms
            self.get_username_for_user = _get_username

            initial_active = self._snapshot_active_tracked_processes()
            usernames_by_uid = {uid: _get_username(uid) for uid in initial_active}
            cookies_by_uid = {uid: _get_cookie(uid) for uid in initial_active}

            self.ms = MultiScopeProcessProxy(
                usernames_by_uid=usernames_by_uid,
                cookies_by_uid=cookies_by_uid,
                stats_path=str(self.cfg_manager.config_dir / "found_stats.json"),
                log_fn=self._log_multiscope,
                service_handler=self.development_service_handler,
                resume_state=(resume_state or {}).get('multiscope_state'),
            )


            # Configure consumers before cold log attachment reads existing records.
            self._apply_multiscope_webhook_settings(cfg)
            self._sync_multiscope_user_list(initial_active, force=True)

            if resume_state:
                # The first user update carries the snapshot atomically, so
                # discovery cannot run ahead of the saved cursor import.
                self._resume_state = None

            return True
        except Exception as e:
            self.log_signal.emit(f"Manager init failed: {e}")
            return False


    def apply_new_settings(self, cfg: dict):
        if not cfg:
            return
        # base timings
        self.manager.window_limit               = cfg.get("window_limit", 1)
        t = cfg.get("timeouts", {})
        self.manager.timeouts["launch_delay"]  = t.get("launch_delay", 4)
        self.manager.timeouts["offline"]       = t.get("offline", 35)
        self.manager.timeouts["initial_delay"] = t.get("initial_delay", 4)
        cap_watchdog_cfg = normalize_cap_watchdog_settings(cfg.get("cap_watchdog"))
        self.preconnect_grace = cap_watchdog_cfg["missing_username_timeout_seconds"]
        self.log_inactivity_timeout = cap_watchdog_cfg["in_menu_none_timeout_seconds"]
        self._preconnect_tracker.grace_seconds = float(self.preconnect_grace)
        self.missing_username_increments_cap = bool(
            cap_watchdog_cfg["missing_username_increments_cap"]
        )
        self.in_menu_none_increments_cap = bool(
            cap_watchdog_cfg["in_menu_none_increments_cap"]
        )
        self.log_disconnect_increments_cap = bool(
            cap_watchdog_cfg["log_disconnect_increments_cap"]
        )
        self.cap_counter_limit = int(cap_watchdog_cfg["cap_counter_limit"])
        misc_cfg = cfg.get("misc", {}) or {}
        if not isinstance(misc_cfg, dict):
            misc_cfg = {}
        self.launch_wait_for_log_mode = bool(misc_cfg.get("log_confirmed_launch_mode", False))
        self.msedgewebview2_limiter_enabled = bool(
            misc_cfg.get("msedgewebview2_limiter_enabled", True)
        )
        if not self.launch_wait_for_log_mode:
            self._clear_launch_gate()
        if not self.msedgewebview2_limiter_enabled:
            self._msedge_timed_loop_active = False
            self._msedge_timed_loop_next_at = 0.0

        tm = cfg.get("timeout_monitor", {})
        self.manager.timeout_monitor.kill_enabled  = bool(tm.get("kill_enabled", True))
        self.manager.timeout_monitor.kill_timeout  = tm.get("kill_timeout", 1740)
        self.manager.timeout_monitor.poll_interval = tm.get("poll_interval", 10)
        alerts = cfg.get("alerts", {}) or {}
        if not isinstance(alerts, dict):
            alerts = {}
        self.manager.timeout_monitor.webhook_url = str(
            alerts.get("webhook_url") or tm.get("webhook_url", "") or ""
        ).strip()
        self.manager.timeout_monitor.ping_message = str(
            alerts.get("blackout_ping") or alerts.get("ping_message") or tm.get("ping_message", "") or ""
        ).strip()


        # spare / handoff
        self.spares_mode       = cfg.get("spares_mode", False)
        self.handoff_lead      = t.get("handoff_lead", 25)
        self.early_join_window = t.get("early_join_window", 90)
        
        # NEW: parse "spares_fraction" like "3/4" into ints (fallback to 1/2)
        frac = str(cfg.get("spares_fraction", "1/2")).strip()
        try:
            num_s, den_s = frac.split("/", 1)
            num, den = int(num_s), int(den_s)
            if 1 <= num < den <= 10:   # simple sanity guard
                self._spares_num, self._spares_den = num, den
            else:
                self._spares_num, self._spares_den = 1, 2
        except Exception:
            self._spares_num, self._spares_den = 1, 2

        self.restart_threshold = self.manager.timeouts["offline"]
        self.initial_delay     = self.manager.timeouts["initial_delay"]
        if self.launcher:
            self.launcher.launch_delay  = self.manager.timeouts["launch_delay"]
            self.launcher.initial_delay = self.manager.timeouts["initial_delay"]

        # ── Multiscope webhooks (biomes + merchants) ──
        try:
            if self.ms:
                self._apply_multiscope_webhook_settings(cfg)
        except Exception:
            pass

        self._recompute_pools()

    def _ramp_up_launches(self):
        """Launch initial sessions in the background so the main loop (and ms.tick) stays active."""
        try:
            # mirror old 'initialization' behavior for any consumers
            try:
                self.manager.process_tracker.initialization_mode = True
            except Exception:
                pass

            if self.spares_mode:
                launch_list = [uid for uid in getattr(self, "active_pool_order", []) if uid in self.active_pool]
                missing_active = [uid for uid in self.active_pool if uid not in set(launch_list)]
                launch_list.extend(
                    sort_user_ids_by_launch_priority(
                        missing_active,
                        lambda u: self.manager.settings.get(str(u), {}),
                    )
                )
            else:
                launch_list = [
                    str(uid)
                    for uid, _info in sort_user_items_by_launch_priority(self.manager.settings.items())
                ]
            total = len(launch_list)

            for i, uid in enumerate(launch_list):
                if not self.running:
                    break

                st = self.user_states.get(uid, {})
                info = st.get("user_info", {})
                if info.get("disabled", False):
                    continue
                if info.get("bad", False) or info.get("cap", False):
                    continue

                # If this user already has a live process (e.g. after Pause->Resume),
                # don't launch another instance.
                try:
                    live = [
                        pid for pid in self.manager.process_tracker.user_processes.get(uid, [])
                        if self.process_mgr.verify_process_active(pid)
                    ]
                except Exception:
                    live = []
                if live:
                    continue
                if not self._wait_for_launch_slot_ready(f"initial ramp uid={uid}"):
                    break

                cookie = info.get("cookie", "")
                attempted = False
                try:
                    attempted = True
                    launch_started = time.time()
                    log_baseline = self._capture_user_log_baseline(uid)
                    consume_launch_last_once(st)
                    ok = bool(self.launcher.start_game_session(uid, cookie, info, skip_cleanup=True))
                    now2 = time.time()
                    try:
                        self.user_states[uid]["last_launch"] = now2
                        if ok:
                            self.user_states[uid]["inactive_since"] = None
                            self.user_states[uid]["requires_restart"] = False
                            self.user_states[uid]["status"] = "Restarting"
                            self._register_successful_launch(uid, launch_started, log_baseline=log_baseline)
                        else:
                            self.user_states[uid]["requires_restart"] = True
                            if self.user_states[uid].get("status") not in ("Bad", "CAP", "Disabled"):
                                self.user_states[uid]["status"] = "Offline"
                    except Exception:
                        pass
                except Exception:
                    attempted = True
                    try:
                        now2 = time.time()
                        self.user_states[uid]["last_launch"] = now2
                        self.user_states[uid]["requires_restart"] = True
                        if self.user_states[uid].get("status") not in ("Bad", "CAP", "Disabled"):
                            self.user_states[uid]["status"] = "Offline"
                    except Exception:
                        pass

                # optional: a quick warm tick; main loop is already ticking continuously
                try:
                    self._ms_prelaunch_tick()
                except Exception:
                    pass

                # Apply initial_delay only BETWEEN attempted launches, so Pause->Resume doesn't
                # hold initialization_mode for ages when all users are already running.
                if (not self.launch_wait_for_log_mode) and attempted and i < total - 1:
                    ticks = max(0, int(self.initial_delay * 10))  # 0.1s steps for responsive stop()
                    for _ in range(ticks):
                        if not self.running or self._stop_event.is_set():
                            break
                        if self._stop_event.wait(0.1):
                            break
                    if not self.running or self._stop_event.is_set():
                        break
        except Exception as e:
            self._log(f"[RampUp] error: {e}")
        finally:
            # end boot phase → subsequent launches use launch_delay
            self._boot_phase = False
            try:
                self.manager.process_tracker.initialization_mode = False
            except Exception:
                pass

    # -------------- actions -------------------
    def ensure_user_session(self, user_id, *, cancel=None, result=None) -> bool:
        """Launch an offline account once, preserving any session already running."""
        uid = str(user_id)

        def finish(status, message):
            if isinstance(result, dict):
                result.update(status=status, message=message)
            return status in ("completed", "launched")

        try:
            if (cancel is not None and cancel.is_set()) or not self.running or self._stop_event.is_set():
                return finish("cancelled", "Account launch cancelled.")
            state = self.user_states.get(uid)
            if not self.manager or not isinstance(state, dict):
                return finish("failed", "The account is not available in the running manager.")
            info = state.get("user_info") or {}
            if any(info.get(flag) for flag in ("disabled", "bad", "cap")):
                return finish("failed", "The account is disabled or flagged in JARAM.")
            if self._is_user_live(uid):
                return finish("completed", "The account is already running.")
            if getattr(self, "_boot_phase", False):
                return finish("waiting", "JARAM's initial account launches are still in progress.")
            # Return to the heartbeat instead of blocking monitoring while a
            # launch delay or log gate is active. The caller can retry later.
            if not self._try_reserve_launch_slot():
                return finish("waiting", "Waiting for JARAM's next account launch slot.")
            if (cancel is not None and cancel.is_set()) or not self.running or self._stop_event.is_set():
                return finish("cancelled", "Account launch cancelled.")
            # A session may have appeared since this request was queued.
            if self._is_user_live(uid):
                return finish("completed", "The account is already running.")
            launch_started = time.time()
            baseline = self._capture_user_log_baseline(uid)
            consume_launch_last_once(state)
            if not self.launcher.start_game_session(uid, info.get("cookie", ""), info, skip_cleanup=True):
                return finish("failed", "JARAM could not launch the account. Check its launch log.")
            state.update(inactive_since=None, requires_restart=False, skip_reconnect_on_disconnect=False,
                         status="Starting", last_launch=time.time())
            self._register_successful_launch(uid, launch_started, log_baseline=baseline)
            return finish("launched", "Account launch started.")
        except Exception as exc:
            self._log(f"[EnsureSession] uid={uid} failed: {exc!r}")
            return finish("failed", "JARAM could not launch the account. Check its launch log.")

    def restart_user_session(self, user_id):
        user_id = str(user_id)
        if not self.manager or user_id not in self.user_states:
            self._log(f"[ManualRestart] skipped uid={user_id}: manager not ready or user missing")
            return False
        try:
            if not self._wait_for_launch_slot_ready(f"manual restart uid={user_id}"):
                return False
            self._log(f"[ManualRestart] uid={user_id} closing current Roblox process and relaunching")
            # cancel in-flight mapping on manual restart
            self.handoff_for.pop(user_id, None)

            for pid in list(self.manager.process_tracker.user_processes.get(user_id, [])):
                if self.process_mgr.verify_process_active(pid):
                    self.process_mgr.terminate_process(pid, self.manager.process_tracker)
            info = self.user_states[user_id]["user_info"]
            cookie = info.get("cookie", "") if isinstance(info, dict) else info
            launch_started = time.time()
            log_baseline = self._capture_user_log_baseline(user_id)
            consume_launch_last_once(self.user_states.get(user_id, {}))
            ok = self.launcher.start_game_session(user_id, cookie, info, skip_cleanup=True)
            if ok:
                now2 = time.time()
                self.user_states[user_id]["inactive_since"] = None
                self.user_states[user_id]["requires_restart"] = False
                self.user_states[user_id]["skip_reconnect_on_disconnect"] = False
                self.user_states[user_id]["status"] = "Restarting"
                self.user_states[user_id]["last_launch"] = now2
                self._register_successful_launch(user_id, launch_started, log_baseline=log_baseline)
                self._log(f"[ManualRestart] uid={user_id} relaunch started successfully")
            else:
                self._log(f"[ManualRestart] uid={user_id} relaunch failed; see preceding launch log entries")
            return ok
        except Exception as e:
            self._log(f"[ManualRestart] uid={user_id} failed: {e!r}")
            return False

    def launch_user_session_custom(self, user_id: str, user_info: dict, *, skip_cleanup: bool = False) -> bool:
        """
        Launch a user using an explicit user_info dict (supports per-click overrides like a shared PS link).
        This does not persist changes back to users.json; it only affects this launch call.
        """
        if not self.manager or user_id not in self.user_states:
            return False
        try:
            if not self._wait_for_launch_slot_ready(f"manual launch uid={user_id}"):
                return False
            # cancel in-flight mapping on manual launch
            self.handoff_for.pop(user_id, None)

            # kill any existing instances for this user first
            for pid in self.manager.process_tracker.user_processes.get(user_id, []):
                if self.process_mgr.verify_process_active(pid):
                    self.process_mgr.terminate_process(pid, self.manager.process_tracker)

            info = user_info if isinstance(user_info, dict) else {}
            cookie = str(info.get("cookie", "") or "")
            launch_started = time.time()
            log_baseline = self._capture_user_log_baseline(user_id)
            consume_launch_last_once(self.user_states.get(user_id, {}))
            ok = bool(self.launcher.start_game_session(user_id, cookie, info, skip_cleanup=bool(skip_cleanup)))
            if ok:
                now2 = time.time()
                self.user_states[user_id]["inactive_since"] = None
                self.user_states[user_id]["requires_restart"] = False
                self.user_states[user_id]["skip_reconnect_on_disconnect"] = False
                self.user_states[user_id]["status"] = "Restarting"
                self.user_states[user_id]["last_launch"] = now2
                self._register_successful_launch(user_id, launch_started, log_baseline=log_baseline)
            return ok
        except Exception:
            return False

    def kill_user_processes(self, user_id: str) -> bool:
        try:
            for pid in self.manager.process_tracker.user_processes.get(user_id, []).copy():
                self.process_mgr.terminate_process(pid, self.manager.process_tracker)
            return True
        except Exception:
            return False

    def kill_all_processes(self):
        try:
            return self.process_mgr.terminate_process(None, self.manager.process_tracker)
        except Exception:
            return False

    def cleanup_dead_processes(self):
        try:
            self.process_mgr.cleanup_dead_processes(self.manager.process_tracker)
            return True
        except Exception:
            return False

    # -------------- thread loop ---------------
    def run(self):
        if not self.initialize_manager():
            return
        try:
            self._stop_event.clear()
        except Exception:
            pass
        self.running = True
        self.ready_signal.emit()
        # Safety: if spare mode is on but pools haven’t been computed yet, do it now.
        if self.spares_mode and not self.active_pool:
            self._recompute_pools()

        # Start launching in the background only for a fresh manager start. A resume
        # snapshot should continue through the relaunch scheduler so launch_delay is honored.
        if bool(getattr(self, "_resuming_from_snapshot", False)):
            self._boot_phase = False
            try:
                self.manager.process_tracker.initialization_mode = False
            except Exception:
                pass
            self._log("[RampUp] resume snapshot restored; initial launch ramp skipped")
        else:
            self._ramp_thread = threading.Thread(target=self._ramp_up_launches, name="JARAM-RampUp", daemon=True)
            self._ramp_thread.start()

        while self.running and not self._stop_event.is_set():
            try:
                self._drain_action_queue()
                now = time.time()
                
                # ---- Hot reload meaningful account settings ----
                fresh_map = None
                try:
                    users_signature = self.cfg_manager.get_users_runtime_signature()
                except Exception:
                    users_signature = None
                state_users = {
                    uid: state.get("user_info", {}) for uid, state in self.user_states.items()
                    if isinstance(state, dict)
                }
                # Settings may have been assigned before a previous reload was
                # interrupted. Reconcile the actual runtime records as well.
                if (getattr(self, "_users_runtime_signature_seen", None) != users_signature
                        or state_users != self.manager.settings):
                    try:
                        fresh_map = self.cfg_manager.get_users_for_manager() or {}
                    except Exception as exc:
                        self._log(f"[Accounts] Could not refresh accounts; retrying next heartbeat: {exc!r}")

                # Only do work if something actually changed
                if fresh_map is not None and (fresh_map != self.manager.settings or fresh_map != state_users):
                    old_ids = set(self.manager.settings) | set(self.user_states)
                    new_ids = set(fresh_map.keys())

                    # Snapshot old flags so we can apply transition behavior (disable/enable, flag flips).
                    old_flags: dict[str, dict] = {}
                    try:
                        for uid in (old_ids & new_ids):
                            st = self.user_states.get(uid, {})
                            info0 = st.get("user_info", {}) if isinstance(st, dict) else {}
                            if isinstance(info0, dict):
                                old_flags[str(uid)] = {
                                    "disabled": bool(info0.get("disabled", False)),
                                    "bad": bool(info0.get("bad", False)),
                                    "cap": bool(info0.get("cap", False)),
                                }
                            else:
                                old_flags[str(uid)] = {"disabled": False, "bad": False, "cap": False}
                    except Exception:
                        old_flags = {}

                    # 1) Remove users that no longer exist
                    for uid in (old_ids - new_ids):
                        # Optional: terminate any lingering processes
                        for pid in self.manager.process_tracker.user_processes.get(uid, []).copy():
                            if self.process_mgr.verify_process_active(pid):
                                self.process_mgr.terminate_process(pid, self.manager.process_tracker)
                        self.user_states.pop(uid, None)
                        self.handoff_for.pop(uid, None)
                        self.active_pool.discard(uid)
                        self.spare_pool.discard(uid)

                    # 2) Replace settings (source of truth for user_info)
                    self.manager.settings = fresh_map
                    self._rebuild_account_lookup_indexes()

                    # 3) Update existing users in-place so flags/cookies/links apply immediately
                    now2 = time.time()
                    for uid in (old_ids & new_ids):
                        st = self.user_states.get(uid)
                        if not isinstance(st, dict):
                            continue

                        new_info = self.manager.settings.get(uid, {})
                        if not isinstance(new_info, dict):
                            new_info = {}
                        st["user_info"] = new_info  # keep it in sync with manager.settings

                        prev = old_flags.get(str(uid), {}) if isinstance(old_flags, dict) else {}
                        old_disabled = bool(prev.get("disabled", False))
                        old_bad = bool(prev.get("bad", False))
                        old_cap = bool(prev.get("cap", False))
                        old_flagged = old_bad or old_cap

                        new_disabled = bool(new_info.get("disabled", False))
                        new_bad = bool(new_info.get("bad", False))
                        new_cap = bool(new_info.get("cap", False))
                        new_flagged = new_bad or new_cap

                        if old_cap and not new_cap:
                            st["log_miss_streak"] = 0

                        # If newly disabled, terminate any live processes now so it stays off.
                        if new_disabled and not old_disabled:
                            try:
                                self.kill_user_processes(str(uid))
                            except Exception:
                                pass

                        # Cancel any in-flight handoff roles for accounts that are now excluded.
                        if new_disabled or new_flagged:
                            try:
                                self.handoff_for.pop(str(uid), None)
                                donors = [d for d, s in list(self.handoff_for.items()) if s == str(uid)]
                                for d in donors:
                                    self.handoff_for.pop(d, None)
                            except Exception:
                                pass

                            try:
                                st["requires_restart"] = False
                                st["inactive_since"] = None
                                st["status"] = "Disabled" if new_disabled else ("CAP" if new_cap else "Bad")
                            except Exception:
                                pass
                        else:
                            # If the account just became eligible again, relaunch it if it's currently offline.
                            if (old_disabled or old_flagged) and not (new_disabled or new_flagged):
                                live = []
                                try:
                                    live = [
                                        pid for pid in (self.manager.process_tracker.user_processes.get(str(uid), []) or [])
                                        if self.process_mgr.verify_process_active(pid)
                                    ]
                                except Exception:
                                    live = []
                                if not live:
                                    try:
                                        st["requires_restart"] = True
                                        st["inactive_since"] = None
                                        st["status"] = "Offline"
                                        st["last_active"] = now2
                                    except Exception:
                                        pass

                    # 4) Add new users (if any)
                    for uid in (new_ids - set(self.user_states)):
                        info = self.manager.settings.get(uid, {})
                        if not isinstance(info, dict):
                            info = {}
                        is_bad = bool(info.get("bad", False))
                        is_cap = bool(info.get("cap", False))
                        is_disabled = bool(info.get("disabled", False))
                        self.user_states[uid] = {
                            "last_active": now2,
                            "inactive_since": None,
                            # New accounts should be eligible to launch promptly if they aren't excluded.
                            "requires_restart": bool((not is_bad) and (not is_cap) and (not is_disabled)),
                            "user_info": info,
                            "status": ("Disabled" if is_disabled else ("CAP" if is_cap else ("Bad" if is_bad else "Offline"))),
                        }

                    # 5) Re-compute pools (uses user_states user_info flags)
                    try:
                        self._recompute_pools()
                    except Exception as _e:
                        self._log(f"[Pools] recompute error: {_e}")

                    # Keep the out-of-process MultiScope engine aware of live
                    # users and their metadata after users.json hot reloads.
                    self._sync_multiscope_user_list(force=True)

                if fresh_map is not None:
                    self._users_runtime_signature_seen = users_signature

                # housekeeping: clean dead processes
                if 'cleanup' not in self.timing_trackers:
                    self.timing_trackers['cleanup'] = 0
                if 'window' not in self.timing_trackers:
                    self.timing_trackers['window'] = 0
                if 'relaunch' not in self.timing_trackers:
                    self.timing_trackers['relaunch'] = 0

                if now - self.timing_trackers['cleanup'] >= self.manager.check_intervals['cleanup']:
                    try:
                        self.process_mgr.cleanup_dead_processes(self.manager.process_tracker)
                    except Exception as e:
                        self._log(f"[Cleanup] error: {e!r}")
                    try:
                        limit_roblox_crash_handlers(threshold=2, kill_all=False)
                    except Exception:
                        pass
                    self.timing_trackers['cleanup'] = now

                if now - self.timing_trackers['window'] >= self.manager.check_intervals['window']:
                    try:
                        # enforce window cap: kill helpers with too many windows
                        win_counts = self.process_mgr.count_windows_by_process()
                        for pid, nwin in win_counts.items():
                            if nwin > self.manager.window_limit and pid != self.manager.excluded_pid:
                                uid = None
                                try:
                                    uid = self.manager.process_tracker.process_owners.get(pid)
                                except Exception:
                                    uid = None
                                self._log(f"[WindowCheck] killing pid={pid} uid={uid} nwin={nwin} limit={self.manager.window_limit}")
                                self.process_mgr.terminate_process(pid, self.manager.process_tracker)
                    except Exception as e:
                        self._log(f"[WindowCheck] error: {e!r}")
                    self.timing_trackers['window'] = now
                
                # After housekeeping, before relaunch logic
                self._enforce_one_per_server()
                self._prune_reservations()

                # Verify tracked processes once and reuse the snapshot throughout
                # this heartbeat (status, watchdog, handoff, MultiScope, PID table).
                active_pids_by_uid = self._snapshot_active_tracked_processes()
                active_accounts = len(active_pids_by_uid)
                launch_target = len(self.active_pool)
                STUCK_TIMEOUT = self.manager.check_intervals.get('stuck_guard', 90)

                if active_accounts > self._last_proc_count:
                    self._last_proc_count = active_accounts
                    self._last_growth_ts = now
                else:
                    self._last_proc_count = active_accounts
                if active_accounts < launch_target and (now - self._last_growth_ts) >= STUCK_TIMEOUT:
                    limit_strap_helpers()
                    self._last_growth_ts = now

                # per-user heartbeat
                status = {}
                kill_t = self.manager.timeout_monitor.kill_timeout
                strict_log_matches = {}
                live_by_uid = {}

                # Advance the shared username index once for the whole
                # heartbeat. Per-user lookups below are read-only; otherwise a
                # large resumed pool repeatedly scans the same log directory.
                try:
                    oldest_live_created_at = None
                    tracker = self.manager.process_tracker
                    for tracked_pids in active_pids_by_uid.values():
                        for raw_pid in tracked_pids:
                            try:
                                pid = int(raw_pid)
                                created_at = float((tracker.creation_timestamps or {}).get(pid, 0.0) or 0.0)
                            except Exception:
                                continue
                            if created_at > 0.0 and (
                                oldest_live_created_at is None or created_at < oldest_live_created_at
                            ):
                                oldest_live_created_at = created_at
                    get_roblox_log_index().poll(
                        not_before=(oldest_live_created_at - 15.0)
                        if oldest_live_created_at is not None
                        else None
                    )
                except Exception:
                    pass

                self._refresh_process_server_context_index()

                for uid, st in list(self.user_states.items()):
                    info = st["user_info"]
                    # flagged users
                    is_bad = bool(info.get("bad", False))
                    is_cap = bool(info.get("cap", False))
                    if is_bad or is_cap:
                        status[uid] = {
                            "status": "CAP" if is_cap else "Bad",
                            "pids": [],
                            "needs_restart": False,
                            "last_active": st.get("last_active", 0),
                            "inactive_since": st.get("inactive_since"),
                            "ttl": [],
                            "server": self.manager.process_tracker.user_server.get(uid, ""),
                            "ps_link": "",
                            "server_owner": "",
                        }
                        continue
                    # disabled users: do not launch/restart
                    if info.get("disabled", False):
                        status[uid] = {
                            "status": "Disabled",
                            "pids": [],
                            "needs_restart": False,
                            "last_active": st.get("last_active", 0),
                            "inactive_since": st.get("inactive_since"),
                            "ttl": [],
                            "server": self.manager.process_tracker.user_server.get(uid, ""),
                            "ps_link": "",
                            "server_owner": "",
                        }
                        st["requires_restart"] = False
                        continue
                    
                    live = list(active_pids_by_uid.get(uid, ()))
                    live_by_uid[uid] = bool(live)
                    if live:
                        try:
                            self._restore_live_user_server_label(uid, info)
                        except Exception:
                            pass

                    ps_link = ""
                    server_owner = ""
                    if live:
                        try:
                            fn = getattr(self, "get_ps_link_for_user", None)
                            if callable(fn):
                                ps_link = str(fn(uid) or "")
                        except Exception:
                            ps_link = ""
                        try:
                            fn = getattr(self, "get_owner_for_user", None)
                            if callable(fn):
                                server_owner = str(fn(uid) or "")
                        except Exception:
                            server_owner = ""
                    
                    # --- NEW: pre-connect watchdog -------------------------------------------
                    # Count only healthy, conclusive misses toward the shared six-minute
                    # preconnect grace. Pending/unhealthy reads deliberately fail open.
                    now = time.time()
                    uname = str(info.get("username", "")).lower()

                    if live:
                        ct_candidates = []
                        for pid in live:
                            try:
                                ct = float(self.manager.process_tracker.creation_timestamps.get(pid, 0) or 0)
                            except Exception:
                                ct = 0.0
                            if ct > 0:
                                ct_candidates.append(ct)
                        if not ct_candidates:
                            try:
                                fallback_ct = float(st.get("last_launch", 0) or 0)
                            except Exception:
                                fallback_ct = 0.0
                            ct_candidates.append(fallback_ct if fallback_ct > 0 else now)
                        process_ct = max(ct_candidates)
                        lookup = find_log_match(
                            uname,
                            not_before=process_ct - 15.0,
                            refresh_index=False,
                        )
                        baseline_generation = str(st.get("log_generation_baseline", "") or "")
                        if lookup.match and baseline_generation == lookup.match.generation_id:
                            lookup = LogLookupResult("conclusively_missing", health=lookup.health)
                        decision = self._preconnect_tracker.observe(
                            uid,
                            launch_token=process_ct,
                            live=True,
                            lookup=lookup,
                            now_mono=time.monotonic(),
                        )
                        has_log_match = lookup.is_match
                        strict_log_matches[uid] = has_log_match
                        if has_log_match:
                            self._handle_user_log_match(uid)

                        if not has_log_match:
                            self._maybe_recover_multiscope_user_log(uid, strict_log_seen=False)
                            if decision == "timed_out":
                                mark_launch_last_once(st)
                                self._log(f"⚠️  {uname} did not appear in logs within {self.preconnect_grace}s — terminating")
                                if not bool(info.get("cap", False)):
                                    cap_limit = int(getattr(self, "cap_counter_limit", 3) or 3)
                                    streak, counted, reached_limit = increment_cap_counter(
                                        st,
                                        enabled=bool(
                                            getattr(self, "missing_username_increments_cap", True)
                                        ),
                                        limit=cap_limit,
                                    )
                                    if reached_limit:
                                        self._log(
                                            f"[CAP] {uname} missing in logs {streak}/{cap_limit}; marking CAP."
                                        )
                                        try:
                                            self.cfg_manager.mark_cap_flag(uid, True)
                                        except Exception:
                                            pass
                                        try:
                                            info["cap"] = True
                                            st["user_info"]["cap"] = True
                                        except Exception:
                                            pass
                                        try:
                                            self.active_pool.discard(uid)
                                            self.spare_pool.discard(uid)
                                        except Exception:
                                            pass
                                    elif counted:
                                        self._log(
                                            f"[CAP] {uname} missing in logs {streak}/{cap_limit}; retrying."
                                        )
                                    else:
                                        self._log(
                                            f"[CAP] {uname} missing-in-logs counting disabled; "
                                            "recycling without increasing the CAP counter."
                                        )
                                self.kill_user_processes(uid)
                                st["requires_restart"] = not bool(info.get("bad", False) or info.get("cap", False))
                                # clean up a bit so next launch is fresh
                                try:
                                    self.manager.process_tracker.user_server.pop(uid, None)
                                except Exception:
                                    pass
                                live = []
                                live_by_uid[uid] = False
                                self._preconnect_tracker.reset(uid)
                    else:
                        self._preconnect_tracker.reset(uid)
                        self._maybe_recover_multiscope_user_log(uid, strict_log_seen=False)
                        strict_log_matches[uid] = False

                    # --- end pre-connect watchdog ---

                    antiafk_last_action_at = self._get_antiafk_last_action_at(uid)

                    # status shape
                    ttl_list = []
                    min_ttl = None
                    for pid in live:
                        ct  = self.manager.process_tracker.creation_timestamps.get(pid, now)
                        ttl = max(0, int(kill_t - (now - ct)))
                        ttl_list.append(ttl)
                        if min_ttl is None or ttl < min_ttl:
                            min_ttl = ttl

                    # donor standby
                    if self.spares_mode and uid in self.handoff_for:
                        spare_uid = self.handoff_for[uid]
                        spare_live = bool(active_pids_by_uid.get(spare_uid))
                        if spare_live:
                            st["status"] = "Standby (handoff)"
                            st["requires_restart"] = False
                            st["inactive_since"] = None
                            if not live:
                                self._complete_handoff(uid, spare_uid)

                            status[uid] = {
                                "status": st["status"],
                                "pids": live,
                                "needs_restart": False,
                                "last_active": st.get("last_active", 0),
                                "inactive_since": st.get("inactive_since"),
                                "ttl": ttl_list,
                                "server": self.manager.process_tracker.user_server.get(uid, ""),
                                "ps_link": ps_link,
                                "server_owner": server_owner,
                                "antiafk_last_action_at": antiafk_last_action_at,
                            }
                            continue

                    # active
                    if live:
                        st["status"] = "Active"
                        st["requires_restart"] = False
                        st["inactive_since"] = None
                        st["last_active"] = now
                        st["skip_reconnect_on_disconnect"] = False
                    else:
                        if st.get("inactive_since") is None:
                            st["inactive_since"] = now
                        skip_reconnect = bool(st.get("skip_reconnect_on_disconnect", False))
                        skip_cfg = bool(info.get("skip_reconnect_on_log_disconnect", False)) if isinstance(info, dict) else False
                        if skip_reconnect and (not skip_cfg):
                            st["skip_reconnect_on_disconnect"] = False
                            skip_reconnect = False
                        if (now - st.get("last_active", 0)) > self.restart_threshold:
                            if skip_reconnect:
                                st["requires_restart"] = False
                            else:
                                st["requires_restart"] = True
                        if st.get("status") != "Offline":
                            st["status"] = "Offline"

                    status[uid] = {
                        "status": st["status"],
                        "pids": live,
                        "needs_restart": st.get("requires_restart", False),
                        "last_active": st.get("last_active", 0),
                        "inactive_since": st.get("inactive_since"),
                        "ttl": ttl_list,
                        "server": self.manager.process_tracker.user_server.get(uid, ""),
                        "ps_link": ps_link,
                        "server_owner": server_owner,
                        "antiafk_last_action_at": antiafk_last_action_at,
                    }

                # MultiScope uses the newest live process creation time to
                # reject disconnect lines left behind by an older launch.
                for uid, runtime_status in status.items():
                    if not isinstance(runtime_status, dict):
                        continue
                    creation_times = []
                    for pid in (runtime_status.get("pids") or []):
                        try:
                            created_at = float(
                                self.manager.process_tracker.creation_timestamps.get(pid, 0.0) or 0.0
                            )
                        except Exception:
                            created_at = 0.0
                        if created_at <= 0.0:
                            try:
                                import psutil
                                created_at = float(psutil.Process(int(pid)).create_time())
                            except Exception:
                                created_at = 0.0
                        if created_at > 0.0:
                            creation_times.append(created_at)
                    if creation_times:
                        runtime_status["process_created_at"] = max(creation_times)

                try:
                    self._is_launch_gate_ready(
                        now=time.time(),
                        strict_log_matches=strict_log_matches,
                        live_by_uid=live_by_uid,
                    )
                except Exception:
                    pass

                # After building status, keep pools synced with 'good' users immediately
                try:
                    current_good = {
                        u for u, s in self.user_states.items()
                        if not (s.get("user_info", {}).get("bad", False) or s.get("user_info", {}).get("cap", False))
                        and not s.get("user_info", {}).get("disabled", False)
                    }
                    if current_good != getattr(self, "_last_good_set", set()):
                        self._last_good_set = current_good
                        self._recompute_pools()
                except Exception as _e:
                    self._log(f"[Pools] good-set recompute error: {_e}")

                self.status_signal.emit(status)
                ms_rows_for_limiter = None
                
                # Multiscope: update detection and push snapshot to the tab
                try:
                    if hasattr(self, "ms") and self.ms:
                        live_status = {
                            uid: row
                            for uid, row in status.items()
                            if isinstance(row, dict) and row.get("pids")
                        }
                        self._sync_multiscope_user_list(
                            {uid: row.get("pids", ()) for uid, row in live_status.items()}
                        )
                        multiscope_status = {
                            uid: {
                                **status[uid],
                                "username": str(self.manager.settings.get(uid, {}).get("username") or ""),
                            }
                            for uid in self._multiscope_synced_user_ids
                            if uid in status
                        }
                        self.ms.tick(multiscope_status)
                        # Handle MultiScope signals (disconnects, etc.)
                        for kind, uid, payload in self.ms.drain_events():
                            if kind == "menu_exit":
                                self._handle_user_menu_exit(uid, payload)
                                continue
                            if kind == "merchant":
                                self.merchant_signal.emit(str(uid), str(payload))
                                continue
                            if kind == "disconnect":
                                self._handle_multiscope_disconnect(uid, payload)
                        rows = self.ms.snapshot()            # [{server, users, biome/merchant…}]
                        if self._bootstrap_multiscope_rows and time.time() < self._bootstrap_multiscope_deadline:
                            rows = _restore_multiscope_cached_state(rows, self._bootstrap_multiscope_rows)
                        elif rows and self._bootstrap_multiscope_rows:
                            self._bootstrap_multiscope_rows = None
                            self._bootstrap_multiscope_deadline = 0.0
                        rows = _filter_multiscope_rows(rows, self._multiscope_synced_user_ids)
                        self._report_multiscope_runtime(status, rows)
                        ms_rows_for_limiter = rows if isinstance(rows, list) else None
                        self.multiscope_signal.emit(rows)    # GUI will render it
                except Exception as _e:
                    self._log(f"[Multiscope] tick error: {_e}")

                try:
                    self._drive_msedge_kill_timed_loop(
                        live_by_uid=live_by_uid,
                        multiscope_rows=ms_rows_for_limiter,
                        strict_log_matches=strict_log_matches,
                        now=time.time(),
                    )
                except Exception:
                    pass

                # process table signal
                proc_info = {}
                for uid, row in status.items():
                    for pid in list(row.get("pids", ()) if isinstance(row, dict) else ()):
                        created = datetime.fromtimestamp(
                            self.manager.process_tracker.creation_timestamps.get(pid, time.time())
                        ).strftime("%H:%M:%S")
                        proc_info[pid] = {"user_id": uid, "created": created}
                if proc_info != self._last_process_snapshot:
                    self._last_process_snapshot = proc_info
                    self.process_signal.emit(proc_info)


                # auto-restart queue (skip donors in handoff)
                try:
                    restartables = [] if self._boot_phase else [
                        u for u, s in list(self.user_states.items())
                        if s.get("requires_restart")
                        and not (s["user_info"].get("bad", False) or s["user_info"].get("cap", False))
                        and not s["user_info"].get("disabled", False)
                        and u not in self.handoff_for
                    ]
                    # Per-user gating: honor backoff and per-user launch_delay up front,
                    # so we don't keep picking the same blocked uid over and over.
                    now = time.time()
                    def _eligible_now(u: str) -> bool:
                        st = self.user_states.get(u, {})
                        info = st.get("user_info", {})
                        if now < self._skip_until_by_user.get(u, 0):
                            return False
                        # per-user launch delay (boot uses initial_delay)
                        gate = self.initial_delay if self._boot_phase else self.manager.timeouts["launch_delay"]
                        if now - st.get("last_launch", 0) < gate:
                            return False
                        return True 

                    restartables = [u for u in restartables if _eligible_now(u)]

                    # Missing-username timeouts and log disconnects override pool/priority ordering
                    # for one launch attempt. Other accounts keep their normal order.
                    def _restart_sort_key(pair):
                        idx, user_id = pair
                        user_state = self.user_states.get(user_id, {}) or {}
                        user_info = user_state.get("user_info", {})
                        queue_key = launch_queue_sort_key(
                            user_id,
                            user_info,
                            user_state,
                            idx,
                        )
                        launch_last = bool(queue_key[0])
                        return (
                            queue_key[0],
                            False if launch_last else user_id not in self.active_pool,
                            queue_key[1],
                            queue_key[2],
                        )

                    ordered = [
                        user_id
                        for _idx, user_id in sorted(
                            enumerate(restartables),
                            key=_restart_sort_key,
                        )
                    ]

                    # Only attempt one launch per window; disable relaunches during boot
                    _global_gate = self.initial_delay if self._boot_phase else self.manager.timeouts["launch_delay"]

                    if ordered and (now - self.timing_trackers['relaunch']) >= _global_gate:
                        launched = False

                        for uid in ordered:
                            st    = self.user_states.get(uid, {})
                            info  = st.get("user_info", {})
                            cookie = info.get("cookie", "")

                            # If spares_mode and this is a spare, only launch to meet target count
                            if self.spares_mode and uid in self.spare_pool:
                                target_live = len(self.active_pool)
                                live_now = sum(1 for row in status.values() if row["status"] == "Active")
                                if live_now >= target_live:
                                    continue  # capacity satisfied; don't attempt, don't log

                            # Final preflight: only when we're about to actually attempt a launch
                            conflict, label, by_uid = self._normal_launch_conflict(uid, info)
                            if conflict:
                                # Back off this uid for a bit so it doesn't starve others
                                self._skip_until_by_user[uid] = now + 20
                                # Try the next candidate
                                continue

                            if not self._try_reserve_launch_slot(
                                now=time.time(),
                                strict_log_matches=strict_log_matches,
                                live_by_uid=live_by_uid,
                            ):
                                break

                            # Safe to try launching
                            launch_started = time.time()
                            log_baseline = self._capture_user_log_baseline(uid)
                            consume_launch_last_once(st)
                            if self.launcher.start_game_session(uid, cookie, info):
                                now2 = time.time()
                                self.user_states[uid]["inactive_since"]   = None
                                self.user_states[uid]["requires_restart"] = False
                                self.user_states[uid]["status"]           = "Restarting"
                                self.user_states[uid]["last_launch"]      = now2
                                self.timing_trackers['relaunch']          = now2
                                self._register_successful_launch(uid, launch_started, log_baseline=log_baseline)
                                self._restart_cursor = 0
                                launched = True
                                break
                            else:
                                # Launch failed for some other reason — short backoff on this uid
                                self._skip_until_by_user[uid] = now + 10
                                # The failed attempt still consumed the global slot.
                                break

                        # The slot is reserved before an attempt, including failures.

                    if not ordered:
                        limit_strap_helpers()
                except Exception as e:
                    self._log(f"[Relaunch] scheduler error: {e!r}")

                self._stop_event.wait(self.manager.check_intervals['main_tick'])
            except Exception as e:
                try:
                    self._log(f"[WorkerLoop] crash prevented: {e!r}")
                    import traceback
                    self._log(traceback.format_exc())
                except Exception:
                    pass
                if self._stop_event.wait(0.2):
                    break
                continue

        try:
            t = getattr(self, "_ramp_thread", None)
            if t and t.is_alive():
                self._log("[RampUp] waiting for launch thread to finish before worker stops")
                t.join(timeout=1.0)
                if t.is_alive():
                    self._log("[RampUp] launch thread still unwinding; continuing shutdown without blocking")
        except Exception as e:
            try:
                self._log(f"[RampUp] join error during worker stop: {e!r}")
            except Exception:
                pass
    
    def _enforce_one_per_server(self):
        p = self.manager.process_tracker

        # Prune expired cooldowns
        now = time.time()
        rh = getattr(self, "_recent_handoffs", {})
        for u, exp in list(rh.items()):
            if exp <= now:
                rh.pop(u, None)

        # Group by real labels only (skip synthetic pools)
        by_label = {}
        for uid, raw in (p.user_server or {}).items():
            if not raw:
                continue
            lbl = str(raw).strip()
            up = lbl.upper()
            if up.startswith("DISCONNECT") or up.startswith("UNKNOWN") or up.startswith("PUBLIC:"):
                continue  # never dedupe these pools
            by_label.setdefault(lbl, []).append(uid)

        # Build protection set:
        #  - always protect donor+spare while mapping exists
        #  - protect any uid within the recent-handoff cooldown window
        protected = set()
        for donor, spare in (self.handoff_for or {}).items():
            protected.update([donor, spare])
        protected.update([u for u, exp in rh.items() if exp > now])

        # Helper: earliest PID start time for tie-break
        def oldest_start(uid: str) -> float:
            times = [p.creation_timestamps.get(pid, float('inf'))
                    for pid in p.user_processes.get(uid, [])]
            return min(times) if times else float('inf')

        # Choose keeper per label by priority, then terminate extras
        for label, uids in by_label.items():
            if len(uids) <= 1:
                continue

            def prio(u: str):
                return (
                    0 if u in protected else 1,          # keep protected if present
                    0 if u in self.active_pool else 1,   # else prefer active-pool user
                    oldest_start(u)                      # else oldest start wins
                )

            keep = sorted(uids, key=prio)[0]

            for uid in uids:
                if uid == keep or uid in protected:
                    continue
                for pid in p.user_processes.get(uid, []):
                    if self.process_mgr.verify_process_active(pid):
                        self.process_mgr.terminate_process(pid, p)
                        self._log(f"[DEDUP] Killed extra instance pid={pid} uid={uid} on {label}")

    def _reserve_server(self, label: str, uid: str, purpose: str = "handoff"):
        """Mark a server label as reserved for a short window (prevents normal launches)."""
        if not label or not hasattr(self.manager, "process_tracker"):
            return
        now = time.time()
        rs = getattr(self.manager.process_tracker, "reserved_servers", None)
        if rs is None:
            self.manager.process_tracker.reserved_servers = rs = {}
        rs[label] = {"by": uid, "type": purpose, "exp": now + self._reservations_ttl}

    def _prune_reservations(self):
        """Expire old reservations (called each loop)."""
        if not hasattr(self.manager, "process_tracker"):
            return
        rs = getattr(self.manager.process_tracker, "reserved_servers", {})
        if not rs:
            return
        now = time.time()
        for lbl, meta in list(rs.items()):
            if meta.get("exp", 0) <= now:
                rs.pop(lbl, None)

    def stop(self, *, shutdown_ms: bool = True):
        self.running = False  # make the loop exit ASAP
        # MultiScope shutdown is handled by the GUI after any needed state snapshot.
        try:
            self._stop_event.set()
        except Exception:
            pass
        if self.manager and self.manager.timeout_monitor:
            try:
                self.manager.timeout_monitor.stop()
            except Exception:
                pass
        
        # don’t block long on ramp thread
        try:
            t = getattr(self, "_ramp_thread", None)
            if t and t.is_alive():
                t.join(timeout=0.5)
        except Exception:
            pass


if __name__ == "__main__":
    # Needed for frozen executables (Nuitka/PyInstaller) that use multiprocessing/ProcessPoolExecutor.
    from multiprocessing import freeze_support

    freeze_support()
    execute_main_loop()
