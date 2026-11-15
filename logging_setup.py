"""Application crash logging and the GUI heartbeat watchdog."""

import atexit
from datetime import datetime
import faulthandler
import logging.handlers
import os
from pathlib import Path
import signal
import sys
import threading
import time
import traceback
from typing import Optional
import warnings


_log_dir = Path(os.getenv("APPDATA", Path.home())) / "Jaram" / "logs"


LOGFILE = _log_dir / "JARAM.log"


FAULT_LOGFILE = _log_dir / "JARAM_fault.log"


GUI_WATCHDOG_LOGFILE = _log_dir / "JARAM_gui_watchdog.log"


GUI_HEARTBEAT_TIMEOUT_SECONDS = 10.0


GUI_HEARTBEAT_INTERVAL_MS = 1000


_logger = logging.getLogger("jaram")


_fault_log_handle = None


_gui_watchdog_dump_lock = threading.Lock()


_logging_initialized = False

def _log_unhandled(exc_type, exc_value, exc_traceback):
    try:
        _logger.critical("Uncaught exception", exc_info=(exc_type, exc_value, exc_traceback))
    except Exception:
        pass


def _thread_excepthook(args: threading.ExceptHookArgs):
    _log_unhandled(args.exc_type, args.exc_value, args.exc_traceback)


def _unraisable_hook(unraisable):
    try:
        _logger.error("Unraisable exception: %r", unraisable.err_msg, exc_info=(unraisable.exc_type, unraisable.exc_value, unraisable.exc_traceback))
    except Exception:
        pass


def _close_handlers():
    try:
        faulthandler.disable()
    except Exception:
        pass
    for h in list(_logger.handlers):
        try:
            h.flush()
            h.close()
        except Exception:
            pass
        _logger.removeHandler(h)
    try:
        if _fault_log_handle is not None:
            _fault_log_handle.flush()
            _fault_log_handle.close()
    except Exception:
        pass


def _write_all_thread_stacks(path: Path, stalled_for: float) -> None:
    """Append a named stack for every live Python thread to a durable log."""
    frames = sys._current_frames()
    threads_by_id = {
        int(thread.ident): thread
        for thread in threading.enumerate()
        if thread.ident is not None
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().astimezone().isoformat(timespec="seconds")
    with _gui_watchdog_dump_lock:
        with target.open("a", encoding="utf-8", buffering=1) as handle:
            handle.write("\n" + "=" * 88 + "\n")
            handle.write(
                f"Qt GUI heartbeat stall detected at {timestamp}; "
                f"last heartbeat was {max(0.0, float(stalled_for)):.2f}s ago.\n"
            )
            handle.write(
                f"PID {os.getpid()}; captured {len(frames)} Python thread stack(s).\n"
            )
            for thread_id, frame in sorted(frames.items(), key=lambda item: int(item[0])):
                thread = threads_by_id.get(int(thread_id))
                name = thread.name if thread is not None else "unknown"
                daemon = thread.daemon if thread is not None else "unknown"
                native_id = getattr(thread, "native_id", None) if thread is not None else None
                handle.write(
                    f"\n--- Thread name={name!r} ident={thread_id} "
                    f"native_id={native_id} daemon={daemon} ---\n"
                )
                traceback.print_stack(frame, file=handle)
            handle.write("--- End Qt GUI heartbeat stack dump ---\n")
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass


class _QtHeartbeatWatchdog:
    """Monitor a Qt-owned heartbeat from a daemon thread."""

    def __init__(
        self,
        log_path: Path = GUI_WATCHDOG_LOGFILE,
        *,
        timeout_seconds: float = GUI_HEARTBEAT_TIMEOUT_SECONDS,
        check_interval_seconds: float = 1.0,
    ) -> None:
        self.log_path = Path(log_path)
        self.timeout_seconds = max(0.1, float(timeout_seconds))
        self.check_interval_seconds = max(0.05, float(check_interval_seconds))
        self._lock = threading.Lock()
        self._last_heartbeat = time.monotonic()
        self._stall_reported = False
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def heartbeat(self, *, now: Optional[float] = None) -> None:
        heartbeat_at = time.monotonic() if now is None else float(now)
        with self._lock:
            self._last_heartbeat = heartbeat_at
            self._stall_reported = False

    def _check_for_stall(self, *, now: Optional[float] = None) -> bool:
        checked_at = time.monotonic() if now is None else float(now)
        with self._lock:
            delayed_for = max(0.0, checked_at - self._last_heartbeat)
            if delayed_for <= self.timeout_seconds or self._stall_reported:
                return False
            self._stall_reported = True
        try:
            _write_all_thread_stacks(self.log_path, delayed_for)
        except Exception:
            # A watchdog must never take down the process it is observing.
            pass
        return True

    def _run(self) -> None:
        while not self._stop_event.wait(self.check_interval_seconds):
            self._check_for_stall()

    def start(self) -> None:
        thread = self._thread
        if thread is not None and thread.is_alive():
            return
        self._stop_event.clear()
        self.heartbeat()
        thread = threading.Thread(
            target=self._run,
            name="JARAM-QtHeartbeatWatchdog",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        self._thread = None


def setup_logging() -> None:
    """Install the application's crash handlers once, when the GUI starts."""
    global _fault_log_handle, _logging_initialized
    if _logging_initialized:
        return
    _log_dir.mkdir(parents=True, exist_ok=True)
    _logger.setLevel(logging.INFO)
    handler = logging.handlers.RotatingFileHandler(
        LOGFILE, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(threadName)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    _logger.addHandler(handler)
    warnings.simplefilter("default")
    logging.captureWarnings(True)
    try:
        _fault_log_handle = open(FAULT_LOGFILE, "a", encoding="utf-8", buffering=1)
        faulthandler.enable(file=_fault_log_handle, all_threads=True)
        if hasattr(signal, "SIGBREAK"):
            try:
                faulthandler.register(signal.SIGBREAK, file=_fault_log_handle, all_threads=True)
            except Exception:
                pass
    except Exception:
        _fault_log_handle = None
    sys.excepthook = _log_unhandled
    threading.excepthook = _thread_excepthook
    sys.unraisablehook = _unraisable_hook
    atexit.register(_close_handlers)
    _logging_initialized = True
