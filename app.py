import csv
import ctypes
from contextlib import closing, contextmanager
from ctypes import wintypes
import hashlib
import math
import os
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import urllib.request
import winreg
from datetime import datetime, timedelta
from pathlib import Path

import psutil
import webview

try:
    import win32evtlog
    import win32event
    _HAS_WIN32EVTLOG = True
except ImportError:
    _HAS_WIN32EVTLOG = False

SECONDS_PER_DAY = 86400
DB_PRUNE_DAYS = 90
USAGE_HISTORY_MAX_DAYS = 90

_DB_MEMORY_FALLBACK = False
_DATA_DIR_CACHE = None
# Shared-cache in-memory DB URI + keeper connection so the fallback DB
# survives across the short-lived connections handed out by get_db().
# (A plain ':memory:' database is private per connection, so tables and
# rows would vanish as soon as each get_db() block closed its handle.)
_MEM_DB_URI = 'file:flowguard_mem?mode=memory&cache=shared'
_MEM_KEEPER = None
_MEM_KEEPER_LOCK = threading.Lock()

# Thread-safe caches to reduce hot-path overhead
_LOOPBACK_CACHE = {"value": None, "time": 0.0}
_LOOPBACK_CACHE_LOCK = threading.Lock()
_LOOPBACK_TTL = 60.0
_FIREWALL_CACHE = {"value": None, "time": 0.0, "version": 0}
_FIREWALL_CACHE_LOCK = threading.Lock()
_FIREWALL_TTL = 5.0


def _get_system_tool(tool_name: str) -> str:
    """Resolves standard Windows utilities directly from System32/SystemRoot to prevent binary planting."""
    sysroot = os.environ.get('SystemRoot', r'C:\Windows')
    name_with_ext = tool_name if tool_name.lower().endswith('.exe') else f"{tool_name}.exe"

    # explorer.exe lives directly in %SystemRoot%, not System32
    if tool_name.lower() in ('explorer', 'explorer.exe'):
        target = os.path.join(sysroot, name_with_ext)
        if os.path.isfile(target):
            return target

    # powershell.exe lives in %SystemRoot%\System32\WindowsPowerShell\v1.0\
    if tool_name.lower() in ('powershell', 'powershell.exe'):
        ps_target = os.path.join(sysroot, 'System32', 'WindowsPowerShell', 'v1.0', name_with_ext)
        if os.path.isfile(ps_target):
            return ps_target

    target = os.path.join(sysroot, 'System32', name_with_ext)
    if os.path.isfile(target):
        return target
    return tool_name


def get_app_dir():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def get_data_dir():
    """Writable per-user data directory for the database (survives Program Files installs)."""
    global _DATA_DIR_CACHE
    if _DATA_DIR_CACHE:
        return _DATA_DIR_CACHE

    appdata = os.environ.get('APPDATA')
    base = os.path.join(appdata, 'FlowGuard') if appdata else get_app_dir()
    try:
        os.makedirs(base, exist_ok=True)
        # Unique probe name so concurrent FlowGuard instances don't clash.
        probe = os.path.join(base, f'.write_test_{os.getpid()}')
        with open(probe, 'w', encoding='utf-8') as f:
            f.write('ok')
        os.remove(probe)
        _DATA_DIR_CACHE = base
    except OSError:
        _DATA_DIR_CACHE = get_app_dir()
    return _DATA_DIR_CACHE


def _db_path():
    if _DB_MEMORY_FALLBACK:
        return _MEM_DB_URI
    return os.path.join(get_data_dir(), 'flowguard.db')


def _migrate_legacy_db():
    """Moves a pre-existing flowguard.db from the install dir to %APPDATA% with validation (one-time)."""
    if _DB_MEMORY_FALLBACK:
        return
    legacy = os.path.join(get_app_dir(), 'flowguard.db')
    current = _db_path()
    if _DB_MEMORY_FALLBACK or current == _MEM_DB_URI:
        return
    if os.path.normpath(os.path.abspath(legacy)).lower() == os.path.normpath(os.path.abspath(current)).lower():
        return
    if not os.path.isfile(legacy) or os.path.exists(current):
        return

    tmp_target = os.path.join(get_data_dir(), f'.flowguard_migrate_{os.getpid()}.tmp')
    try:
        # A file copy misses committed transactions still in the WAL.
        source_uri = Path(legacy).absolute().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(source_uri, uri=True)) as source, \
                closing(sqlite3.connect(tmp_target)) as destination:
            source.backup(destination)
            row = destination.execute("PRAGMA integrity_check").fetchone()
            if not row or row[0] != "ok":
                raise sqlite3.DatabaseError(f"Integrity check failed: {row}")
        # On Windows, rename fails if another launch has already created current.
        os.rename(tmp_target, current)
        print(f"Migrated database from {legacy} to {current}")
        try:
            os.rename(legacy, legacy + '.migrated')
        except OSError:
            pass
    except Exception as e:
        print(f"Database migration failed: {e}")
        try:
            if os.path.exists(tmp_target):
                os.remove(tmp_target)
        except OSError:
            pass


def _ensure_mem_keeper():
    """Keeps one connection to the shared in-memory DB open for the process lifetime."""
    global _MEM_KEEPER
    if _MEM_KEEPER is not None:
        return
    with _MEM_KEEPER_LOCK:
        if _MEM_KEEPER is None:
            _MEM_KEEPER = sqlite3.connect(_MEM_DB_URI, uri=True, timeout=5, check_same_thread=False)
            _MEM_KEEPER.execute("PRAGMA busy_timeout=5000")


def _db_connect():
    """Creates a sqlite connection tuned for concurrent reads during writes."""
    if _DB_MEMORY_FALLBACK:
        _ensure_mem_keeper()
        conn = sqlite3.connect(_MEM_DB_URI, uri=True, timeout=5, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout=5000")
        return conn
    path = _db_path()
    conn = sqlite3.connect(path, timeout=5, check_same_thread=False)
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    return conn


@contextmanager
def get_db():
    """Context manager that ensures the SQLite connection is closed on exit."""
    conn = _db_connect()
    try:
        yield conn
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _migrate_known_apps_table(conn):
    """Upgrades known_apps from (name PRIMARY KEY) to composite (name, path PRIMARY KEY)."""
    try:
        c = conn.cursor()
        c.execute("PRAGMA table_info(known_apps)")
        columns = c.fetchall()
        # Each column tuple: (cid, name, type, notnull, dflt_value, pk)
        pk_cols = [col[1] for col in columns if col[5] > 0]
        if pk_cols == ['name']:
            c.execute("DROP TABLE IF EXISTS known_apps_new")
            c.execute('''CREATE TABLE known_apps_new (
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                first_seen REAL NOT NULL,
                PRIMARY KEY (name, path)
            )''')
            has_path = any(col[1] == 'path' for col in columns)
            has_first_seen = any(col[1] == 'first_seen' for col in columns)
            path_col = "COALESCE(path, '')" if has_path else "''"
            first_seen_col = "COALESCE(first_seen, 0.0)" if has_first_seen else "0.0"
            c.execute(f'''INSERT OR IGNORE INTO known_apps_new (name, path, first_seen)
                         SELECT COALESCE(name, ''), {path_col}, {first_seen_col}
                         FROM known_apps''')
            c.execute("DROP TABLE known_apps")
            c.execute("ALTER TABLE known_apps_new RENAME TO known_apps")
            conn.commit()
    except Exception as e:
        print(f"Error migrating known_apps schema: {e}")


def _prune_usage_history(conn):
    """Drops usage rows older than the retention window."""
    cutoff = time.time() - DB_PRUNE_DAYS * SECONDS_PER_DAY
    conn.cursor().execute("DELETE FROM usage_history WHERE timestamp < ?", (cutoff,))


def _wal_checkpoint(conn):
    """Executes a passive WAL checkpoint (PRAGMA wal_checkpoint(PASSIVE)).

    Merges committed transactions in the WAL journal into the primary database
    file to prevent unbound growth of the -wal file without blocking concurrent
    readers.
    """
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA wal_checkpoint(PASSIVE)")
        res = cur.fetchone()
        return res
    except sqlite3.Error as e:
        print(f"WAL checkpoint warning: {e}")
        return None


def _create_tables(conn):
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS usage_history
                 (timestamp REAL, bytes_sent INTEGER, bytes_recv INTEGER)''')
    c.execute('''CREATE TABLE IF NOT EXISTS known_apps
                 (name TEXT NOT NULL, path TEXT NOT NULL, first_seen REAL NOT NULL,
                  PRIMARY KEY (name, path))''')
    c.execute('''CREATE TABLE IF NOT EXISTS settings
                 (key TEXT PRIMARY KEY, value TEXT NOT NULL)''')
    _migrate_known_apps_table(conn)
    c.execute('''CREATE INDEX IF NOT EXISTS idx_usage_history_timestamp ON usage_history (timestamp)''')
    # Covering index so the periodic SUM aggregates (today/7d/30d) can be
    # answered from the index alone instead of scanning table rows.
    c.execute('''CREATE INDEX IF NOT EXISTS idx_usage_history_cover
                 ON usage_history (timestamp, bytes_sent, bytes_recv)''')
    _prune_usage_history(conn)
    conn.commit()


def init_db():
    global _DB_MEMORY_FALLBACK
    try:
        _migrate_legacy_db()
        with get_db() as conn:
            _create_tables(conn)
            _wal_checkpoint(conn)
    except (sqlite3.Error, OSError) as e:
        print(f"Database unavailable ({e}); falling back to in-memory storage.")
        if not _DB_MEMORY_FALLBACK:
            _DB_MEMORY_FALLBACK = True
            try:
                with get_db() as conn:
                    _create_tables(conn)
            except Exception as e2:
                print(f"In-memory DB init failed: {e2}")


class NetTotals:
    """Carrier for cumulative non-loopback interface byte counters."""
    __slots__ = ('bytes_sent', 'bytes_recv')

    def __init__(self, sent=0, recv=0):
        self.bytes_sent = sent
        self.bytes_recv = recv


def _loopback_nics():
    """Adapter names actually bound to a loopback address (127.0.0.0/8 or ::1). Cached 60s."""
    now = time.time()
    with _LOOPBACK_CACHE_LOCK:
        if _LOOPBACK_CACHE["value"] is not None and now - _LOOPBACK_CACHE["time"] < _LOOPBACK_TTL:
            return set(_LOOPBACK_CACHE["value"])
    loop = set()
    try:
        for nic, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.address:
                    if addr.family == socket.AF_INET and addr.address.startswith('127.'):
                        loop.add(nic)
                    elif addr.family == socket.AF_INET6 and addr.address == '::1':
                        loop.add(nic)
    except Exception:
        pass
    with _LOOPBACK_CACHE_LOCK:
        _LOOPBACK_CACHE["value"] = loop
        _LOOPBACK_CACHE["time"] = now
    return set(loop)


def get_network_totals():
    """Sums byte counters across all non-loopback interfaces."""
    loop_nics = _loopback_nics()
    total_sent = 0
    total_recv = 0
    try:
        for nic, stats in psutil.net_io_counters(pernic=True).items():
            if "loopback" in nic.lower() or nic in loop_nics:
                continue
            # Only skip clearly invalid counters (negative), allow 0 counters
            if stats.bytes_sent < 0 or stats.bytes_recv < 0:
                continue
            total_sent += stats.bytes_sent
            total_recv += stats.bytes_recv
    except Exception as e:
        print(f"Error reading network counters: {e}")
    return NetTotals(total_sent, total_recv)


# Budget guards so a single scan can never hang the UI on huge trees.
SCAN_DEADLINE_SECONDS = 20.0
SCAN_MAX_FILES_PER_PATH = 200000


def _is_link_or_junction(path):
    """Detects symbolic links, directory junctions, and reparse points on Windows."""
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        tag = getattr(st, 'st_reparse_tag', 0)
        return bool(tag & 0x20000000) or tag in (
            getattr(stat, 'IO_REPARSE_TAG_MOUNT_POINT', 0xA0000003),
            getattr(stat, 'IO_REPARSE_TAG_SYMLINK', 0xA000000C),
        )
    except (OSError, ValueError):
        return False


def _has_linked_path_component(path):
    path = os.path.abspath(path)
    while True:
        if _is_link_or_junction(path):
            return True
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def get_dir_stats(path, deadline=None, max_files=SCAN_MAX_FILES_PER_PATH, _state=None):
    """Totals file bytes/count under `path`.

    `deadline` is an optional `time.monotonic()` timestamp after which the walk
    stops early (returns what was counted so far); `max_files` caps counted
    files per path. `_state` carries the shared budget across sub-paths and
    need not be passed by callers. Returns (total_size, file_count, truncated).
    """
    total_size = 0
    file_count = 0
    truncated = False
    if max_files is None:
        max_files = SCAN_MAX_FILES_PER_PATH
    if _state is None:
        _state = {"files": 0, "truncated": False}
    if os.path.exists(path) and not _has_linked_path_component(path):
        try:
            for root, dirs, files in os.walk(path, followlinks=False):
                if deadline is not None and time.monotonic() >= deadline:
                    truncated = True
                    break
                # Exclude symlink directories and junctions from traversal
                dirs[:] = [d for d in dirs if not _is_link_or_junction(os.path.join(root, d))]
                for f in files:
                    if deadline is not None and time.monotonic() >= deadline:
                        truncated = True
                        break
                    if _state["files"] >= max_files:
                        _state["truncated"] = True
                        truncated = True
                        break
                    fp = os.path.join(root, f)
                    try:
                        st = os.lstat(fp)
                        if stat.S_ISLNK(st.st_mode) or _is_link_or_junction(fp):
                            sz = 0
                        else:
                            sz = st.st_size
                        total_size += sz
                        file_count += 1
                        _state["files"] += 1
                    except (OSError, PermissionError):
                        continue
                else:
                    continue
                break
        except Exception:
            pass
    return total_size, file_count, (_state["truncated"] or truncated)


def _get_protected_paths():
    """Protected paths evaluated at call time (not import time) to avoid stale CWD."""
    return {
        os.getcwd(),
        os.environ.get('SystemRoot', r'C:\Windows'),
        os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'),
        os.path.expanduser('~'),
    }


def clean_dir(path):
    """Deletes file contents of a temp directory, refusing dangerous targets."""
    deleted_size = 0
    deleted_count = 0
    errors = []

    if not path or not str(path).strip():
        return 0, 0, [f"Refused to clean protected path: {path}"]

    norm = os.path.normpath(os.path.abspath(path)).lower().rstrip('\\')
    protected = {os.path.normpath(os.path.abspath(p)).lower().rstrip('\\') for p in _get_protected_paths() if p}
    # Also block drive roots and empty
    if not norm or norm in protected:
        return 0, 0, [f"Refused to clean protected path: {path}"]
    # Block drive root like C:\ or C:
    if len(norm) <= 3 or norm.endswith(':\\') or re.match(r'^[a-z]:\\?$', norm):
        return 0, 0, [f"Refused to clean protected path: {path}"]
    # Refuse any path that contains a protected location (i.e. the target is
    # the protected dir itself or one of its ancestors, e.g. C:\Users).
    for _prot in protected:
        if norm == _prot or _prot.startswith(norm + os.sep):
            return 0, 0, [f"Refused to clean protected path: {path}"]
    # Never clean inside the application directory
    app_dir = os.path.normpath(os.path.abspath(get_app_dir())).lower().rstrip('\\')
    if norm == app_dir or norm.startswith(app_dir + os.sep):
        return 0, 0, [f"Refused to clean protected path: {path}"]

    # Never clean inside cwd unless cwd is user home or an ancestor of it
    cwd = os.path.normpath(os.path.abspath(os.getcwd())).lower().rstrip('\\')
    if norm == cwd:
        return 0, 0, [f"Refused to clean protected path: {path}"]
    home = os.path.normpath(os.path.abspath(os.path.expanduser('~'))).lower().rstrip('\\')
    if cwd != home and not home.startswith(cwd + os.sep):
        if norm.startswith(cwd + os.sep):
            return 0, 0, [f"Refused to clean protected path: {path}"]
    sys32 = os.path.normpath(os.path.abspath(
        os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'))).lower().rstrip('\\')
    if norm == sys32 or norm.startswith(sys32 + os.sep):
        return 0, 0, [f"Refused to clean protected path: {path}"]
    # Extra safety: only allow cleaning inside known temp locations is handled
    # by caller; here we block ancestors of protected
    drive = os.path.splitdrive(norm)[0]
    if drive and (norm == drive or norm == drive + '\\'):
        return 0, 0, [f"Refused to clean drive root: {path}"]

    if _has_linked_path_component(path):
        return 0, 0, [f"Refused to clean linked path: {path}"]

    if os.path.exists(norm):
        visited_dirs = []
        for root, dirs, files in os.walk(norm, topdown=True, followlinks=False,
                                         onerror=lambda error: errors.append(str(error))):
            # Prune and remove links/junctions so os.walk never recurses into them
            junctions = []
            non_junctions = []
            for d in dirs:
                if _is_link_or_junction(os.path.join(root, d)):
                    junctions.append(d)
                else:
                    non_junctions.append(d)
            dirs[:] = non_junctions
            for j in junctions:
                jp = os.path.join(root, j)
                try:
                    os.unlink(jp)
                except OSError:
                    try:
                        os.rmdir(jp)
                    except OSError:
                        pass
            for f in files:
                fp = os.path.join(root, f)
                try:
                    try:
                        st = os.lstat(fp)
                        is_link = stat.S_ISLNK(st.st_mode) or _is_link_or_junction(fp)
                        sz = 0 if is_link else st.st_size
                    except OSError:
                        is_link = False
                        sz = 0
                    try:
                        if is_link or os.path.islink(fp):
                            os.unlink(fp)
                        else:
                            os.remove(fp)
                    except PermissionError:
                        try:
                            os.chmod(fp, stat.S_IWRITE)
                        except OSError:
                            pass
                        if is_link or os.path.islink(fp):
                            os.unlink(fp)
                        else:
                            os.remove(fp)
                    deleted_size += sz
                    deleted_count += 1
                except Exception as e:
                    errors.append(f"Failed to delete file {fp}: {e}")
            if root != norm:
                visited_dirs.append(root)

        # Remove subdirectories in post-order (deepest first)
        for d in reversed(visited_dirs):
            try:
                if _is_link_or_junction(d) or os.path.islink(d):
                    os.unlink(d)
                else:
                    os.rmdir(d)
            except Exception:
                pass
    return deleted_size, deleted_count, errors


def get_recycle_bin_info():
    try:
        class SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ('cbSize', ctypes.c_ulong),
                ('i64Size', ctypes.c_int64),
                ('i64NumItems', ctypes.c_int64)
            ]
        rbinfo = SHQUERYRBINFO()
        rbinfo.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        res = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(rbinfo))
        if res == 0:
            return rbinfo.i64Size, rbinfo.i64NumItems
    except Exception as e:
        print(f"Error querying Recycle Bin: {e}")
    return 0, 0


def empty_recycle_bin():
    try:
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
        return res == 0
    except Exception as e:
        print(f"Error emptying Recycle Bin: {e}")
        return False


class FirewallEventListener:
    """Monitors Windows Firewall changes (out-of-band rules added/modified/deleted) in real time.

    Subscribes to the Windows Advanced Firewall Event Log (Event IDs 2004, 2005, 2006, 2099)
    in 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'.
    Falls back to Windows registry change notifications (RegNotifyChangeKeyValue on
    'FirewallPolicy\\FirewallRules') if Event Log subscription is unavailable.
    """

    def __init__(self, on_change_callback=None):
        self._on_change = on_change_callback
        self._thread = None
        self._stop_requested = False
        self._active = False
        self._mode = "none"  # "eventlog", "registry", or "disabled"
        self._lock = threading.Lock()
        self.events_received = 0
        self.last_event_time = None
        self._last_dispatch_time = 0.0
        self._debounce_window = 0.25  # 250ms debounce window
        self._debounce_timer = None

        # Windows synchronization objects
        self._h_stop_evt = None
        self._h_firewall_evt = None
        self._kernel32_handles = None

    def start(self):
        if sys.platform != 'win32':
            self._mode = "disabled"
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_requested = False
        self._thread = threading.Thread(target=self._run, name="FirewallEventListener", daemon=True)
        self._thread.start()

    def _run(self):
        # 1. Try Windows Event Log subscription (WFP / Defender Firewall Event Log)
        if _HAS_WIN32EVTLOG:
            try:
                self._run_eventlog()
                return
            except Exception as e:
                print(f"Windows Event Log listener failed ({e}); falling back to registry notifications.")

        # 2. Fallback to Registry Key Change Notifications
        try:
            self._run_registry()
        except Exception as e:
            print(f"Firewall registry listener failed: {e}")
            with self._lock:
                self._mode = "disabled"
                self._active = False

    def _dispatch_change(self):
        now = time.time()
        fire_immediate = False
        with self._lock:
            self.events_received += 1
            self.last_event_time = now
            if self._debounce_timer:
                try:
                    self._debounce_timer.cancel()
                except Exception:
                    pass
                self._debounce_timer = None

            if now - self._last_dispatch_time >= self._debounce_window:
                self._last_dispatch_time = now
                fire_immediate = True
            else:
                delay = max(0.01, self._debounce_window - (now - self._last_dispatch_time))
                self._debounce_timer = threading.Timer(delay, self._on_timer_fire)
                self._debounce_timer.daemon = True
                self._debounce_timer.start()

        if fire_immediate and self._on_change:
            try:
                self._on_change()
            except Exception as e:
                print(f"Error in firewall change callback: {e}")

    def _on_timer_fire(self):
        with self._lock:
            self._debounce_timer = None
            self._last_dispatch_time = time.time()
        if self._on_change:
            try:
                self._on_change()
            except Exception as e:
                print(f"Error in firewall change callback: {e}")

    def _run_eventlog(self):
        channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
        query = '*[System[(EventID=2004 or EventID=2005 or EventID=2006 or EventID=2099)]]'
        sub = None
        try:
            self._h_stop_evt = win32event.CreateEvent(None, 0, 0, None)
            self._h_firewall_evt = win32event.CreateEvent(None, 0, 0, None)
            sub = win32evtlog.EvtSubscribe(
                channel,
                win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=self._h_firewall_evt,
                Query=query
            )
            with self._lock:
                self._mode = "eventlog"
                self._active = True

            while not self._stop_requested:
                res = win32event.WaitForMultipleObjects(
                    [self._h_stop_evt, self._h_firewall_evt], False, 1000
                )
                if self._stop_requested or res == win32event.WAIT_OBJECT_0:
                    break
                elif res == win32event.WAIT_OBJECT_0 + 1:
                    try:
                        events = win32evtlog.EvtNext(sub, 10, Timeout=0)
                        for evt in events:
                            try:
                                evt.Close()
                            except Exception:
                                pass
                    except Exception:
                        pass
                    self._dispatch_change()
        finally:
            try:
                if sub is not None:
                    sub.Close()
            except Exception:
                pass
            try:
                if self._h_firewall_evt:
                    self._h_firewall_evt.Close()
            except Exception:
                pass
            finally:
                self._h_firewall_evt = None
            try:
                if self._h_stop_evt:
                    self._h_stop_evt.Close()
            except Exception:
                pass
            finally:
                self._h_stop_evt = None
            with self._lock:
                self._active = False

    def _run_registry(self):
        key_path = r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            h_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
        except OSError:
            with self._lock:
                self._mode = "disabled"
                self._active = False
            return

        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        h_stop = h_event = None
        REG_NOTIFY_CHANGE = 1 | 4  # REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
        wait_timeout = 258
        try:
            kernel32.CreateEventW.restype = wintypes.HANDLE
            kernel32.SetEvent.argtypes = (wintypes.HANDLE,)
            kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
            advapi32.RegNotifyChangeKeyValue.argtypes = (
                wintypes.HKEY, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL
            )
            h_stop = kernel32.CreateEventW(None, False, False, None)
            h_event = kernel32.CreateEventW(None, False, False, None)
            if not h_stop or not h_event:
                raise OSError("Could not create firewall notification events.")
            handles = (wintypes.HANDLE * 2)(h_stop, h_event)
            self._kernel32_handles = (h_stop, h_event)
            with self._lock:
                self._mode = "registry"
                self._active = True

            while not self._stop_requested:
                ret = advapi32.RegNotifyChangeKeyValue(
                    int(h_key), True, REG_NOTIFY_CHANGE, h_event, True
                )
                if ret != 0:
                    raise OSError(f"Could not register firewall notifications ({ret}).")
                res = kernel32.WaitForMultipleObjects(2, handles, False, 1000)
                # A timeout leaves the original registry notification armed.
                while res == wait_timeout and not self._stop_requested:
                    res = kernel32.WaitForMultipleObjects(2, handles, False, 1000)
                if self._stop_requested or res != 1:
                    break
                self._dispatch_change()
        finally:
            try:
                winreg.CloseKey(h_key)
            except Exception:
                pass
            try:
                if h_event:
                    kernel32.CloseHandle(h_event)
            except Exception:
                pass
            try:
                if h_stop:
                    kernel32.CloseHandle(h_stop)
            except Exception:
                pass
            self._kernel32_handles = None
            with self._lock:
                self._active = False

    def stop(self, timeout=2.0):
        self._stop_requested = True
        with self._lock:
            if self._debounce_timer:
                try:
                    self._debounce_timer.cancel()
                except Exception:
                    pass
                self._debounce_timer = None
        if _HAS_WIN32EVTLOG and self._h_stop_evt:
            try:
                win32event.SetEvent(self._h_stop_evt)
            except Exception:
                pass
        if self._kernel32_handles:
            try:
                ctypes.windll.kernel32.SetEvent(self._kernel32_handles[0])
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def get_status(self):
        with self._lock:
            return {
                "active": self._active,
                "mode": self._mode,
                "events_received": self.events_received,
                "last_event_time": self.last_event_time
            }


class Api:
    def __init__(self, start_listener=True):
        self._window = None
        init_db()
        self._last_io = {}  # pid -> (time, total_io_bytes) for per-app bandwidth
        self._io_lock = threading.Lock()
        self._prefs_lock = threading.Lock()
        self._scan_lock = threading.Lock()
        self._scan_cache = None       # (monotonic_ts, categories)
        self._scan_ttl = 45.0         # seconds a scan result stays reusable
        self._scan_version = 0
        self._last_prune = time.time()
        self._prune_interval = 3600.0
        self._speed_test_lock = threading.Lock()
        self._stats_lock = threading.Lock()
        self.last_global_stats = get_network_totals()
        self.last_stats_time = time.time()
        self._seed_known_apps()
        self._firewall_listener = None
        if start_listener:
            try:
                self._firewall_listener = FirewallEventListener(on_change_callback=self._on_firewall_rule_change)
                self._firewall_listener.start()
            except Exception as e:
                print(f"Could not start firewall event listener: {e}")

    def _set_window(self, window):
        self._window = window

    def _on_firewall_rule_change(self):
        """Invoked when an external or internal firewall rule change is detected."""
        self._invalidate_firewall_cache()
        if self._window:
            try:
                self._window.evaluate_js(
                    "if (window.FlowGuard && window.FlowGuard.onFirewallChanged) { "
                    "    window.FlowGuard.onFirewallChanged(); "
                    "}"
                )
            except Exception:
                pass

    def get_firewall_listener_status(self):
        """Returns the operational status and event statistics of the firewall change listener."""
        if hasattr(self, '_firewall_listener') and self._firewall_listener:
            return self._firewall_listener.get_status()
        return {"active": False, "mode": "none", "events_received": 0, "last_event_time": None}

    def stop_firewall_listener(self):
        """Stops the background firewall event listener (useful during shutdown/tests)."""
        if hasattr(self, '_firewall_listener') and self._firewall_listener:
            self._firewall_listener.stop()

    def is_admin(self):
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except (AttributeError, OSError, ctypes.ArgumentError):
            return False

    def _get_connections_with_pids(self):
        """Returns objects exposing .pid for processes with active inet connections."""
        try:
            return list(psutil.net_connections(kind='inet'))
        except (psutil.AccessDenied, PermissionError, OSError):
            pids = []
            for p in psutil.process_iter(['pid']):
                try:
                    # Use net_connections if available (psutil>=6), fallback to connections
                    try:
                        conns = p.net_connections(kind='inet')
                    except AttributeError:
                        conns = p.connections(kind='inet')
                    if conns:
                        pids.append(p)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    continue
            return pids

    def _seed_known_apps(self):
        """Pre-populate known_apps with currently running processes to avoid spamming alerts on first run."""
        try:
            connections = self._get_connections_with_pids()
            with get_db() as conn:
                c = conn.cursor()
                now = time.time()
                batch = []
                seen_pids = set()
                for item in connections:
                    pid = getattr(item, 'pid', None)
                    if pid and pid != 0 and pid not in seen_pids:
                        seen_pids.add(pid)
                        try:
                            is_proc = isinstance(item, psutil.Process) if isinstance(getattr(psutil, 'Process', None), type) else False
                            p = item if is_proc else psutil.Process(pid)
                            try:
                                name = p.name() or f"PID {pid}"
                            except (psutil.AccessDenied, OSError):
                                name = f"PID {pid}"
                            try:
                                exe_path = p.exe()
                            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                                exe_path = ""
                            batch.append((name, exe_path or "", now))
                        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                            continue
                if batch:
                    c.executemany("INSERT OR IGNORE INTO known_apps (name, path, first_seen) VALUES (?, ?, ?)", batch)
                    conn.commit()
        except Exception as e:
            print(f"Error seeding known apps: {e}")

    def _is_system_process(self, name, path):
        """Checks if the process is a core system component or located in Windows folders."""
        name_lower = (name or "").lower()
        path_lower = os.path.normpath(path).lower() if path else ""
        system_names = {
            'system', 'idle', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe',
            'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe', 'fontdrvhost.exe',
            'dwm.exe', 'spoolsv.exe', 'explorer.exe', 'ctfmon.exe', 'taskhostw.exe',
            'sihost.exe', 'smartscreen.exe', 'runtimebroker.exe', 'searchindexer.exe',
            'conhost.exe', 'shellexperiencehost.exe',
        }
        if name_lower in system_names:
            return True
        if path_lower:
            windir = os.path.normpath(os.environ.get('SystemRoot', 'C:\\Windows')).lower()
            try:
                if os.path.commonpath([path_lower, windir]) == windir:
                    return True
            except (ValueError, TypeError):
                pass
        return False

    def _get_io_rate(self, pid):
        """Approximate per-process I/O rate (bytes/s) combining disk and operating system I/O counter deltas."""
        try:
            io = psutil.Process(pid).io_counters()
            cur = (io.read_bytes or 0) + (io.write_bytes or 0)
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError, OSError):
            with self._io_lock:
                self._last_io.pop(pid, None)
            return 0.0

        now = time.time()
        rate = 0.0
        with self._io_lock:
            prev = self._last_io.get(pid)
            if prev and now > prev[0]:
                dt = now - prev[0]
                delta = cur - prev[1]
                if delta < 0:
                    # Counter reset (PID reuse) — invalidate, return 0 this sample
                    rate = 0.0
                else:
                    rate = delta / dt

            if len(self._last_io) > 800 and now - getattr(self, '_last_io_prune', 0) > 60:
                cutoff = now - 120
                self._last_io = {p: v for p, v in self._last_io.items() if v[0] >= cutoff}
                self._last_io_prune = now
            self._last_io[pid] = (now, cur)
        return rate

    def get_processes(self):
        """Returns a list of processes that have active network connections. One entry per PID."""
        processes = {}
        try:
            connections = self._get_connections_with_pids()
            fg_rules = self._load_flowguard_rules()
            my_pid = os.getpid()
            with get_db() as db_conn:
                c = db_conn.cursor()
                # Batch fetch known apps once using composite identity (name, path)
                c.execute("SELECT name, path FROM known_apps")
                known_set = {
                    (
                        (row[0] or "").lower(),
                        os.path.normcase(os.path.normpath(row[1])) if row[1] else ""
                    )
                    for row in c.fetchall()
                }
                to_insert = []
                for conn_item in connections:
                    pid = getattr(conn_item, 'pid', None)
                    if not pid or pid == 0 or pid == my_pid:
                        continue
                    if pid in processes:
                        continue
                    try:
                        p = psutil.Process(pid)
                        try:
                            name = p.name() or f"PID {pid}"
                        except (psutil.AccessDenied, OSError):
                            name = f"PID {pid}"
                        try:
                            exe_path = p.exe()
                        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                            exe_path = ""
                        is_sys = self._is_system_process(name, exe_path)
                        is_blocked = self._find_block_rule(fg_rules, name, exe_path) is not None
                        norm_path = os.path.normcase(os.path.normpath(exe_path)) if exe_path else ""
                        app_key = (name.lower(), norm_path)
                        is_new = app_key not in known_set
                        if is_new:
                            to_insert.append((name, exe_path or "", time.time()))
                            known_set.add(app_key)
                        io_rate = round(self._get_io_rate(pid), 1)
                        processes[pid] = {
                            "pid": pid,
                            "name": name,
                            "path": exe_path,
                            "status": "Active",
                            "blocked": is_blocked,
                            "is_new": is_new,
                            "is_system": is_sys,
                            "io_bps": io_rate,
                            "net_bps": io_rate
                        }
                    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                        continue
                if to_insert:
                    c.executemany("INSERT OR IGNORE INTO known_apps "
                                  "(name, path, first_seen) VALUES (?, ?, ?)",
                                  to_insert)
                    db_conn.commit()
        except Exception as e:
            print(f"Error getting connections: {e}")
        return list(processes.values())

    def kill_process(self, pid):
        """Terminates a process by PID. Protected system processes are refused."""
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return {"success": False, "error": "Invalid PID."}
        if pid <= 0 or pid == 4 or pid == os.getpid():
            return {"success": False, "error": "Refusing to kill FlowGuard or a critical system PID."}
        try:
            p = psutil.Process(pid)
            name = p.name()
            try:
                exe_path = p.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe_path = ""
            if self._is_system_process(name, exe_path):
                return {"success": False, "error": f"'{name}' is a protected system process."}
            p.terminate()
            try:
                p.wait(timeout=3)
            except psutil.TimeoutExpired:
                p.kill()
                try:
                    p.wait(timeout=3)
                except psutil.TimeoutExpired:
                    return {"success": False, "error": "Process did not terminate in time."}
            return {"success": True}
        except psutil.NoSuchProcess:
            return {"success": False, "error": "Process no longer exists."}
        except psutil.AccessDenied:
            return {"success": False, "error": "Access denied. Run FlowGuard as Administrator."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_process_connections(self, pid):
        """Returns active network connections for a given process PID."""
        connections = []
        try:
            proc = psutil.Process(int(pid))
            # Prefer net_connections (psutil>=5.7) fallback to deprecated connections
            try:
                conns = proc.net_connections(kind='inet')
            except AttributeError:
                conns = proc.connections(kind='inet')
            for c in conns:
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
                if c.type == socket.SOCK_STREAM:
                    proto = 'TCP'
                elif c.type == socket.SOCK_DGRAM:
                    proto = 'UDP'
                else:
                    proto = 'OTHER'
                status = c.status if proto == 'TCP' else '-'
                connections.append({
                    "proto": proto,
                    "local": laddr,
                    "remote": raddr,
                    "status": status
                })
            return {"success": True, "name": proc.name(), "connections": connections}
        except psutil.NoSuchProcess:
            return {"success": False, "error": "Process no longer exists.", "connections": []}
        except psutil.AccessDenied:
            return {"success": False, "error": "Access denied. Run FlowGuard as Administrator.", "connections": []}
        except (ValueError, TypeError):
            return {"success": False, "error": "Invalid PID.", "connections": []}
        except Exception as e:
            return {"success": False, "error": str(e), "connections": []}

    def _load_flowguard_rules(self, force=False):
        """Parses Windows Firewall rules from the registry. Cached 5s unless force=True."""
        now = time.time()
        with _FIREWALL_CACHE_LOCK:
            current_version = _FIREWALL_CACHE.get("version", 0)
            if not force and _FIREWALL_CACHE["value"] is not None and now - _FIREWALL_CACHE["time"] < _FIREWALL_TTL:
                return list(_FIREWALL_CACHE["value"])
        rules = []
        key_path = r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                index = 0
                while True:
                    try:
                        val_name, value, _ = winreg.EnumValue(key, index)
                    except OSError as e:
                        if force and getattr(e, 'winerror', None) != 259:  # ERROR_NO_MORE_ITEMS
                            raise
                        break
                    index += 1
                    if not isinstance(value, str):
                        continue
                    fields = {}
                    for part in value.split('|'):
                        if '=' in part:
                            k, v = part.split('=', 1)
                            fields[k] = v
                    name = fields.get('Name', '') or val_name
                    if not name.lower().startswith('flowguard_'):
                        continue
                    app_raw = os.path.expandvars(fields.get('App', ''))
                    app_norm = os.path.normpath(app_raw).lower() if app_raw else ""
                    rules.append({
                        "name": name,
                        "active": fields.get('Active', '').upper() == 'TRUE',
                        "app_raw": app_raw,
                        "app": app_norm
                    })
        except OSError as e:
            if force:
                raise
            print(f"Error reading firewall rules from registry: {e}")
        with _FIREWALL_CACHE_LOCK:
            if _FIREWALL_CACHE.get("version", 0) == current_version:
                _FIREWALL_CACHE["value"] = rules
                _FIREWALL_CACHE["time"] = now
        return list(rules)

    def _invalidate_firewall_cache(self):
        with _FIREWALL_CACHE_LOCK:
            _FIREWALL_CACHE["value"] = None
            _FIREWALL_CACHE["time"] = 0.0
            _FIREWALL_CACHE["version"] = _FIREWALL_CACHE.get("version", 0) + 1

    @staticmethod
    def _sanitize_rule_name(name):
        # Allow only safe chars for netsh rule name; hash prevents collisions
        safe = re.sub(r'[^\w\-. ]', '_', name or 'unknown')
        return safe.strip()[:64] or 'unknown'

    @staticmethod
    def _rule_name_digest(norm_path):
        """Short hash suffix for rule names. md5 is used as a checksum only
        (NOT for security) so that rule names stay stable across releases.
        `usedforsecurity=False` keeps FIPS/scanner tooling quiet on Windows."""
        data = str(norm_path or '').encode('utf-8')
        try:
            return hashlib.md5(data, usedforsecurity=False).hexdigest()[:8]
        except TypeError:  # Python < 3.9 lacks the keyword
            return hashlib.md5(data).hexdigest()[:8]

    @staticmethod
    def _block_rule_name(name, path):
        """Builds the firewall rule name for an app."""
        base = f"FlowGuard_Block_{Api._sanitize_rule_name(name)}"
        if path and path != "N/A":
            norm_path = os.path.normpath(path).lower()
            digest = Api._rule_name_digest(norm_path)
            return f"{base}[{digest}]"
        return base

    @staticmethod
    def _strip_rule_hash(rule_name):
        """Removes the 'FlowGuard_Block_' prefix and trailing [hash] for display."""
        name = rule_name or ""
        prefix = "FlowGuard_Block_"
        if name.lower().startswith(prefix.lower()):
            app = name[len(prefix):]
        else:
            app = name
        return re.sub(r'\[[0-9a-fA-F]{8}\]$', '', app)

    @classmethod
    def _find_block_rule(cls, rules, name, path):
        """Finds an active block rule covering the given app."""
        clean_path = "" if (not path or path == "N/A") else path
        wanted = cls._block_rule_name(name, clean_path)
        legacy = f"FlowGuard_Block_{cls._sanitize_rule_name(name)}"
        target = os.path.normpath(clean_path).lower() if clean_path else ""
        fallback = None
        for rule in rules:
            if not rule.get("active", True):
                continue
            r_name = rule.get("name", "")
            if r_name.lower() == wanted.lower():
                return rule
            # Legacy rule: only fallback if it truly covers this path (empty app
            # means no program filter — treat as not matching unless no target)
            r_app = (rule.get("app") or "").lower()
            if r_name.lower() == legacy.lower():
                if not r_app:
                    # Empty app rule would block all? Don't treat as covering specific app unless path also empty
                    if not target:
                        fallback = fallback or rule
                elif r_app == target:
                    fallback = fallback or rule
            # Path unknown (e.g. exe unreadable due to permissions): any hashed
            # rule for this app name covers it. Sanitized names never contain
            # '[', so 'legacy + [' only matches real hashed rule names.
            elif not target and r_name.lower().startswith((legacy + "[").lower()):
                fallback = fallback or rule
        return fallback

    def _safe_load_rules(self, force=False):
        try:
            return self._load_flowguard_rules(force=force)
        except TypeError:
            return self._load_flowguard_rules()

    def is_lockdown_active(self, force=False):
        """Checks if the global lockdown rules are active."""
        out_active = False
        in_active = False
        in_exists = False
        for rule in self._safe_load_rules(force=force):
            r_name = (rule.get("name") or "").lower()
            if r_name == "flowguard_lockdown_out":
                if rule.get("active", False):
                    out_active = True
            elif r_name == "flowguard_lockdown_in":
                in_exists = True
                if rule.get("active", False):
                    in_active = True
        # Require Out active; if both exist require both, if only Out exists consider that active
        if out_active and in_active:
            return True
        if out_active and not in_exists:
            return True
        return False

    @staticmethod
    def _run_netsh(args):
        """Runs a netsh command, returning (ok, decoded_error)."""
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        netsh_bin = _get_system_tool('netsh')
        try:
            result = subprocess.run([netsh_bin] + args, capture_output=True, timeout=30, creationflags=creationflags)
        except subprocess.TimeoutExpired:
            return False, "Firewall command timed out."
        except OSError as e:
            return False, str(e)
        ok = result.returncode == 0
        err = ""
        if not ok:
            raw = result.stderr or result.stdout or b""
            err = raw.decode('utf-8', errors='ignore').strip() or f"netsh exited with code {result.returncode}"
        return ok, err

    def _delete_firewall_rule(self, rule_name):
        """Deletes a firewall rule by name, ignoring 'not found' and reporting real errors."""
        ok, err = self._run_netsh(['advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'])
        if not ok:
            err_lower = err.lower()
            if "no rules match" in err_lower or "0 rule(s) deleted" in err_lower:
                return True, ""
            # If the rule does not exist in the firewall, deletion goal is already satisfied (locale-independent)
            self._invalidate_firewall_cache()
            try:
                rule_names = {(r.get("name") or "").lower() for r in self._safe_load_rules(force=True)}
            except OSError:
                return False, err
            if rule_name.lower() not in rule_names:
                return True, ""
            return False, err
        return True, ""

    def toggle_lockdown(self, enabled):
        """Blocks or unblocks ALL internet traffic with verified atomicity."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}

        lockdown_names = {"flowguard_lockdown_out", "flowguard_lockdown_in"}
        try:
            if enabled:
                # Add Outbound lockdown rule
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                           'name=FlowGuard_Lockdown_Out', 'dir=out',
                                           'action=block', 'enable=yes'])
                if not ok:
                    return {"success": False, "error": f"Failed to add outbound lockdown rule: {err}"}

                # Add Inbound lockdown rule
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                           'name=FlowGuard_Lockdown_In', 'dir=in',
                                           'action=block', 'enable=yes'])
                if not ok:
                    # Rollback outbound rule
                    rolled_back, rollback_error = self._delete_firewall_rule('FlowGuard_Lockdown_Out')
                    self._invalidate_firewall_cache()
                    rollback_status = ("Outbound rollback command succeeded." if rolled_back
                                       else f"Could not roll back outbound rule: {rollback_error}")
                    err_txt = f"Failed to add inbound lockdown rule: {err}. {rollback_status}"
                    return {"success": False, "error": err_txt}

                self._invalidate_firewall_cache()
                active_names = {(r.get("name") or "").lower()
                                for r in self._safe_load_rules(force=True) if r.get("active")}
                if not lockdown_names.issubset(active_names):
                    return {"success": False, "error": "Lockdown rules were added but could not be verified."}
                return {"success": True, "lockdown": True}
            else:
                # Disable lockdown: remove Outbound and Inbound rules with verification
                ok_out, err_out = self._delete_firewall_rule('FlowGuard_Lockdown_Out')
                ok_in, err_in = self._delete_firewall_rule('FlowGuard_Lockdown_In')
                self._invalidate_firewall_cache()

                if not ok_out:
                    return {"success": False, "error": f"Could not delete outbound lockdown rule: {err_out}"}
                if not ok_in:
                    return {"success": False, "error": f"Could not delete inbound lockdown rule: {err_in}"}

                rule_names = {(r.get("name") or "").lower() for r in self._safe_load_rules(force=True)}
                if lockdown_names & rule_names:
                    return {"success": False, "error": "One or more lockdown rules could not be removed."}
                return {"success": True, "lockdown": False}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Firewall command timed out."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _check_firewall_rule(self, name, path, force=False):
        """Checks if an active block rule exists for the given application."""
        return self._find_block_rule(self._safe_load_rules(force=force), name, path) is not None

    def get_firewall_rules(self):
        """Returns a list of all FlowGuard created block rules with their paths from the registry."""
        rules = []
        for rule in self._load_flowguard_rules():
            if rule["name"].lower().startswith("flowguard_block_") and rule.get("active", True):
                rules.append({
                    "name": rule["name"],
                    "app": self._strip_rule_hash(rule["name"]),
                    "path": rule["app_raw"] or "N/A",
                    "action": "Block"
                })
        return rules

    def toggle_firewall(self, name, path, block, rule_name=None):
        """Blocks or unblocks an application in Windows Firewall with verification."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}
        if rule_name and (not isinstance(rule_name, str) or not rule_name.lower().startswith("flowguard_block_")):
            return {"success": False, "error": "Invalid FlowGuard application rule name."}

        try:
            clean_path = "" if (not path or path == "N/A") else path

            if not block:
                rules_to_delete = set()
                if rule_name:
                    rules_to_delete.add(rule_name)
                else:
                    if name.lower().startswith('flowguard_block_'):
                        rules_to_delete.add(name)

                    rules_to_delete.add(self._block_rule_name(name, clean_path))
                    legacy_prefix = f"FlowGuard_Block_{self._sanitize_rule_name(name)}".lower()
                    target = os.path.normpath(clean_path).lower() if clean_path else ""
                    for rule in self._safe_load_rules(force=True):
                        existing_name = rule.get("name", "")
                        existing_lower = existing_name.lower()
                        if existing_lower == legacy_prefix:
                            if not target or (rule.get("app") or "").lower() == target:
                                rules_to_delete.add(existing_name)
                        elif not target and existing_lower.startswith(legacy_prefix + "["):
                            rules_to_delete.add(existing_name)

                for r_del in rules_to_delete:
                    ok, err = self._delete_firewall_rule(r_del)
                    if not ok:
                        return {"success": False, "error": f"Could not delete firewall rule '{r_del}': {err}"}

                self._invalidate_firewall_cache()
                if rule_name:
                    rules = self._safe_load_rules(force=True)
                    if any(r.get("name", "").lower() == rule_name.lower() and r.get("active", True) for r in rules):
                        return {
                            "success": False,
                            "error": f"Failed to remove block rule '{rule_name}'; rule is still active."
                        }
                else:
                    if self._check_firewall_rule(name, clean_path, force=True):
                        err_txt = (f"Failed to remove block rule for '{name}'; "
                                   "rule is still active.")
                        return {"success": False, "error": err_txt}
                return {"success": True, "blocked": False}

            # If blocking (block == True):
            if not clean_path or not os.path.exists(clean_path):
                return {"success": False, "error": "Application path unavailable; cannot create rule."}

            r_name = rule_name or self._block_rule_name(name, clean_path)
            ok, err = self._delete_firewall_rule(r_name)
            if not ok:
                return {"success": False, "error": f"Could not replace firewall rule '{r_name}': {err}"}

            ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                       f'name={r_name}', 'dir=out', 'action=block',
                                       f'program={os.path.normpath(clean_path)}', 'enable=yes'])
            if not ok:
                return {"success": False, "error": err}

            self._invalidate_firewall_cache()
            if rule_name:
                rules = self._safe_load_rules(force=True)
                if not any(r.get("name", "").lower() == rule_name.lower() and r.get("active", True) for r in rules):
                    return {"success": False, "error": f"Firewall rule '{r_name}' was added but could not be verified."}
            else:
                if not self._check_firewall_rule(name, clean_path, force=True):
                    return {"success": False, "error": f"Firewall rule '{r_name}' was added but could not be verified."}
            return {"success": True, "blocked": True}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Firewall command timed out."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_stats(self):
        """Returns global network stats and logs to DB (excluding loopback)."""
        with self._stats_lock:
            stats = get_network_totals()
            now = time.time()

            # A failed counter read surfaces as (0, 0). Don't adopt it as the new
            # baseline: the next good read would otherwise look like a giant spike
            # and get logged as phantom usage. Hold the last known totals instead.
            if (stats.bytes_sent == 0 and stats.bytes_recv == 0
                    and (self.last_global_stats.bytes_sent or self.last_global_stats.bytes_recv)):
                return {
                    "bytes_sent": self.last_global_stats.bytes_sent,
                    "bytes_recv": self.last_global_stats.bytes_recv,
                    "timestamp": now
                }

            # If baseline is uninitialized (0, 0) (e.g. offline at startup), adopt current
            # stats as baseline without logging a delta from 0 (which would falsely log
            # all cumulative boot traffic to the database).
            if self.last_global_stats.bytes_sent == 0 and self.last_global_stats.bytes_recv == 0:
                self.last_global_stats = stats
                self.last_stats_time = now
                return {
                    "bytes_sent": stats.bytes_sent,
                    "bytes_recv": stats.bytes_recv,
                    "timestamp": now
                }

            sent_diff = stats.bytes_sent - self.last_global_stats.bytes_sent
            recv_diff = stats.bytes_recv - self.last_global_stats.bytes_recv

            # Log per-direction; handle counter reset independently
            to_log_sent = sent_diff if sent_diff >= 0 else 0
            to_log_recv = recv_diff if recv_diff >= 0 else 0
            # If either direction reset, we still log the other valid direction
            # Only skip logging if both are negative (full reset) — then we reset baseline without logging
            if sent_diff < 0 and recv_diff < 0:
                pass
            elif to_log_sent > 0 or to_log_recv > 0:
                try:
                    with get_db() as db_conn:
                        c = db_conn.cursor()
                        c.execute("INSERT INTO usage_history (timestamp, bytes_sent, bytes_recv) VALUES (?, ?, ?)",
                                  (now, to_log_sent, to_log_recv))
                        db_conn.commit()
                except Exception as e:
                    print(f"Error saving stats to DB: {e}")

            # Pruning and WAL checkpointing only happen at startup otherwise; keep it bounded for
            # long-running sessions (at most once per _prune_interval).
            if now - self._last_prune >= self._prune_interval:
                try:
                    with get_db() as db_conn:
                        _prune_usage_history(db_conn)
                        _wal_checkpoint(db_conn)
                        db_conn.commit()
                    self._last_prune = now
                except Exception as e:
                    print(f"Error pruning and checkpointing database: {e}")

            self.last_global_stats = stats
            self.last_stats_time = now

            return {
                "bytes_sent": stats.bytes_sent,
                "bytes_recv": stats.bytes_recv,
                "timestamp": now
            }

    def checkpoint_db(self):
        """Forces an immediate passive WAL checkpoint on demand."""
        try:
            with get_db() as db_conn:
                res = _wal_checkpoint(db_conn)
            return {"success": True, "checkpoint": list(res) if res else None}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_prefs(self):
        """Returns the backend-persisted UI preferences (durably stored in SQLite).

        This is the fallback source of truth when the WebView profile is fresh
        (fresh install, cleared webview cache), because localStorage is lost
        in that case.
        """
        result = {}
        try:
            with get_db() as db_conn:
                c = db_conn.cursor()
                for key, value in c.execute("SELECT key, value FROM settings").fetchall():
                    result[str(key)] = str(value or "")
        except Exception as e:
            print(f"Error loading prefs: {e}")
        return result

    def save_prefs(self, prefs):
        """Stores validated UI preferences in SQLite. Accepts the frontend
        prefs object; only whitelisted keys with sane types are kept."""
        if not isinstance(prefs, dict):
            return {"success": False, "error": "Invalid preferences payload."}
        try:
            cleaned = {}
            if "notifications" in prefs:
                cleaned["notifications"] = "1" if prefs.get("notifications") else "0"
            if "lightMode" in prefs:
                cleaned["lightMode"] = "1" if prefs.get("lightMode") else "0"
            if "largeText" in prefs:
                cleaned["largeText"] = "1" if prefs.get("largeText") else "0"
            if "refreshRateMs" in prefs:
                try:
                    rate_ms = int(prefs.get("refreshRateMs", 2000))
                except (TypeError, ValueError):
                    rate_ms = 2000
                cleaned["refreshRateMs"] = str(max(1000, min(rate_ms, 10000)))
            if "dataCapGB" in prefs:
                try:
                    cap_gb = float(prefs.get("dataCapGB", 0) or 0)
                    if math.isnan(cap_gb) or math.isinf(cap_gb):
                        cap_gb = 0.0
                except (TypeError, ValueError):
                    cap_gb = 0.0
                cleaned["dataCapGB"] = str(max(0.0, min(cap_gb, 9999.0)))
            if "welcomeVersion" in prefs:
                cleaned["welcomeVersion"] = str(prefs.get("welcomeVersion") or "")[:16]
            with self._prefs_lock:
                with get_db() as db_conn:
                    c = db_conn.cursor()
                    c.executemany(
                        "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                        list(cleaned.items()),
                    )
                    db_conn.commit()
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_period_totals(self):
        """Returns total sent/recv for today (since local midnight), last 7 days and last 30 days."""
        now = datetime.now()
        try:
            midnight = datetime(now.year, now.month, now.day).timestamp()
        except Exception:
            midnight = time.time() - (time.time() % SECONDS_PER_DAY)
        result = {}
        periods = {
            "today": midnight,
            "week": time.time() - 7 * SECONDS_PER_DAY,
            "month": time.time() - 30 * SECONDS_PER_DAY
        }
        try:
            with get_db() as db_conn:
                c = db_conn.cursor()
                for key, since in periods.items():
                    c.execute("SELECT SUM(bytes_sent), SUM(bytes_recv) FROM usage_history "
                              "WHERE timestamp >= ?", (since,))
                    row = c.fetchone()
                    result[key] = {"sent": row[0] or 0, "recv": row[1] or 0}
        except Exception as e:
            print(f"Error getting period totals: {e}")
            result = {k: {"sent": 0, "recv": 0} for k in periods}
        return result

    def get_usage_history(self, days=30):
        """Returns per-day sent/recv totals for the last N days (local dates)."""
        try:
            days = max(1, min(int(days), USAGE_HISTORY_MAX_DAYS))
        except (ValueError, TypeError):
            days = 30
        history = {}
        today = datetime.now().date()
        # Anchor 'since' to 00:00:00 local time of the oldest day in the range
        oldest_date = today - timedelta(days=days - 1)
        since = datetime(oldest_date.year, oldest_date.month, oldest_date.day).timestamp()
        try:
            with get_db() as db_conn:
                c = db_conn.cursor()
                c.execute('''SELECT date(timestamp, 'unixepoch', 'localtime') AS d,
                                    SUM(bytes_sent), SUM(bytes_recv)
                             FROM usage_history WHERE timestamp >= ?
                             GROUP BY d''', (since,))
                for row in c.fetchall():
                    if row[0]:
                        history[row[0]] = {"sent": row[1] or 0, "recv": row[2] or 0}
        except Exception as e:
            print(f"Error getting usage history: {e}")

        result = []
        for offset in range(days - 1, -1, -1):
            day = today - timedelta(days=offset)
            key = day.strftime('%Y-%m-%d')
            totals = history.get(key, {"sent": 0, "recv": 0})
            result.append({"date": key, "sent": totals["sent"], "recv": totals["recv"]})
        return result

    def export_usage_csv(self):
        """Exports the full usage log to a user-selected CSV file."""
        default_name = f"flowguard_usage_{datetime.now():%Y%m%d}.csv"
        save_path = None
        try:
            if self._window:
                result = self._window.create_file_dialog(
                    webview.SAVE_DIALOG, save_filename=default_name)
                if not result:
                    return {"success": False, "canceled": True}
                if isinstance(result, (list, tuple)):
                    save_path = result[0] if len(result) > 0 else None
                    if not save_path:
                        return {"success": False, "canceled": True}
                else:
                    save_path = result
            else:
                downloads = os.path.join(os.path.expanduser('~'), 'Downloads')
                save_path = os.path.join(downloads if os.path.isdir(downloads) else get_app_dir(),
                                         default_name)
        except Exception as e:
            return {"success": False, "error": f"Could not open save dialog: {e}"}

        if not save_path:
            return {"success": False, "error": "No save location selected."}
        if not str(save_path).lower().endswith('.csv'):
            save_path += '.csv'

        try:
            with get_db() as db_conn:
                c = db_conn.cursor()
                c.execute("SELECT timestamp, bytes_sent, bytes_recv FROM usage_history ORDER BY timestamp ASC")
                with open(save_path, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow(["timestamp_iso", "bytes_sent", "bytes_recv"])
                    count = 0
                    for ts, sent, recv in c:
                        try:
                            iso_time = datetime.fromtimestamp(ts).isoformat() if ts is not None else ""
                        except (ValueError, OSError, OverflowError):
                            iso_time = str(ts)
                        writer.writerow([iso_time, sent, recv])
                        count += 1
            return {"success": True, "path": save_path, "rows": count}
        except PermissionError:
            return {"success": False, "error": "Cannot write to the selected location."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_network_devices(self):
        """Scans ARP table and IPv6 neighbor cache to find local network devices (deduplicated)."""
        devices_by_key = {}
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)

        # 1. IPv4 ARP scan
        arp_bin = _get_system_tool('arp')
        try:
            result = subprocess.run([arp_bin, '-a'], capture_output=True, text=True,
                                    errors='ignore', timeout=10, creationflags=creationflags)
            for line in result.stdout.splitlines():
                match = re.search(r'^\s*([0-9\.]+)\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2})\s+(\w+)', line, re.IGNORECASE)
                if match:
                    ip, mac, type_raw = match.groups()
                    mac_norm = mac.lower().replace(':', '-')
                    excluded = (mac_norm == 'ff-ff-ff-ff-ff-ff'
                                or mac_norm.startswith('01-00-5e')
                                or mac_norm == '00-00-00-00-00-00')
                    if excluded:
                        continue

                    # Normalize type strings (e.g. German "dynamisch" -> "Dynamic")
                    t_lower = type_raw.lower()
                    if t_lower.startswith('dyn'):
                        dev_type = "Dynamic"
                    elif t_lower.startswith('stat'):
                        dev_type = "Static"
                    else:
                        dev_type = type_raw.capitalize()

                    key = (ip, mac_norm)
                    if key not in devices_by_key:
                        devices_by_key[key] = {
                            "ip": ip,
                            "mac": mac_norm,
                            "type": dev_type
                        }
        except subprocess.TimeoutExpired:
            print("ARP scan timed out")
        except Exception as e:
            print(f"ARP scan error: {e}")

        # 2. IPv6 Neighbor scan via netsh
        netsh_bin = _get_system_tool('netsh')
        try:
            result_v6 = subprocess.run([netsh_bin, 'interface', 'ipv6', 'show', 'neighbors'],
                                       capture_output=True, text=True, errors='ignore',
                                       timeout=10, creationflags=creationflags)
            for line in result_v6.stdout.splitlines():
                match = re.search(r'^\s*([0-9a-f:%]+)\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2})\s+(.+)$', line, re.IGNORECASE)
                if match:
                    ip, mac, state_raw = match.groups()
                    state = state_raw.strip()
                    ip_lower = ip.lower()
                    ip_base = ip_lower.split('%')[0]
                    if ip_base == '::1' or ip_base.startswith('ff'):
                        continue
                    mac_norm = mac.lower().replace(':', '-')
                    if (mac_norm.startswith('33-33')
                            or mac_norm == '00-00-00-00-00-00'
                            or mac_norm == 'ff-ff-ff-ff-ff-ff'):
                        continue
                    state_lower = state.lower()
                    if any(u in state_lower for u in ('unreach', 'nicht erreichbar', 'inaccessible', 'no accesible', 'incomplet')):
                        continue

                    key = (ip_lower, mac_norm)
                    if key not in devices_by_key:
                        devices_by_key[key] = {
                            "ip": ip,
                            "mac": mac_norm,
                            "type": f"IPv6 ({state.title()})"
                        }
        except subprocess.TimeoutExpired:
            print("IPv6 neighbor scan timed out")
        except Exception as e:
            print(f"IPv6 neighbor scan error: {e}")

        return list(devices_by_key.values())

    def scan_temp_files(self, force=True):
        """Scans known junk locations and returns category totals.

        Results are cached for ``self._scan_ttl`` seconds: ``force=False``
        reuses the cached scan (used by cleaners to avoid a second full-disk
        walk), while the default ``force=True`` performs a fresh scan.
        Paths returned to the frontend are for display/size only — cleaning
        never trusts paths from JS, only this server-side resolution.
        """
        now_mono = time.monotonic()
        with self._scan_lock:
            scan_ver = getattr(self, '_scan_version', 0)
            cached = self._scan_cache
            if not force and cached and (now_mono - cached[0]) < self._scan_ttl:
                return [dict(cat, paths=list(cat["paths"])) for cat in cached[1]]
        categories = self._run_temp_scan()
        with self._scan_lock:
            if getattr(self, '_scan_version', 0) == scan_ver:
                self._scan_cache = (now_mono, categories)
        return [dict(cat, paths=list(cat["paths"])) for cat in categories]

    def _run_temp_scan(self):
        categories = []
        deadline = time.monotonic() + SCAN_DEADLINE_SECONDS

        def add_category(cat_id, name, paths, checked=True):
            total_size = 0
            file_count = 0
            truncated_any = False
            resolved_paths = []
            for p in paths:
                expanded = os.path.expandvars(p)
                if os.path.exists(expanded):
                    sz, cnt, trunc = get_dir_stats(expanded, deadline=deadline)
                    total_size += sz
                    file_count += cnt
                    truncated_any = truncated_any or trunc
                    resolved_paths.append(expanded)

            if file_count > 0 or total_size > 0:
                categories.append({
                    "id": cat_id,
                    "name": name,
                    "size_bytes": total_size,
                    "file_count": file_count,
                    "checked": checked,
                    "paths": resolved_paths,
                    "truncated": truncated_any
                })

        add_category("user_temp", "User Temporary Files", [r"%TEMP%"])

        # Windows Update / delivery + crash dumps / logs (high-value junk)
        sysroot = os.environ.get('SystemRoot', r'C:\Windows')
        add_category("win_update_cache", "Windows Update Cache", [
            os.path.join(sysroot, 'SoftwareDistribution', 'Download'),
            os.path.join(sysroot, 'SoftwareDistribution', 'DeliveryOptimization'),
        ])
        add_category("win_logs_dumps", "Windows Logs & Crash Dumps", [
            os.path.join(sysroot, 'Logs'),
            os.path.join(sysroot, 'LiveKernelReports'),
            os.path.join(sysroot, 'Minidump'),
            os.path.expandvars(r"%LOCALAPPDATA%\CrashDumps"),
        ])
        # DirectX shader cache + thumbnail cache (safe to rebuild)
        add_category("dx_thumb_cache", "DirectX & Thumbnail Cache", [
            os.path.expandvars(r"%LOCALAPPDATA%\D3DSCache"),
            os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer"),
        ])

        system_temp = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Temp')
        add_category("system_temp", "System Temporary Files", [system_temp])

        # Chrome: scan all profiles (Default + Profile N + Guest)
        chrome_paths = []
        try:
            chrome_base = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data")
            if os.path.isdir(chrome_base):
                for entry in os.listdir(chrome_base):
                    candidate_base = os.path.join(chrome_base, entry)
                    if not os.path.isdir(candidate_base):
                        continue
                    # Common profile dirs: Default, Profile *, Guest Profile
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in (r"Cache", r"Code Cache"):
                            candidate = os.path.join(candidate_base, sub)
                            if os.path.isdir(candidate):
                                chrome_paths.append(candidate)
                    # Also support single-cache fallback
                if not chrome_paths:
                    chrome_paths = [
                        r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache",
                        r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Code Cache"
                    ]
            else:
                chrome_paths = [
                    r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache",
                    r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Code Cache"
                ]
        except OSError:
            pass
        add_category("chrome_cache", "Google Chrome Cache", chrome_paths)

        # Edge: same multi-profile
        edge_paths = []
        try:
            edge_base = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\User Data")
            if os.path.isdir(edge_base):
                for entry in os.listdir(edge_base):
                    candidate_base = os.path.join(edge_base, entry)
                    if not os.path.isdir(candidate_base):
                        continue
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in (r"Cache", r"Code Cache"):
                            candidate = os.path.join(candidate_base, sub)
                            if os.path.isdir(candidate):
                                edge_paths.append(candidate)
                if not edge_paths:
                    edge_paths = [
                        r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Cache",
                        r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Code Cache"
                    ]
            else:
                edge_paths = [
                    r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Cache",
                    r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Code Cache"
                ]
        except OSError:
            pass
        add_category("edge_cache", "Microsoft Edge Cache", edge_paths)

        firefox_paths = []
        try:
            profiles_root = os.path.expandvars(r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles")
            if os.path.isdir(profiles_root):
                for entry in os.listdir(profiles_root):
                    profile = os.path.join(profiles_root, entry)
                    if not os.path.isdir(profile):
                        continue
                    for cache_sub in ('cache2', 'startupCache', 'shader-cache', 'thumbnails'):
                        candidate = os.path.join(profile, cache_sub)
                        if os.path.isdir(candidate):
                            firefox_paths.append(candidate)
        except OSError:
            pass
        add_category("firefox_cache", "Mozilla Firefox Cache", firefox_paths)

        prefetch_path = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Prefetch')
        add_category("prefetch", "Windows Prefetch Cache", [prefetch_path])

        add_category("recent_files", "Recent Files History", [r"%APPDATA%\Microsoft\Windows\Recent"])

        # Brave + Opera + Vivaldi caches (same Chromium layout as Chrome/Edge)
        extra_chromium = []
        try:
            for base_env, label in (
                (r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data", "brave"),
                (r"%LOCALAPPDATA%\Opera Software\Opera Stable", "opera"),
                (r"%LOCALAPPDATA%\Vivaldi\User Data", "vivaldi"),
            ):
                base = os.path.expandvars(base_env)
                if not os.path.isdir(base):
                    continue
                if label == "opera":
                    for sub in ("Cache", "Code Cache", "GPUCache"):
                        cand = os.path.join(base, sub)
                        if os.path.isdir(cand):
                            extra_chromium.append(cand)
                    continue
                for entry in os.listdir(base):
                    profile = os.path.join(base, entry)
                    if not os.path.isdir(profile):
                        continue
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in ("Cache", "Code Cache", "GPUCache"):
                            cand = os.path.join(profile, sub)
                            if os.path.isdir(cand):
                                extra_chromium.append(cand)
        except OSError:
            pass
        add_category("chromium_cache", "Other Chromium Caches (Brave/Opera/Vivaldi)", extra_chromium, checked=False)

        rb_size, rb_count = get_recycle_bin_info()
        if rb_count > 0 or rb_size > 0:
            categories.append({
                "id": "recycle_bin",
                "name": "Recycle Bin",
                "size_bytes": rb_size,
                "file_count": rb_count,
                "checked": False,
                "paths": [],
                "truncated": False
            })

        return categories

    def clean_temp_files(self, category_ids):
        freed_bytes = 0
        deleted_files = 0
        errors = []

        # Normalize the selection: a single id is accepted as a convenience, and
        # any non-iterable is rejected here instead of raising TypeError through
        # the JS bridge. (A bare string used to be iterated character-by-character,
        # so every id missed and the call reported success while deleting nothing.)
        if category_ids is None:
            category_ids = []
        elif isinstance(category_ids, str):
            category_ids = [category_ids]
        try:
            category_ids = list(category_ids)
        except TypeError:
            return {
                "success": False,
                "partial_success": False,
                "freed_bytes": 0,
                "deleted_files": 0,
                "errors": ["Invalid category selection."]
            }

        # Reuse the fresh cached scan from the UI when available (force=False);
        # cleaning only ever uses these server-side resolved paths, never
        # anything supplied by the caller.
        categories = self.scan_temp_files(force=False)
        cat_map = {c["id"]: c for c in categories}

        for cat_id in category_ids:
            if cat_id not in cat_map:
                continue
            cat = cat_map[cat_id]
            if cat_id == "recycle_bin":
                before_size, before_count = get_recycle_bin_info()
                if before_size == 0 and before_count == 0:
                    continue
                success = empty_recycle_bin()
                if success:
                    after_size, after_count = get_recycle_bin_info()
                    freed_bytes += max(0, before_size - after_size)
                    deleted_files += max(0, before_count - after_count)
                else:
                    errors.append("Failed to empty Recycle Bin.")
            else:
                for path in cat["paths"]:
                    sz, cnt, errs = clean_dir(path)
                    freed_bytes += sz
                    deleted_files += cnt
                    errors.extend(errs)

        # The paths came from our own fresh scan moments ago; invalidate the
        # cache so the next scan reflects what was just deleted.
        with self._scan_lock:
            self._scan_version = getattr(self, '_scan_version', 0) + 1
            self._scan_cache = None

        return {
            "success": len(errors) == 0,
            "partial_success": deleted_files > 0 and bool(errors),
            "freed_bytes": freed_bytes,
            "deleted_files": deleted_files,
            "errors": errors[:20]
        }

    def get_running_processes(self):
        procs = []
        system_pids = {0, 4, os.getpid()}
        try:
            iterator = psutil.process_iter(['pid', 'name', 'memory_info', 'exe'])
        except Exception as e:
            print(f"Error listing processes: {e}")
            return []
        for p in iterator:
            try:
                info = p.info
                pid = info['pid']
                if pid in system_pids:
                    continue
                mem_bytes = info['memory_info'].rss if info['memory_info'] else 0
                mem_mb = round(mem_bytes / (1024 * 1024), 2)
                exe_path = info['exe'] or ""
                name = info['name'] or ""
                is_sys = self._is_system_process(name, exe_path) or pid < 5
                procs.append({
                    "pid": pid,
                    "name": name,
                    "memory_mb": mem_mb,
                    "path": exe_path,
                    "is_system": is_sys
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        procs.sort(key=lambda x: x['memory_mb'], reverse=True)
        return procs

    def open_file_location(self, path):
        if not path or not os.path.exists(path):
            return {"success": False, "error": "Invalid path or file does not exist."}
        try:
            norm = os.path.normpath(path)
            if os.path.isdir(norm):
                # os.startfile is the proper shell API for folders — no
                # argument parsing ambiguity (commas, quotes, trailing dots).
                os.startfile(norm)
            else:
                # Keep explorer's /select for files; the whole argument is one
                # argv element (no shell), so embedded commas/quotes are safe.
                creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
                explorer_bin = _get_system_tool('explorer')
                subprocess.Popen([explorer_bin, '/select,' + norm],
                                 creationflags=creationflags)
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def speed_test(self):
        """Measures download speed by pulling test data from public endpoints (max ~20s total deadline)."""
        # Non-blocking acquire: concurrent JS calls must not start overlapping tests.
        if not self._speed_test_lock.acquire(blocking=False):
            return {"success": False, "error": "A speed test is already running."}
        try:
            return self._run_speed_test()
        finally:
            self._speed_test_lock.release()

    def _run_speed_test(self):
        endpoints = [
            "https://speed.cloudflare.com/__down?bytes=50000000",
            "https://proof.ovh.net/files/10Mb.dat",
        ]
        MIN_TEST_BYTES = 1024 * 1024  # 1 MB minimum data required for reliable throughput
        MAX_SAMPLE_SECONDS = 8.0      # Maximum download duration per endpoint
        OVERALL_DEADLINE_SECONDS = 20.0

        overall_start = time.perf_counter()
        last_err = "No test server reachable."

        for url in endpoints:
            remaining_time = OVERALL_DEADLINE_SECONDS - (time.perf_counter() - overall_start)
            if remaining_time <= 2.0:
                break
            connect_timeout = min(5.0, remaining_time)
            total = 0
            start = None
            try:
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'FlowGuard/1.0',
                    'Cache-Control': 'no-cache'
                })
                with urllib.request.urlopen(req, timeout=connect_timeout) as resp:
                    start = time.perf_counter()
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        elapsed = time.perf_counter() - start
                        if (elapsed >= MAX_SAMPLE_SECONDS
                                or (time.perf_counter() - overall_start)
                                >= OVERALL_DEADLINE_SECONDS):
                            break

                if start is not None:
                    elapsed = max(time.perf_counter() - start, 0.001)
                    if total >= MIN_TEST_BYTES:
                        return {
                            "success": True,
                            "mbps": round((total * 8) / elapsed / 1e6, 2),
                            "mb": round(total / 1048576, 2),
                            "seconds": round(elapsed, 2)
                        }
                    else:
                        last_err = f"Insufficient data sample ({round(total / 1024, 1)} KB in {round(elapsed, 1)}s)"
            except Exception as e:
                last_err = str(e)
                continue
        return {"success": False, "error": f"Speed test failed: {last_err}"}

    def ping_host(self, host, count=4):
        """Pings a host and returns latency statistics (locale-independent)."""
        host = str(host or "").strip()
        # A leading '-' would be parsed as a ping.exe/powershell option rather
        # than a host (e.g. '-t' pings forever until the subprocess times out).
        if host.startswith('-') or len(host) > 253 or not re.match(r'^[\w\.\-:]+$', host):
            return {"success": False, "error": "Invalid hostname or IP address."}
        try:
            count = max(1, min(int(count), 10))
        except (ValueError, TypeError):
            count = 4

        result = self._ping_via_powershell(host, count)
        if result is not None:
            return result
        return self._ping_via_ping_exe(host, count)

    def _ping_via_powershell(self, host, count):
        """Uses structured PowerShell output so results are OS-language independent."""
        script = (
            "$r = Test-Connection -ComputerName '{host}' -Count {count} -ErrorAction SilentlyContinue "
            "| Measure-Object -Property ResponseTime -Average -Minimum -Maximum; "
            "\"Count=$($r.Count);Avg=$($r.Average);Min=$($r.Minimum);Max=$($r.Maximum)\""
        ).format(host=host.replace("'", "''"), count=count)
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        ps_bin = _get_system_tool('powershell')
        try:
            res = subprocess.run(
                [ps_bin, '-NoProfile', '-NonInteractive', '-Command', script],
                capture_output=True, text=True, errors='ignore', timeout=45, creationflags=creationflags)
            m = re.search(r'Count=(\d+);Avg=([\d\.,]+)?;Min=([\d\.,]+)?;Max=([\d\.,]+)?',
                          res.stdout or "")
            if not m or not m.group(1) or int(m.group(1)) == 0:
                return None
            received = int(m.group(1))
            # float conversion supporting both '.' and ',' decimal separators
            try:
                avg = float(m.group(2).replace(',', '.')) if m.group(2) else 0.0
                mn = float(m.group(3).replace(',', '.')) if m.group(3) else avg
                mx = float(m.group(4).replace(',', '.')) if m.group(4) else avg
            except ValueError:
                return None
            return {
                "success": True,
                "host": host,
                "sent": count,
                "received": received,
                "loss_pct": max(0, min(100, round(100 * (count - received) / count))),
                "min_ms": round(mn, 1),
                "avg_ms": round(avg, 1),
                "max_ms": round(mx, 1)
            }
        except (subprocess.TimeoutExpired, ValueError, OSError):
            return None
        except Exception:
            return None

    def _ping_via_ping_exe(self, host, count):
        """Fallback parser for the classic ping.exe output."""
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        ping_bin = _get_system_tool('ping')
        try:
            res = subprocess.run([ping_bin, '-n', str(count), '-w', '2000', host],
                                 capture_output=True, text=True,
                                 errors='ignore', timeout=30, creationflags=creationflags)
            out = res.stdout or ""
            # Match only individual reply lines; require keyword boundary to
            # avoid matching summary lines (Minimum/Maximum/Average)
            times = []
            for m in re.finditer(r'\b(?:time|zeit|temps|tiempo|durata)\s*[=<]\s*(\d+)\s*ms', out, re.IGNORECASE):
                match_str = m.group(0).lower()
                if '<' in match_str:
                    times.append(0.5)
                else:
                    try:
                        times.append(float(m.group(1)))
                    except (ValueError, IndexError):
                        continue
            received = len(times)
            # Clamp: duplicate replies could otherwise push this negative.
            loss = max(0, min(100, round(100 * (count - received) / count)))
            if received > 0:
                return {
                    "success": True,
                    "host": host,
                    "sent": count,
                    "received": received,
                    "loss_pct": loss,
                    "min_ms": round(min(times), 1),
                    "avg_ms": round(sum(times) / received, 1),
                    "max_ms": round(max(times), 1)
                }
            fail_line = ""
            for line in out.splitlines():
                line = line.strip()
                if line and ('timed out' in line.lower() or 'could not find host' in line.lower()
                             or 'unreachable' in line.lower() or 'failure' in line.lower()):
                    fail_line = line
                    break
            return {"success": False, "error": fail_line or f"No reply from {host}."}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Ping timed out."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    _RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

    @staticmethod
    def _startup_command():
        if getattr(sys, 'frozen', False):
            return subprocess.list2cmdline([sys.executable])
        return subprocess.list2cmdline([sys.executable, os.path.abspath(__file__)])

    def is_startup_enabled(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._RUN_KEY) as key:
                value, _ = winreg.QueryValueEx(key, "FlowGuard")
                if not value:
                    return False
                expected = self._startup_command()
                # Normalize commands to verify value points to this installation
                val_norm = os.path.normcase(value.strip().strip('"'))
                exp_norm = os.path.normcase(expected.strip().strip('"'))
                return val_norm == exp_norm or value.strip() == expected.strip()
        except OSError:
            return False

    def set_startup(self, enabled):
        """Registers or removes FlowGuard in the current-user Run key."""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._RUN_KEY, 0,
                                winreg.KEY_SET_VALUE) as key:
                if enabled:
                    winreg.SetValueEx(key, "FlowGuard", 0, winreg.REG_SZ, self._startup_command())
                else:
                    try:
                        winreg.DeleteValue(key, "FlowGuard")
                    except FileNotFoundError:
                        pass
            return {"success": True, "enabled": bool(enabled)}
        except OSError as e:
            return {"success": False, "error": str(e)}


def handle_cli_args(argv=None):
    """Processes command line flags for FlowGuard without launching the GUI."""
    if argv is None:
        argv = sys.argv[1:]

    def _attach_console():
        if sys.platform == "win32":
            try:
                ctypes.windll.kernel32.AttachConsole(-1)
            except Exception:
                pass
            if sys.stdout is None:
                try:
                    sys.stdout = open('CONOUT$', 'w', encoding='utf-8')
                except Exception:
                    pass
            if sys.stderr is None:
                try:
                    sys.stderr = open('CONOUT$', 'w', encoding='utf-8')
                except Exception:
                    pass

    if "--help" in argv or "-h" in argv:
        _attach_console()
        print("FlowGuard - Network Traffic Monitor & Firewall Guard")
        print("\nUsage:")
        print("  FlowGuard.exe [options]")
        print("  python app.py [options]\n")
        print("Options:")
        print("  --reset-lockdown    Emergency recovery: remove all FlowGuard lockdown firewall rules")
        print("  --help, -h          Show this help message and exit")
        sys.exit(0)

    if "--reset-lockdown" in argv:
        _attach_console()
        print("[FlowGuard] Emergency Lockdown Reset initiated...")
        api = Api(start_listener=False)
        if not api.is_admin():
            print("[ERROR] Administrator privileges are required to modify firewall rules.")
            print("[ERROR] Please re-run from an elevated (Administrator) Command Prompt or PowerShell.")
            sys.exit(1)
        res = api.toggle_lockdown(False)
        if res.get("success"):
            print("[SUCCESS] FlowGuard lockdown firewall rules (Inbound and Outbound) successfully removed.")
            sys.exit(0)
        else:
            err = res.get("error", "Unknown error")
            print(f"[ERROR] Failed to remove lockdown rules: {err}")
            sys.exit(1)


def start_app():
    api = Api()

    if getattr(sys, 'frozen', False):
        current_dir = sys._MEIPASS
    else:
        current_dir = os.path.dirname(os.path.abspath(__file__))

    html_file = os.path.join(current_dir, 'index.html')

    if not os.path.exists(html_file):
        try:
            # Frozen MEIPASS is read-only; don't try to write there
            if getattr(sys, 'frozen', False):
                print(f"index.html not found in bundle: {html_file}")
            else:
                with open(html_file, 'w', encoding='utf-8') as f:
                    f.write("<h1>Loading FlowGuard...</h1>")
        except OSError as e:
            print(f"Could not create placeholder html: {e}")

    window = webview.create_window(
        'FlowGuard',
        html_file,
        js_api=api,
        width=1100,
        height=750,
        resizable=True,
        min_size=(1020, 680)
    )
    api._set_window(window)

    # pywebview defaults to private_mode=True, which points WebView2 at a fresh
    # temp folder on every launch: cookies AND localStorage are discarded, so
    # every user preference (theme, refresh rate, notifications, data cap) and
    # the "welcome seen" flag were silently reset on each restart. Persist the
    # webview profile inside our own data dir instead.
    storage_dir = None
    try:
        candidate = os.path.join(get_data_dir(), 'webview')
        os.makedirs(candidate, exist_ok=True)
        storage_dir = candidate
    except OSError as e:
        # Fall back to pywebview's default persistent location (%APPDATA%\pywebview)
        print(f"Could not create webview storage dir ({e}); using pywebview default.")

    webview.start(debug=False, private_mode=False, storage_path=storage_dir)
    api.stop_firewall_listener()


if __name__ == '__main__':
    handle_cli_args()
    start_app()
