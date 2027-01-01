import csv
import ctypes
from contextlib import closing, contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import math
import os
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import urllib.error
import urllib.parse
import urllib.request
import weakref
from datetime import datetime, timedelta
from pathlib import Path

import psutil

try:
    from ctypes import wintypes
except (ImportError, ValueError):
    wintypes = SimpleNamespace(
        BOOL=ctypes.c_int,
        DWORD=ctypes.c_uint32,
        HANDLE=ctypes.c_void_p,
        HKEY=ctypes.c_void_p,
        HWND=ctypes.c_void_p,
        LONG=ctypes.c_long,
        LPCWSTR=ctypes.c_wchar_p,
        LPVOID=ctypes.c_void_p,
        UINT=ctypes.c_uint,
    )

try:
    import winreg
except ImportError:
    def _winreg_unavailable(*_args, **_kwargs):
        raise OSError("Windows Registry is unavailable on this platform.")

    winreg = SimpleNamespace(
        HKEY_LOCAL_MACHINE=0x80000002,
        HKEY_CURRENT_USER=0x80000001,
        KEY_SET_VALUE=0x0002,
        REG_SZ=1,
        OpenKey=_winreg_unavailable,
        CloseKey=_winreg_unavailable,
        EnumValue=_winreg_unavailable,
        QueryValueEx=_winreg_unavailable,
        SetValueEx=_winreg_unavailable,
        DeleteValue=_winreg_unavailable,
    )

try:
    import webview
except ImportError:
    def _webview_unavailable(*_args, **_kwargs):
        raise RuntimeError("pywebview is required to launch the FlowGuard desktop interface.")

    webview = SimpleNamespace(
        SAVE_DIALOG=20,
        FileDialog=SimpleNamespace(SAVE=20),
        settings={},
        create_window=_webview_unavailable,
        start=_webview_unavailable,
    )

try:
    import win32evtlog
    import win32event
    _HAS_WIN32EVTLOG = True
except ImportError:
    def _win32_unavailable(*_args, **_kwargs):
        raise OSError("pywin32 event log APIs are unavailable on this platform.")

    win32evtlog = SimpleNamespace(
        EvtSubscribe=_win32_unavailable,
        EvtSubscribeToFutureEvents=1,
        EvtNext=_win32_unavailable,
    )
    win32event = SimpleNamespace(
        CreateEvent=_win32_unavailable,
        WaitForMultipleObjects=_win32_unavailable,
        SetEvent=_win32_unavailable,
        WAIT_OBJECT_0=0,
        WAIT_FAILED=0xFFFFFFFF,
    )
    _HAS_WIN32EVTLOG = False

APP_VERSION = "1.1.0"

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


_KNOWN_SYSTEM_TOOLS = frozenset({
    'netsh', 'netsh.exe',
    'arp', 'arp.exe',
    'ping', 'ping.exe',
    'explorer', 'explorer.exe',
    'powershell', 'powershell.exe',
})


def _get_windows_dir() -> str:
    """Resolves Windows root via Win32 GetWindowsDirectoryW (ignores untrusted env overrides)."""
    if sys.platform == 'win32':
        try:
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.GetWindowsDirectoryW.argtypes = (ctypes.c_wchar_p, wintypes.UINT)
            k32.GetWindowsDirectoryW.restype = wintypes.UINT
            buf = ctypes.create_unicode_buffer(32768)
            length = k32.GetWindowsDirectoryW(buf, len(buf))
            if 0 < length < len(buf) and os.path.isabs(buf.value):
                return buf.value
        except Exception:
            pass
    sr = os.environ.get('SystemRoot', '')
    if sr and os.path.isabs(sr):
        return sr
    return r'C:\Windows'


def _get_system_dir() -> str:
    """Resolves System32 via Win32 GetSystemDirectoryW."""
    if sys.platform == 'win32':
        try:
            k32 = ctypes.WinDLL('kernel32', use_last_error=True)
            k32.GetSystemDirectoryW.argtypes = (ctypes.c_wchar_p, wintypes.UINT)
            k32.GetSystemDirectoryW.restype = wintypes.UINT
            buf = ctypes.create_unicode_buffer(32768)
            length = k32.GetSystemDirectoryW(buf, len(buf))
            if 0 < length < len(buf) and os.path.isabs(buf.value):
                return buf.value
        except Exception:
            pass
    return os.path.join(_get_windows_dir(), 'System32')


def _get_system_tool(tool_name: str) -> str:
    """Resolves standard Windows utilities directly from System32/Windows to prevent binary planting."""
    raw = (tool_name or '').strip()
    low = raw.lower()
    name_with_ext = raw if low.endswith('.exe') else f"{raw}.exe"
    win_dir = _get_windows_dir()
    sys_dir = _get_system_dir()

    # explorer.exe lives directly in Windows root, not System32
    if low in ('explorer', 'explorer.exe'):
        target = os.path.join(win_dir, name_with_ext)
        if os.path.isfile(target):
            return target
        raise FileNotFoundError(f"Required system tool not found: {target}")

    # powershell.exe lives in System32\WindowsPowerShell\v1.0\
    if low in ('powershell', 'powershell.exe'):
        ps_target = os.path.join(sys_dir, 'WindowsPowerShell', 'v1.0', name_with_ext)
        if os.path.isfile(ps_target):
            return ps_target
        raise FileNotFoundError(f"Required system tool not found: {ps_target}")

    target = os.path.join(sys_dir, name_with_ext)
    if os.path.isfile(target):
        return target
    if low in _KNOWN_SYSTEM_TOOLS:
        raise FileNotFoundError(f"Required system tool not found: {target}")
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
        # Atomic exclusive probe with random suffix prevents symlink pre-creation and launch races.
        probe = os.path.join(base, f'.write_test_{os.getpid()}_{secrets.token_hex(6)}')
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, b'ok')
        finally:
            os.close(fd)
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

    tmp_target = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=get_data_dir(),
            prefix='.flowguard_migrate_',
            suffix='.tmp',
            delete=False,
        ) as tf:
            tmp_target = tf.name
        # A file copy misses committed transactions still in the WAL.
        source_uri = Path(legacy).absolute().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(source_uri, uri=True)) as source, \
                closing(sqlite3.connect(tmp_target)) as destination:
            source.execute("PRAGMA trusted_schema = OFF")
            destination.execute("PRAGMA trusted_schema = OFF")
            unsafe_objs = source.execute(
                "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'view')"
            ).fetchall()
            if unsafe_objs:
                raise sqlite3.DatabaseError(
                    f"Refusing legacy database containing {unsafe_objs[0][0]} '{unsafe_objs[0][1]}'."
                )
            source.backup(destination)
            row = destination.execute("PRAGMA integrity_check").fetchone()
            if not row or row[0] != "ok":
                raise sqlite3.DatabaseError(f"Integrity check failed: {row}")
        # Never overwrite a database created concurrently during backup (POSIX os.rename overwrites).
        if os.path.exists(current):
            raise FileExistsError(f"Target database already exists: {current}")
        os.rename(tmp_target, current)
        tmp_target = None
        print(f"Migrated database from {legacy} to {current}")
        try:
            os.rename(legacy, legacy + '.migrated')
            for sidecar in ('-wal', '-shm'):
                sidecar_path = legacy + sidecar
                if os.path.exists(sidecar_path):
                    try:
                        os.remove(sidecar_path)
                    except OSError:
                        pass
        except OSError:
            pass
    except Exception as e:
        print(f"Database migration failed: {e}")
        if tmp_target:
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
        try:
            conn.rollback()
        except Exception:
            pass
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


_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


class _FILE_ATTRIBUTE_TAG_INFO(ctypes.Structure):
    _fields_ = [
        ('FileAttributes', wintypes.DWORD),
        ('ReparseTag', wintypes.DWORD),
    ]


def _win32_is_reparse_or_fail(path: str) -> bool:
    """Opens a path without following reparse points and inspects FileAttributeTagInfo.
    Fails closed (returns True) if the handle or attribute query fails."""
    if sys.platform != 'win32':
        return False
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateFileW.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        )
        k32.CreateFileW.restype = wintypes.HANDLE
        k32.GetFileInformationByHandleEx.argtypes = (
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        )
        k32.GetFileInformationByHandleEx.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL

        invalid_handle = wintypes.HANDLE(-1).value
        flags = 0x02000000 | 0x00200000  # FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        handle = k32.CreateFileW(path, 0x0080, 0x0007, None, 3, flags, None)
        if not handle or handle == invalid_handle:
            return True
        try:
            info = _FILE_ATTRIBUTE_TAG_INFO()
            ok = k32.GetFileInformationByHandleEx(handle, 9, ctypes.byref(info), ctypes.sizeof(info))
            if not ok:
                return True
            return bool(info.FileAttributes & _FILE_ATTRIBUTE_REPARSE_POINT) or info.ReparseTag != 0
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return True


def _is_link_or_junction(path):
    """Detects symbolic links, directory junctions, and reparse points (fails closed)."""
    if not path or not isinstance(path, str):
        return True
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return True
        attrs = getattr(st, 'st_file_attributes', 0)
        tag = getattr(st, 'st_reparse_tag', 0)
        if (attrs & _FILE_ATTRIBUTE_REPARSE_POINT) or tag != 0:
            return True
        if sys.platform == 'win32':
            return _win32_is_reparse_or_fail(path)
        return False
    except (OSError, ValueError):
        return True


def _has_linked_path_component(path):
    if not path or not isinstance(path, str):
        return True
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
    if path and isinstance(path, str) and not path.startswith(('\\\\', '//')) \
            and os.path.exists(path) and not _has_linked_path_component(path):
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
    win_dir = _get_windows_dir()
    paths = {
        os.getcwd(),
        win_dir,
        os.path.join(win_dir, 'System32'),
        os.path.join(win_dir, 'SysWOW64'),
        os.path.join(win_dir, 'WinSxS'),
        os.path.expanduser('~'),
        get_app_dir(),
        get_data_dir(),
    }
    sysroot_env = os.environ.get('SystemRoot', '')
    if sysroot_env and os.path.isabs(sysroot_env):
        paths.add(sysroot_env)
        paths.add(os.path.join(sysroot_env, 'System32'))
    for env_key, fallback in (
        ('ProgramFiles', r'C:\Program Files'),
        ('ProgramFiles(x86)', r'C:\Program Files (x86)'),
        ('ProgramW6432', r'C:\Program Files'),
        ('ProgramData', r'C:\ProgramData'),
    ):
        val = os.environ.get(env_key, '') or fallback
        if val and os.path.isabs(val):
            paths.add(val)
        paths.add(fallback)
    return paths


def _get_protected_subtree_roots():
    """Sensitive root directories whose entire subtrees must never be cleaned."""
    win_dir = _get_windows_dir()
    roots = {
        os.path.join(win_dir, 'System32'),
        os.path.join(win_dir, 'SysWOW64'),
        os.path.join(win_dir, 'WinSxS'),
        get_app_dir(),
        get_data_dir(),
    }
    sysroot_env = os.environ.get('SystemRoot', '')
    if sysroot_env and os.path.isabs(sysroot_env):
        roots.add(os.path.join(sysroot_env, 'System32'))
        roots.add(os.path.join(sysroot_env, 'SysWOW64'))
        roots.add(os.path.join(sysroot_env, 'WinSxS'))
    for env_key, fallback in (
        ('ProgramFiles', r'C:\Program Files'),
        ('ProgramFiles(x86)', r'C:\Program Files (x86)'),
        ('ProgramW6432', r'C:\Program Files'),
        ('ProgramData', r'C:\ProgramData'),
    ):
        val = os.environ.get(env_key, '') or fallback
        if val and os.path.isabs(val):
            roots.add(val)
        roots.add(fallback)
    return roots


def _norm_case_clean(p: str) -> str:
    return os.path.normcase(os.path.normpath(os.path.abspath(p))).rstrip('\\/')


def _get_long_path(path: str) -> str:
    """Expands Windows 8.3 short path components without resolving junctions or symlinks.
    Falls back fail-closed to the original path on error or non-Windows platforms."""
    if not path or not isinstance(path, str) or sys.platform != 'win32':
        return path
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.GetLongPathNameW.argtypes = (wintypes.LPCWSTR, ctypes.c_wchar_p, wintypes.DWORD)
        k32.GetLongPathNameW.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        length = k32.GetLongPathNameW(path, buf, len(buf))
        if 0 < length < len(buf) and buf.value:
            return buf.value
    except Exception:
        pass
    return path


def clean_dir(path):
    """Deletes file contents of a temp directory, refusing dangerous targets."""
    deleted_size = 0
    deleted_count = 0
    errors = []

    if not path or not isinstance(path, str) or not path.strip():
        return 0, 0, [f"Refused to clean protected path: {path}"]

    raw_str = path.strip()
    if raw_str.startswith(('\\\\', '//')):
        return 0, 0, [f"Refused to clean UNC or device path: {path}"]
    if not os.path.isabs(raw_str):
        return 0, 0, [f"Refused to clean relative path: {path}"]

    norm_raw = _norm_case_clean(raw_str)
    long_raw = _norm_case_clean(_get_long_path(raw_str))
    canon = _norm_case_clean(os.path.realpath(raw_str))
    if not norm_raw or not canon or canon.startswith(('\\\\', '//')):
        return 0, 0, [f"Refused to clean protected path: {path}"]

    protected = {_norm_case_clean(p) for p in _get_protected_paths() if p}
    protected.update({_norm_case_clean(os.path.realpath(p)) for p in _get_protected_paths() if p})
    subtree_roots = {_norm_case_clean(p) for p in _get_protected_subtree_roots() if p}
    subtree_roots.update({_norm_case_clean(os.path.realpath(p)) for p in _get_protected_subtree_roots() if p})

    cwd = _norm_case_clean(_get_long_path(os.getcwd()))
    home = _norm_case_clean(_get_long_path(os.path.expanduser('~')))

    for candidate in (norm_raw, long_raw, canon):
        if not candidate or candidate in protected or candidate == cwd:
            return 0, 0, [f"Refused to clean protected path: {path}"]
        if len(candidate) <= 3 or candidate.endswith(':\\') or re.match(r'^[a-z]:\\?$', candidate):
            return 0, 0, [f"Refused to clean protected path: {path}"]
        drive = os.path.splitdrive(candidate)[0]
        if drive and (candidate == drive or candidate == drive + '\\'):
            return 0, 0, [f"Refused to clean drive root: {path}"]
        for _prot in protected:
            if candidate == _prot or _prot.startswith(candidate + os.sep):
                return 0, 0, [f"Refused to clean protected path: {path}"]
        for _sub in subtree_roots:
            if candidate == _sub or (_sub and candidate.startswith(_sub + os.sep)):
                return 0, 0, [f"Refused to clean protected path: {path}"]
        if cwd != home and not home.startswith(cwd + os.sep):
            if candidate.startswith(cwd + os.sep):
                return 0, 0, [f"Refused to clean protected path: {path}"]

    if not os.path.exists(raw_str):
        if os.path.lexists(raw_str):
            return 0, 0, [f"Refused to clean linked path: {path}"]
        return 0, 0, [f"Refused to clean non-existent path: {path}"]

    if _has_linked_path_component(raw_str):
        return 0, 0, [f"Refused to clean linked path: {path}"]

    # Re-resolve realpath after existence check; compare against long-form path (expands 8.3 without following links)
    long_live = _norm_case_clean(_get_long_path(raw_str))
    canon_live = _norm_case_clean(os.path.realpath(raw_str))
    if canon_live != canon or canon_live != long_live or canon_live in protected:
        return 0, 0, [f"Refused to clean linked path: {path}"]

    visited_dirs = []
    for root, dirs, files in os.walk(canon, topdown=True, followlinks=False,
                                     onerror=lambda error: errors.append(str(error))):
        try:
            root_real = _norm_case_clean(os.path.realpath(root))
            if os.path.commonpath([root_real, canon]) != canon:
                errors.append(f"Refused escaped directory traversal: {root}")
                dirs[:] = []
                break
        except (OSError, ValueError):
            dirs[:] = []
            break

        # Prune and remove confirmed links/junctions so os.walk never recurses into them
        junctions = []
        non_junctions = []
        for d in dirs:
            dp = os.path.join(root, d)
            if _is_link_or_junction(dp):
                junctions.append(dp)
            else:
                non_junctions.append(d)
        dirs[:] = non_junctions
        for jp in junctions:
            try:
                jst = os.lstat(jp)
                is_actual_link = (
                    stat.S_ISLNK(jst.st_mode)
                    or bool(getattr(jst, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                    or getattr(jst, 'st_reparse_tag', 0) != 0
                )
            except OSError as e:
                errors.append(f"Failed to stat directory {jp}: {e}")
                continue
            if not is_actual_link:
                continue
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
                except OSError as e:
                    errors.append(f"Failed to stat file {fp}: {e}")
                    continue
                is_link = (
                    stat.S_ISLNK(st.st_mode)
                    or bool(getattr(st, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                    or getattr(st, 'st_reparse_tag', 0) != 0
                    or _is_link_or_junction(fp)
                )
                sz = 0 if is_link else st.st_size
                try:
                    if is_link or os.path.islink(fp):
                        os.unlink(fp)
                    else:
                        os.remove(fp)
                except PermissionError:
                    if is_link or os.path.islink(fp) or getattr(st, 'st_nlink', 1) > 1:
                        raise
                    os.chmod(fp, stat.S_IWRITE)
                    os.remove(fp)
                deleted_size += sz
                deleted_count += 1
            except Exception as e:
                errors.append(f"Failed to delete file {fp}: {e}")
        if _norm_case_clean(root) != canon:
            visited_dirs.append(root)

    # Remove subdirectories in post-order (deepest first)
    for d in reversed(visited_dirs):
        try:
            dst = os.lstat(d)
            d_is_link = (
                stat.S_ISLNK(dst.st_mode)
                or bool(getattr(dst, 'st_file_attributes', 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                or getattr(dst, 'st_reparse_tag', 0) != 0
            )
            if d_is_link or os.path.islink(d):
                os.unlink(d)
            else:
                os.rmdir(d)
        except Exception:
            pass
    return deleted_size, deleted_count, errors


class _SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ('cbSize', ctypes.c_ulong),
        ('i64Size', ctypes.c_int64),
        ('i64NumItems', ctypes.c_int64),
    ]


def _get_shell32_recycle_dll():
    shell32 = ctypes.WinDLL('shell32', use_last_error=True)
    shell32.SHQueryRecycleBinW.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(_SHQUERYRBINFO))
    shell32.SHQueryRecycleBinW.restype = ctypes.c_long
    shell32.SHEmptyRecycleBinW.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.DWORD)
    shell32.SHEmptyRecycleBinW.restype = ctypes.c_long
    return shell32


def get_recycle_bin_info():
    if sys.platform != 'win32':
        return 0, 0
    try:
        shell32 = _get_shell32_recycle_dll()
        rbinfo = _SHQUERYRBINFO()
        rbinfo.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        res = shell32.SHQueryRecycleBinW(None, ctypes.byref(rbinfo))
        if res == 0:
            return rbinfo.i64Size, rbinfo.i64NumItems
    except Exception as e:
        print(f"Error querying Recycle Bin: {e}")
    return 0, 0


def empty_recycle_bin():
    if sys.platform != 'win32':
        return False
    try:
        shell32 = _get_shell32_recycle_dll()
        res = shell32.SHEmptyRecycleBinW(None, None, 7)
        return res == 0
    except Exception as e:
        print(f"Error emptying Recycle Bin: {e}")
        return False


_FIREWALL_EVENT_IDS = (
    2004, 2005, 2006, 2097, 2052, 2059, 2084, 2099, 2010, 2002, 2003, 2008, 2033, 2051
)
_FIREWALL_EVENT_QUERY = (
    "*[System[(" + " or ".join(f"EventID={eid}" for eid in _FIREWALL_EVENT_IDS) + ")]]"
)


class FirewallEventListener:
    """Monitors Windows Firewall changes (out-of-band rules added/modified/deleted) in real time.

    Subscribes to the Windows Advanced Firewall Event Log in
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'.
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

        # Windows synchronization objects (protected by self._lock)
        self._h_stop_evt = None
        self._h_firewall_evt = None
        self._kernel32_handles = None
        self._kernel32 = None

    def start(self):
        with self._lock:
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
            if self._stop_requested:
                return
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
            if self._stop_requested:
                return
            self._last_dispatch_time = time.time()
            cb = self._on_change
        if cb:
            try:
                cb()
            except Exception as e:
                print(f"Error in firewall change callback: {e}")

    def _run_eventlog(self):
        channel = 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'
        query = _FIREWALL_EVENT_QUERY
        sub = None
        h_stop_evt = None
        h_firewall_evt = None
        wait_timeout = getattr(win32event, 'WAIT_TIMEOUT', 258)
        wait_failed = getattr(win32event, 'WAIT_FAILED', 0xFFFFFFFF)
        try:
            h_stop_evt = win32event.CreateEvent(None, 0, 0, None)
            h_firewall_evt = win32event.CreateEvent(None, 0, 0, None)
            with self._lock:
                if self._stop_requested:
                    return
                self._h_stop_evt = h_stop_evt
                self._h_firewall_evt = h_firewall_evt
            sub = win32evtlog.EvtSubscribe(
                channel,
                win32evtlog.EvtSubscribeToFutureEvents,
                SignalEvent=h_firewall_evt,
                Query=query
            )
            with self._lock:
                self._mode = "eventlog"
                self._active = True

            while not self._stop_requested:
                res = win32event.WaitForMultipleObjects(
                    [h_stop_evt, h_firewall_evt], False, 1000
                )
                if self._stop_requested or res == win32event.WAIT_OBJECT_0:
                    break
                if res == win32event.WAIT_OBJECT_0 + 1:
                    while not self._stop_requested:
                        try:
                            events = win32evtlog.EvtNext(sub, 32, Timeout=0)
                        except Exception:
                            break
                        if not events:
                            break
                        for evt in events:
                            try:
                                evt.Close()
                            except Exception:
                                pass
                    self._dispatch_change()
                elif res == wait_timeout:
                    continue
                elif res == wait_failed:
                    print("Windows Event Log WaitForMultipleObjects failed; stopping listener.")
                    with self._lock:
                        self._mode = "disabled"
                    break
                else:
                    break
        finally:
            try:
                if sub is not None:
                    sub.Close()
            except Exception:
                pass
            with self._lock:
                self._h_firewall_evt = None
                self._h_stop_evt = None
                self._active = False
            try:
                if h_firewall_evt:
                    h_firewall_evt.Close()
            except Exception:
                pass
            try:
                if h_stop_evt:
                    h_stop_evt.Close()
            except Exception:
                pass

    def _run_registry(self):
        key_path = r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            h_key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
        except OSError:
            with self._lock:
                self._mode = "disabled"
                self._active = False
            return

        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
        advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
        h_stop = h_event = None
        REG_NOTIFY_CHANGE = 1 | 4  # REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET
        wait_timeout = 258
        wait_failed = 0xFFFFFFFF
        try:
            kernel32.CreateEventW.argtypes = (
                wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR
            )
            kernel32.CreateEventW.restype = wintypes.HANDLE
            kernel32.SetEvent.argtypes = (wintypes.HANDLE,)
            kernel32.SetEvent.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.WaitForMultipleObjects.argtypes = (
                wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD
            )
            kernel32.WaitForMultipleObjects.restype = wintypes.DWORD
            advapi32.RegNotifyChangeKeyValue.argtypes = (
                wintypes.HKEY, wintypes.BOOL, wintypes.DWORD, wintypes.HANDLE, wintypes.BOOL
            )
            advapi32.RegNotifyChangeKeyValue.restype = wintypes.LONG
            h_stop = kernel32.CreateEventW(None, False, False, None)
            h_event = kernel32.CreateEventW(None, False, False, None)
            if not h_stop or not h_event:
                raise OSError("Could not create firewall notification events.")
            handles = (wintypes.HANDLE * 2)(h_stop, h_event)
            with self._lock:
                if self._stop_requested:
                    return
                self._kernel32_handles = (h_stop, h_event)
                self._kernel32 = kernel32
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
                if res == wait_failed:
                    print("Registry firewall listener WaitForMultipleObjects failed; stopping.")
                    with self._lock:
                        self._mode = "disabled"
                    break
                if self._stop_requested or res != 1:
                    break
                self._dispatch_change()
        finally:
            with self._lock:
                self._kernel32_handles = None
                self._kernel32 = None
                self._active = False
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

    def stop(self, timeout=2.0):
        with self._lock:
            self._stop_requested = True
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
            if self._kernel32_handles and self._kernel32:
                try:
                    self._kernel32.SetEvent(self._kernel32_handles[0])
                except Exception:
                    pass
            thread = self._thread
        if thread and thread.is_alive():
            thread.join(timeout=timeout)

    def get_status(self):
        with self._lock:
            return {
                "active": self._active,
                "mode": self._mode,
                "events_received": self.events_received,
                "last_event_time": self.last_event_time
            }


_BLOCK_RULE_NAME_RE = re.compile(
    r'FlowGuard_Block_[A-Za-z0-9_.\- ]+(?:\[[0-9a-fA-F]{8,16}\])?',
    re.IGNORECASE,
)

_KERNEL_SYSTEM_NAMES = frozenset({
    'system', 'idle', 'registry', 'memory compression', 'secure system',
})

_PROTECTED_SECURITY_NAMES = frozenset({
    'msmpeng.exe', 'nissrv.exe', 'securityhealthservice.exe',
})

_WINDOWS_SYSTEM_BIN_NAMES = frozenset({
    'smss.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe',
    'lsass.exe', 'svchost.exe', 'fontdrvhost.exe', 'dwm.exe', 'spoolsv.exe',
    'explorer.exe', 'ctfmon.exe', 'taskhostw.exe', 'sihost.exe',
    'smartscreen.exe', 'runtimebroker.exe', 'searchindexer.exe',
    'conhost.exe', 'shellexperiencehost.exe',
})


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
        self._ui_notify_lock = threading.Lock()
        self._ui_notify_pending = False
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

    def _run_ui_firewall_notify(self, js_call):
        lock = getattr(self, '_ui_notify_lock', None)
        if lock is None:
            lock = threading.Lock()
            self._ui_notify_lock = lock
        if not lock.acquire(blocking=False):
            self._ui_notify_pending = True
            return
        try:
            while True:
                self._ui_notify_pending = False
                win = self._window
                if not win:
                    break
                try:
                    win.run_js(js_call)
                except Exception:
                    pass
                if not self._ui_notify_pending:
                    break
        finally:
            lock.release()

    def _on_firewall_rule_change(self):
        """Invoked when an external or internal firewall rule change is detected."""
        self._invalidate_firewall_cache()
        win = self._window
        if not win:
            return
        js_call = (
            "if (window.FlowGuard && window.FlowGuard.onFirewallChanged) { "
            "    window.FlowGuard.onFirewallChanged(); "
            "}"
        )
        try:
            window_cls = getattr(webview, 'Window', None)
            if isinstance(window_cls, type) and isinstance(win, window_cls):
                # Run off the EventLog/Registry pump thread so WebView stalls cannot block pumping.
                threading.Thread(
                    target=self._run_ui_firewall_notify,
                    args=(js_call,),
                    daemon=True,
                ).start()
            else:
                win.evaluate_js(js_call)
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

    def is_admin(self=None):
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
                            proc_cls = getattr(psutil, 'Process', None)
                            is_proc = isinstance(item, proc_cls) if isinstance(proc_cls, type) else False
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

    def _is_system_process(self, name, path, pid=None):
        """Checks if the process is a core system component or genuinely located in Windows."""
        if pid is not None and pid < 5:
            return True
        name_lower = (name or "").strip().lower()
        if name_lower in _KERNEL_SYSTEM_NAMES or name_lower in _PROTECTED_SECURITY_NAMES:
            return True
        path_lower = os.path.normcase(os.path.normpath(path)) if path else ""
        if path_lower:
            windir = os.path.normcase(os.path.normpath(_get_windows_dir()))
            try:
                if os.path.commonpath([path_lower, windir]) == windir:
                    return True
            except (ValueError, TypeError):
                pass
            # Non-kernel names outside Windows dir (e.g. %TEMP%\svchost.exe) are NOT protected.
            return False
        if name_lower in _WINDOWS_SYSTEM_BIN_NAMES and pid is not None and pid < 5:
            return True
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
                conn_counts = {}
                for conn_item in connections:
                    cid = getattr(conn_item, 'pid', None)
                    if cid and cid != 0 and cid != my_pid:
                        conn_counts[cid] = conn_counts.get(cid, 0) + 1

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
                        try:
                            create_time = round(float(p.create_time()), 3)
                        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError, TypeError, ValueError):
                            create_time = None
                        is_sys = self._is_system_process(name, exe_path, pid=pid)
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
                            "create_time": create_time,
                            "status": "Active",
                            "blocked": is_blocked,
                            "is_new": is_new,
                            "is_system": is_sys,
                            "io_bps": io_rate,
                            "net_bps": io_rate,
                            "connections": conn_counts.get(pid, 1)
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

    def kill_process(self, pid, expected_name=None, expected_create_time=None):
        """Terminates a process by PID. Protected system processes and identity mismatches are refused."""
        if isinstance(pid, bool):
            return {"success": False, "error": "Invalid PID."}
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return {"success": False, "error": "Invalid PID."}
        my_pid = os.getpid()
        if pid <= 0 or pid < 5 or pid == my_pid:
            return {"success": False, "error": "Refusing to kill FlowGuard or a critical system PID."}
        try:
            p = psutil.Process(pid)
            try:
                if p.ppid() == my_pid or any(parent.pid == my_pid for parent in p.parents()):
                    return {"success": False, "error": "Refusing to kill a FlowGuard child process."}
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                pass
            name = p.name()
            if expected_name is not None and str(expected_name).strip():
                if (name or "").lower() != str(expected_name).strip().lower():
                    return {"success": False, "error": "Process identity mismatch (PID may have been reused)."}
            if expected_create_time is not None and expected_create_time != "":
                if isinstance(expected_create_time, bool):
                    return {"success": False, "error": "Invalid process creation time."}
                try:
                    exp_ct = float(expected_create_time)
                    actual_ct = float(p.create_time())
                except (TypeError, ValueError):
                    return {"success": False, "error": "Invalid process creation time."}
                # Non-finite values (e.g. NaN) would otherwise make abs(...) > 1.0 False.
                if not math.isfinite(exp_ct) or not math.isfinite(actual_ct):
                    return {"success": False, "error": "Invalid process creation time."}
                if abs(actual_ct - exp_ct) > 1.0:
                    return {"success": False, "error": "Process creation time mismatch (PID may have been reused)."}
            try:
                exe_path = p.exe()
            except psutil.AccessDenied:
                return {"success": False, "error": "Access denied. Run FlowGuard as Administrator."}
            except (psutil.NoSuchProcess, OSError) as exc:
                if isinstance(exc, psutil.NoSuchProcess):
                    raise
                return {"success": False, "error": "Unable to verify target process executable."}
            if self._is_system_process(name, exe_path, pid=pid):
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
        if isinstance(pid, bool):
            return {"success": False, "error": "Invalid PID.", "connections": []}
        try:
            pid_int = int(pid)
            if pid_int < 0:
                return {"success": False, "error": "Invalid PID.", "connections": []}
            proc = psutil.Process(pid_int)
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
        now = time.monotonic()
        with _FIREWALL_CACHE_LOCK:
            current_version = _FIREWALL_CACHE.get("version", 0)
            cached_ts = _FIREWALL_CACHE["time"]
            if (not force and _FIREWALL_CACHE["value"] is not None
                    and 0.0 <= (now - cached_ts) < _FIREWALL_TTL):
                return list(_FIREWALL_CACHE["value"])
        rules = []
        read_failed = False
        key_path = r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                index = 0
                while True:
                    try:
                        val_name, value, _ = winreg.EnumValue(key, index)
                    except OSError as e:
                        winerr = getattr(e, 'winerror', None)
                        if winerr not in (None, 259):  # ERROR_NO_MORE_ITEMS
                            if force:
                                raise
                            read_failed = True
                        break
                    index += 1
                    if not isinstance(value, str):
                        continue
                    fields = {}
                    profiles = []
                    for part in value.split('|'):
                        if '=' in part:
                            k, v = part.split('=', 1)
                            if k == 'Profile':
                                if v.strip():
                                    profiles.append(v.strip().lower())
                            else:
                                fields[k] = v
                    name = fields.get('Name', '') or val_name
                    if not name.lower().startswith('flowguard_'):
                        continue
                    app_raw = os.path.expandvars(fields.get('App', ''))
                    app_norm = os.path.normpath(app_raw).lower() if app_raw else ""
                    rules.append({
                        "name": name,
                        "active": fields.get('Active', '').strip().upper() == 'TRUE',
                        "action": fields.get('Action', '').strip().lower(),
                        "dir": fields.get('Dir', '').strip().lower(),
                        "profile": ",".join(profiles),
                        "svc": fields.get('Svc', '').strip(),
                        "app_pkg_id": fields.get('AppPkgId', '').strip(),
                        "app_raw": app_raw,
                        "app": app_norm
                    })
        except OSError as e:
            if force:
                raise
            read_failed = True
            print(f"Error reading firewall rules from registry: {e}")
        if not read_failed:
            with _FIREWALL_CACHE_LOCK:
                if _FIREWALL_CACHE.get("version", 0) == current_version:
                    _FIREWALL_CACHE["value"] = rules
                    _FIREWALL_CACHE["time"] = time.monotonic()
        return list(rules)

    def _invalidate_firewall_cache(self):
        with _FIREWALL_CACHE_LOCK:
            _FIREWALL_CACHE["value"] = None
            _FIREWALL_CACHE["time"] = 0.0
            _FIREWALL_CACHE["version"] = _FIREWALL_CACHE.get("version", 0) + 1

    def get_firewall_health(self):
        """Inspects Windows Defender Firewall profile states, GPO overrides, and core services."""
        profiles = {}
        warnings = []
        gpo_blocks_local = False
        healthy = True
        profile_defs = (
            ('DomainProfile', 'Domain'),
            ('StandardProfile', 'Private'),
            ('PublicProfile', 'Public'),
        )
        for prof_key, label in profile_defs:
            local_enabled = None
            gpo_enabled = None
            allow_local = True
            local_path = (
                rf"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{prof_key}"
            )
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, local_path) as key:
                    val, _ = winreg.QueryValueEx(key, "EnableFirewall")
                    local_enabled = bool(val)
            except OSError:
                pass
            gpo_path = rf"SOFTWARE\Policies\Microsoft\WindowsFirewall\{prof_key}"
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, gpo_path) as gkey:
                    try:
                        g_en, _ = winreg.QueryValueEx(gkey, "EnableFirewall")
                        gpo_enabled = bool(g_en)
                    except OSError:
                        pass
                    try:
                        g_loc, _ = winreg.QueryValueEx(gkey, "AllowLocalFirewallRules")
                        if int(g_loc) == 0:
                            allow_local = False
                            gpo_blocks_local = True
                    except (OSError, ValueError, TypeError):
                        pass
            except OSError:
                pass

            effective_enabled = gpo_enabled if gpo_enabled is not None else local_enabled
            profiles[prof_key] = {
                "enabled": effective_enabled,
                "local_enabled": local_enabled,
                "gpo_enabled": gpo_enabled,
                "allow_local_rules": allow_local,
            }
            if gpo_enabled is False:
                healthy = False
                warnings.append(f"Windows Defender Firewall {label} profile is disabled by Group Policy.")
            elif effective_enabled is False:
                healthy = False
                warnings.append(f"Windows Defender Firewall {label} profile is disabled.")
            if not allow_local:
                healthy = False
                warnings.append(
                    f"Group Policy blocks local firewall rules on the {label} profile (AllowLocalFirewallRules=0)."
                )

        services = {}
        if sys.platform == 'win32':
            for svc_name in ('MpsSvc', 'BFE'):
                try:
                    svc = psutil.win_service_get(svc_name)
                    status = svc.status()
                    services[svc_name] = status
                    if status != 'running':
                        healthy = False
                        warnings.append(
                            f"Required service '{svc_name}' is {status}; firewall rules are not enforced."
                        )
                except psutil.NoSuchProcess:
                    services[svc_name] = 'missing'
                    healthy = False
                    warnings.append(f"Required firewall service '{svc_name}' was not found.")
                except Exception:
                    services[svc_name] = 'unknown'

        return {
            "healthy": healthy,
            "profiles": profiles,
            "gpo_blocks_local": gpo_blocks_local,
            "services": services,
            "warnings": warnings,
        }

    @staticmethod
    def _sanitize_rule_name(name):
        # Allow only safe chars for netsh rule name; hash prevents collisions
        safe = re.sub(r'[^\w\-. ]', '_', name or 'unknown')
        return safe.strip()[:64] or 'unknown'

    @staticmethod
    def _rule_name_digest(norm_path):
        """16-hex-char SHA-256 suffix for rule names to prevent path hash collisions."""
        data = str(norm_path or '').encode('utf-8')
        return hashlib.sha256(data).hexdigest()[:16]

    @staticmethod
    def _legacy_md5_digest(norm_path):
        """Legacy 8-hex-char MD5 suffix preserved only for matching/removing pre-upgrade rules."""
        data = str(norm_path or '').encode('utf-8')
        try:
            return hashlib.md5(data, usedforsecurity=False).hexdigest()[:8]
        except TypeError:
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
        return re.sub(r'\[[0-9a-fA-F]{8,16}\]$', '', app)

    @staticmethod
    def _is_valid_block_rule_name(rule_name):
        if not rule_name or not isinstance(rule_name, str) or len(rule_name) > 128:
            return False
        if not _BLOCK_RULE_NAME_RE.fullmatch(rule_name):
            return False
        stripped = Api._strip_rule_hash(rule_name).strip()
        return bool(stripped)

    @classmethod
    def _find_block_rule(cls, rules, name, path):
        """Finds an active block rule covering the given app."""
        clean_path = "" if (not path or path == "N/A") else path
        wanted = cls._block_rule_name(name, clean_path)
        legacy = f"FlowGuard_Block_{cls._sanitize_rule_name(name)}"
        target = os.path.normpath(clean_path).lower() if clean_path else ""
        legacy_hashed = (
            f"{legacy}[{cls._legacy_md5_digest(target)}]" if target else None
        )
        fallback = None
        for rule in rules:
            if not rule.get("active", True):
                continue
            action = (rule.get("action") or "").lower()
            direction = (rule.get("dir") or "").lower()
            if action and action != "block":
                continue
            if direction and direction not in ("out", "in"):
                continue
            r_name = rule.get("name", "")
            r_lower = r_name.lower()
            if r_lower == wanted.lower():
                return rule
            r_app = (rule.get("app") or "").lower()
            if legacy_hashed and r_lower == legacy_hashed.lower():
                if not r_app or r_app == target:
                    fallback = fallback or rule
            # Legacy rule: only fallback if it truly covers this path
            if r_lower == legacy.lower():
                if not r_app:
                    if not target:
                        fallback = fallback or rule
                elif r_app == target:
                    fallback = fallback or rule
            # Path unknown (e.g. exe unreadable due to permissions): any hashed
            # rule for this app name covers it.
            elif not target and r_lower.startswith((legacy + "[").lower()):
                fallback = fallback or rule
        return fallback

    def _safe_load_rules(self, force=False):
        try:
            return self._load_flowguard_rules(force=force)
        except TypeError:
            return self._load_flowguard_rules()

    @staticmethod
    def _rule_covers_all_profiles(rule):
        profile_str = (rule.get("profile") or "").strip().lower()
        if not profile_str:
            return True
        profiles = {p.strip() for p in profile_str.split(',') if p.strip()}
        if not profiles or 'any' in profiles:
            return True
        return {'domain', 'private', 'public'}.issubset(profiles)

    def is_lockdown_active(self, force=False):
        """Checks if BOTH outbound and inbound global lockdown block rules are active."""
        out_active = False
        in_active = False
        for rule in self._safe_load_rules(force=force):
            if not rule.get("active", False):
                continue
            action = (rule.get("action") or "").lower()
            direction = (rule.get("dir") or "").lower()
            if action and action != "block":
                continue
            if rule.get("app") or rule.get("svc") or rule.get("app_pkg_id"):
                continue
            if not self._rule_covers_all_profiles(rule):
                continue
            r_name = (rule.get("name") or "").lower()
            if r_name == "flowguard_lockdown_out":
                if not direction or direction == "out":
                    out_active = True
            elif r_name == "flowguard_lockdown_in":
                if not direction or direction == "in":
                    in_active = True
        return out_active and in_active

    @staticmethod
    def _run_netsh(args):
        """Runs a netsh command, returning (ok, decoded_error)."""
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        try:
            netsh_bin = _get_system_tool('netsh')
            result = subprocess.run([netsh_bin] + args, capture_output=True, timeout=30, creationflags=creationflags)
        except subprocess.TimeoutExpired:
            return False, "Firewall command timed out."
        except OSError as e:
            return False, str(e)
        ok = result.returncode == 0
        err = ""
        if not ok:
            raw = result.stderr or result.stdout or b""
            fallback_enc = 'mbcs' if sys.platform == 'win32' else 'utf-8'
            try:
                err = raw.decode('utf-8').strip()
            except UnicodeDecodeError:
                err = raw.decode(fallback_enc, errors='replace').strip()
            if not err:
                err = f"netsh exited with code {result.returncode}"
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
        """Blocks or unblocks ALL network traffic across all profiles with verified atomicity."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}

        lockdown_names = {"flowguard_lockdown_out", "flowguard_lockdown_in"}
        try:
            if enabled:
                # Remove any stale duplicate lockdown rules before adding clean Out + In pairs.
                try:
                    existing_names = {(r.get("name") or "").lower() for r in self._safe_load_rules(force=False)}
                except OSError:
                    existing_names = set()
                for stale_name in ('FlowGuard_Lockdown_Out', 'FlowGuard_Lockdown_In'):
                    if stale_name.lower() in existing_names:
                        ok_del, err_del = self._delete_firewall_rule(stale_name)
                        if not ok_del:
                            return {
                                "success": False,
                                "error": f"Could not clean up stale lockdown rule '{stale_name}': {err_del}"
                            }

                # Add Outbound lockdown rule across all profiles
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                           'name=FlowGuard_Lockdown_Out', 'dir=out',
                                           'action=block', 'profile=any', 'enable=yes'])
                if not ok:
                    return {"success": False, "error": f"Failed to add outbound lockdown rule: {err}"}

                # Add Inbound lockdown rule across all profiles
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                           'name=FlowGuard_Lockdown_In', 'dir=in',
                                           'action=block', 'profile=any', 'enable=yes'])
                if not ok:
                    rolled_back, rollback_error = self._delete_firewall_rule('FlowGuard_Lockdown_Out')
                    self._invalidate_firewall_cache()
                    rollback_status = ("Outbound rollback command succeeded." if rolled_back
                                       else f"Could not roll back outbound rule: {rollback_error}")
                    err_txt = f"Failed to add inbound lockdown rule: {err}. {rollback_status}"
                    return {"success": False, "error": err_txt}

                self._invalidate_firewall_cache()
                if not self.is_lockdown_active(force=True):
                    rb_out_ok, rb_out_err = self._delete_firewall_rule('FlowGuard_Lockdown_Out')
                    rb_in_ok, rb_in_err = self._delete_firewall_rule('FlowGuard_Lockdown_In')
                    self._invalidate_firewall_cache()
                    rb_errs = []
                    if not rb_out_ok:
                        rb_errs.append(f"Out: {rb_out_err}")
                    if not rb_in_ok:
                        rb_errs.append(f"In: {rb_in_err}")
                    rb_msg = ("Both rules rolled back." if not rb_errs
                              else f"Rollback incomplete ({'; '.join(rb_errs)}).")
                    return {
                        "success": False,
                        "error": f"Lockdown rules were added but could not be verified. {rb_msg}"
                    }
                health = self.get_firewall_health()
                return {
                    "success": True,
                    "lockdown": True,
                    "warnings": health.get("warnings", []),
                }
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
        """Returns a deduplicated list of active FlowGuard block rules from the registry."""
        rules = []
        seen = set()
        for rule in self._load_flowguard_rules():
            r_name = rule.get("name", "")
            if not r_name.lower().startswith("flowguard_block_") or not rule.get("active", True):
                continue
            action = (rule.get("action") or "").lower()
            direction = (rule.get("dir") or "").lower()
            if action and action != "block":
                continue
            if direction and direction not in ("out", "in"):
                continue
            dedup_key = (r_name.lower(), (rule.get("app") or "").lower())
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            rules.append({
                "name": r_name,
                "app": self._strip_rule_hash(r_name),
                "path": rule.get("app_raw") or "N/A",
                "action": "Block"
            })
        return rules

    def toggle_firewall(self, name, path, block, rule_name=None):
        """Blocks or unblocks an application in Windows Firewall (outbound + inbound) with verification."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}
        name = str(name or "").strip()
        if rule_name and not self._is_valid_block_rule_name(rule_name):
            return {"success": False, "error": "Invalid FlowGuard application rule name."}
        if name.lower().startswith("flowguard_block_") \
                and not self._is_valid_block_rule_name(name):
            return {"success": False, "error": "Invalid FlowGuard application rule name."}
        if block and not name:
            return {"success": False, "error": "Application name is required."}

        try:
            clean_path = "" if (not path or path == "N/A") else str(path).strip()

            if not block:
                rules_to_delete = set()
                if rule_name:
                    rules_to_delete.add(rule_name)
                elif name.lower().startswith('flowguard_block_'):
                    rules_to_delete.add(name)
                elif clean_path:
                    if clean_path.startswith(('\\\\', '//')):
                        return {"success": False, "error": "Invalid application path."}
                    norm_target = os.path.normpath(clean_path).lower()
                    canon_target = os.path.normpath(os.path.realpath(clean_path)).lower()
                    targets = {norm_target, canon_target}
                    rules_to_delete.add(self._block_rule_name(name, clean_path))
                    if canon_target != norm_target:
                        rules_to_delete.add(self._block_rule_name(name, canon_target))
                    legacy_prefix = f"FlowGuard_Block_{self._sanitize_rule_name(name)}".lower()
                    legacy_hashed_targets = {
                        f"{legacy_prefix}[{self._legacy_md5_digest(t)}]"
                        for t in targets
                    }
                    for rule in self._safe_load_rules(force=True):
                        existing_name = rule.get("name", "")
                        existing_lower = existing_name.lower()
                        r_app = (rule.get("app") or "").lower()
                        if existing_lower == legacy_prefix and r_app in targets:
                            rules_to_delete.add(existing_name)
                        elif existing_lower in legacy_hashed_targets and (not r_app or r_app in targets):
                            rules_to_delete.add(existing_name)
                else:
                    # Without rule_name or path, refuse wildcard deletion of hashed rules across paths;
                    # only remove an explicit legacy rule with empty App if present.
                    legacy_prefix = f"FlowGuard_Block_{self._sanitize_rule_name(name)}".lower()
                    for rule in self._safe_load_rules(force=True):
                        existing_name = rule.get("name", "")
                        if existing_name.lower() == legacy_prefix and not (rule.get("app") or ""):
                            rules_to_delete.add(existing_name)
                    if not rules_to_delete:
                        return {
                            "success": False,
                            "error": "Application path or rule name required to remove firewall rule."
                        }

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
            if not clean_path or clean_path.startswith(('\\\\', '//')) or not os.path.isabs(clean_path):
                return {"success": False, "error": "Application path unavailable; cannot create rule."}
            canon = os.path.realpath(os.path.normpath(clean_path))
            if canon.startswith(('\\\\', '//')) or os.path.isdir(canon) or not os.path.isfile(canon):
                return {"success": False, "error": "Application path unavailable; cannot create rule."}
            if os.path.basename(canon).lower() == 'svchost.exe':
                return {
                    "success": False,
                    "error": (
                        "Cannot block svchost.exe (shared Windows service host); "
                        "blocking it disrupts system networking."
                    ),
                }

            r_name = rule_name or self._block_rule_name(name, canon)
            ok, err = self._delete_firewall_rule(r_name)
            if not ok:
                return {"success": False, "error": f"Could not replace firewall rule '{r_name}': {err}"}

            ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                       f'name={r_name}', 'dir=out', 'action=block',
                                       f'program={canon}', 'enable=yes'])
            if not ok:
                return {"success": False, "error": err}

            ok_in, err_in = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                             f'name={r_name}', 'dir=in', 'action=block',
                                             f'program={canon}', 'enable=yes'])
            if not ok_in:
                rb_ok, rb_err = self._delete_firewall_rule(r_name)
                self._invalidate_firewall_cache()
                rb_msg = ("Outbound rollback succeeded." if rb_ok
                          else f"Outbound rollback failed: {rb_err}")
                return {"success": False, "error": f"Failed to add inbound block rule: {err_in}. {rb_msg}"}

            self._invalidate_firewall_cache()
            rules = self._safe_load_rules(force=True)
            matching = [
                r for r in rules
                if r.get("name", "").lower() == r_name.lower()
                and r.get("active", True)
                and (not r.get("action") or r.get("action", "").lower() == "block")
            ]
            has_dirs = any(r.get("dir") for r in matching)
            verified = (
                ({"out", "in"}.issubset({(r.get("dir") or "").lower() for r in matching}))
                if has_dirs else bool(matching)
            )
            if not verified and not has_dirs and not rule_name:
                verified = self._find_block_rule(rules, name, canon) is not None
            if not verified:
                rb_ok, rb_err = self._delete_firewall_rule(r_name)
                self._invalidate_firewall_cache()
                suffix = "" if rb_ok else f" Rollback failed: {rb_err}"
                return {
                    "success": False,
                    "error": f"Firewall rule '{r_name}' was added but could not be verified.{suffix}",
                }
            return {"success": True, "blocked": True}
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Firewall command timed out."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def _maybe_maintain_db(self, now):
        """Prunes expired usage history and checkpoints WAL periodically."""
        if now - self._last_prune >= self._prune_interval:
            try:
                with get_db() as db_conn:
                    _prune_usage_history(db_conn)
                    _wal_checkpoint(db_conn)
                    db_conn.commit()
                self._last_prune = now
            except Exception as e:
                print(f"Error pruning and checkpointing database: {e}")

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
                self._maybe_maintain_db(now)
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
                self._maybe_maintain_db(now)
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
            self._maybe_maintain_db(now)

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

    def get_app_info(self):
        """Returns runtime version and local storage details for the Settings About panel."""
        return {
            "version": APP_VERSION,
            "data_dir": get_data_dir(),
            "db_path": _db_path(),
            "memory_fallback": bool(_DB_MEMORY_FALLBACK),
            "platform": sys.platform,
        }

    _ALLOWED_PREF_KEYS = frozenset({
        'notifications', 'lightMode', 'largeText',
        'refreshRateMs', 'dataCapGB', 'welcomeVersion',
    })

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
                    k_str = str(key)
                    if k_str in self._ALLOWED_PREF_KEYS:
                        result[k_str] = str(value or "")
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

    @staticmethod
    def _sanitize_csv_cell(value):
        if value is None:
            return ""
        if isinstance(value, (int, float)):
            return value
        text = str(value)
        if text.startswith(('=', '+', '-', '@', '\t', '\r')):
            return "'" + text
        return text

    def export_usage_csv(self):
        """Exports the full usage log to a user-selected CSV file."""
        default_name = f"flowguard_usage_{datetime.now():%Y%m%d}.csv"
        save_path = None
        try:
            if self._window:
                dialog_type = (
                    webview.FileDialog.SAVE
                    if hasattr(webview, 'FileDialog') else webview.SAVE_DIALOG
                )
                result = self._window.create_file_dialog(
                    dialog_type,
                    save_filename=default_name,
                    file_types=('CSV files (*.csv)',),
                )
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

        if not save_path or not isinstance(save_path, str):
            return {"success": False, "error": "No save location selected."}
        save_path = save_path.strip()
        if save_path.startswith(('\\\\', '//')):
            return {"success": False, "error": "Refusing UNC or device export path."}
        if not save_path.lower().endswith('.csv'):
            save_path += '.csv'
        if os.path.lexists(save_path) and _is_link_or_junction(save_path):
            return {"success": False, "error": "Refusing to overwrite linked file."}
        parent_dir = os.path.dirname(os.path.abspath(save_path))
        if _has_linked_path_component(parent_dir):
            return {"success": False, "error": "Refusing export inside linked directory."}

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
                        except (ValueError, TypeError, OSError, OverflowError):
                            iso_time = str(ts)
                        writer.writerow([
                            self._sanitize_csv_cell(iso_time),
                            self._sanitize_csv_cell(sent),
                            self._sanitize_csv_cell(recv),
                        ])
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
        try:
            arp_bin = _get_system_tool('arp')
            result = subprocess.run([arp_bin, '-a'], capture_output=True, text=True,
                                    errors='ignore', timeout=10, creationflags=creationflags)
            for line in result.stdout.splitlines():
                match = re.search(r'^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:]'
                                  r'[0-9a-f]{2})\s+(\w+)', line, re.IGNORECASE)
                if match:
                    ip, mac, type_raw = match.groups()
                    try:
                        ipaddress.IPv4Address(ip)
                    except ValueError:
                        continue
                    mac_norm = mac.lower().replace(':', '-')
                    excluded = (mac_norm == 'ff-ff-ff-ff-ff-ff'
                                or mac_norm.startswith('01-00-5e')
                                or mac_norm == '00-00-00-00-00-00')
                    if excluded:
                        continue

                    # Normalize localized type strings (e.g. "dynamisch", "dinamico", "estatico")
                    t_lower = type_raw.lower()
                    if t_lower.startswith(('dyn', 'din')):
                        dev_type = "Dynamic"
                    elif t_lower.startswith(('stat', 'est')):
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
        try:
            netsh_bin = _get_system_tool('netsh')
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
                    try:
                        ipaddress.IPv6Address(ip_base)
                    except ValueError:
                        continue
                    if ip_base == '::1' or ip_base.startswith('ff'):
                        continue
                    mac_norm = mac.lower().replace(':', '-')
                    if (mac_norm.startswith('33-33')
                            or mac_norm == '00-00-00-00-00-00'
                            or mac_norm == 'ff-ff-ff-ff-ff-ff'):
                        continue
                    state_lower = state.lower()
                    unreachable_terms = (
                        'unreach', 'nicht erreichbar', 'inaccessible', 'no accesible', 'incomplet'
                    )
                    if any(u in state_lower for u in unreachable_terms):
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

    @staticmethod
    def _is_explorer_cache_file(filename):
        low = (filename or "").lower()
        return (low.startswith("thumbcache_") or low.startswith("iconcache_")) and low.endswith(".db")

    @classmethod
    def _get_explorer_cache_stats(cls, dir_path, deadline=None):
        """Counts only top-level thumbcache_*.db / iconcache_*.db files safely."""
        if not dir_path or dir_path.startswith(('\\\\', '//')) \
                or not os.path.isdir(dir_path) or _has_linked_path_component(dir_path):
            return 0, 0, False
        total_size = 0
        file_count = 0
        truncated = False
        try:
            with os.scandir(dir_path) as it:
                for entry in it:
                    if deadline is not None and time.monotonic() >= deadline:
                        truncated = True
                        break
                    if not cls._is_explorer_cache_file(entry.name):
                        continue
                    fp = entry.path
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode) or _is_link_or_junction(fp):
                        continue
                    total_size += st.st_size
                    file_count += 1
        except OSError:
            pass
        return total_size, file_count, truncated

    @classmethod
    def _clean_explorer_cache_dir(cls, dir_path):
        """Deletes only top-level thumbcache_*.db / iconcache_*.db files in Explorer cache dir."""
        if not dir_path or not isinstance(dir_path, str) or not dir_path.strip():
            return 0, 0, [f"Refused to clean protected path: {dir_path}"]
        raw_str = dir_path.strip()
        if raw_str.startswith(('\\\\', '//')) or not os.path.isabs(raw_str):
            return 0, 0, [f"Refused to clean invalid path: {dir_path}"]
        if not os.path.isdir(raw_str):
            return 0, 0, [f"Refused to clean non-existent path: {dir_path}"]
        if _has_linked_path_component(raw_str):
            return 0, 0, [f"Refused to clean linked path: {dir_path}"]
        long_live = _norm_case_clean(_get_long_path(raw_str))
        canon = _norm_case_clean(os.path.realpath(raw_str))
        if canon != long_live:
            return 0, 0, [f"Refused to clean linked path: {dir_path}"]

        deleted_size = 0
        deleted_count = 0
        errors = []
        try:
            with os.scandir(canon) as it:
                for entry in it:
                    if not cls._is_explorer_cache_file(entry.name):
                        continue
                    fp = entry.path
                    try:
                        st = os.lstat(fp)
                    except OSError as e:
                        errors.append(f"Failed to stat file {fp}: {e}")
                        continue
                    if not stat.S_ISREG(st.st_mode) or _is_link_or_junction(fp):
                        continue
                    sz = st.st_size
                    try:
                        try:
                            os.remove(fp)
                        except PermissionError:
                            if getattr(st, 'st_nlink', 1) > 1:
                                raise
                            os.chmod(fp, stat.S_IWRITE)
                            os.remove(fp)
                        deleted_size += sz
                        deleted_count += 1
                    except Exception as e:
                        errors.append(f"Failed to delete file {fp}: {e}")
        except OSError as e:
            errors.append(str(e))
        return deleted_size, deleted_count, errors

    def _run_temp_scan(self):
        categories = []
        deadline = time.monotonic() + SCAN_DEADLINE_SECONDS
        sysroot_env = os.environ.get('SystemRoot', '')
        sysroot = sysroot_env if (sysroot_env and os.path.isabs(sysroot_env)) else _get_windows_dir()
        explorer_cache_dir = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer")
        explorer_cache_norm = (
            _norm_case_clean(_get_long_path(explorer_cache_dir))
            if os.path.isabs(explorer_cache_dir) else ""
        )

        def add_category(cat_id, name, paths, checked=True):
            total_size = 0
            file_count = 0
            truncated_any = False
            resolved_paths = []
            for p in paths:
                expanded = os.path.expandvars(p)
                if not expanded or expanded.startswith(('\\\\', '//')):
                    continue
                if not os.path.exists(expanded) or _has_linked_path_component(expanded):
                    continue
                expanded_long = _norm_case_clean(_get_long_path(expanded))
                if explorer_cache_norm and expanded_long == explorer_cache_norm:
                    sz, cnt, trunc = self._get_explorer_cache_stats(expanded, deadline=deadline)
                    if cnt == 0 and sz == 0:
                        continue
                else:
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

        # Windows Update / delivery + crash dumps / logs (opt-in only)
        add_category("win_update_cache", "Windows Update Cache", [
            os.path.join(sysroot, 'SoftwareDistribution', 'Download'),
            os.path.join(sysroot, 'SoftwareDistribution', 'DeliveryOptimization'),
        ], checked=False)
        add_category("win_logs_dumps", "Windows Logs & Crash Dumps", [
            os.path.join(sysroot, 'Logs'),
            os.path.join(sysroot, 'LiveKernelReports'),
            os.path.join(sysroot, 'Minidump'),
            os.path.expandvars(r"%LOCALAPPDATA%\CrashDumps"),
        ], checked=False)
        # DirectX shader cache + Explorer thumbcache_*.db / iconcache_*.db (opt-in only)
        add_category("dx_thumb_cache", "DirectX & Thumbnail Cache", [
            os.path.expandvars(r"%LOCALAPPDATA%\D3DSCache"),
            explorer_cache_dir,
        ], checked=False)

        system_temp = os.path.join(sysroot, 'Temp')
        add_category("system_temp", "System Temporary Files", [system_temp])

        # Chrome: scan all profiles (Default + Profile N + Guest)
        chrome_paths = []
        try:
            chrome_base = os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\User Data")
            if os.path.isdir(chrome_base) and not _has_linked_path_component(chrome_base):
                for entry in os.listdir(chrome_base):
                    candidate_base = os.path.join(chrome_base, entry)
                    if not os.path.isdir(candidate_base) or _is_link_or_junction(candidate_base):
                        continue
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in (r"Cache", r"Code Cache"):
                            candidate = os.path.join(candidate_base, sub)
                            if os.path.isdir(candidate) and not _is_link_or_junction(candidate):
                                chrome_paths.append(candidate)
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
            if os.path.isdir(edge_base) and not _has_linked_path_component(edge_base):
                for entry in os.listdir(edge_base):
                    candidate_base = os.path.join(edge_base, entry)
                    if not os.path.isdir(candidate_base) or _is_link_or_junction(candidate_base):
                        continue
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in (r"Cache", r"Code Cache"):
                            candidate = os.path.join(candidate_base, sub)
                            if os.path.isdir(candidate) and not _is_link_or_junction(candidate):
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
            if os.path.isdir(profiles_root) and not _has_linked_path_component(profiles_root):
                for entry in os.listdir(profiles_root):
                    profile = os.path.join(profiles_root, entry)
                    if not os.path.isdir(profile) or _is_link_or_junction(profile):
                        continue
                    for cache_sub in ('cache2', 'startupCache', 'shader-cache', 'thumbnails'):
                        candidate = os.path.join(profile, cache_sub)
                        if os.path.isdir(candidate) and not _is_link_or_junction(candidate):
                            firefox_paths.append(candidate)
        except OSError:
            pass
        add_category("firefox_cache", "Mozilla Firefox Cache", firefox_paths)

        prefetch_path = os.path.join(sysroot, 'Prefetch')
        add_category("prefetch", "Windows Prefetch Cache", [prefetch_path], checked=False)

        add_category("recent_files", "Recent Files History", [r"%APPDATA%\Microsoft\Windows\Recent"], checked=False)

        # Brave + Opera + Vivaldi caches (same Chromium layout as Chrome/Edge)
        extra_chromium = []
        try:
            for base_env, label in (
                (r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data", "brave"),
                (r"%LOCALAPPDATA%\Opera Software\Opera Stable", "opera"),
                (r"%LOCALAPPDATA%\Vivaldi\User Data", "vivaldi"),
            ):
                base = os.path.expandvars(base_env)
                if not os.path.isdir(base) or _has_linked_path_component(base):
                    continue
                if label == "opera":
                    for sub in ("Cache", "Code Cache", "GPUCache"):
                        cand = os.path.join(base, sub)
                        if os.path.isdir(cand) and not _is_link_or_junction(cand):
                            extra_chromium.append(cand)
                    continue
                for entry in os.listdir(base):
                    profile = os.path.join(base, entry)
                    if not os.path.isdir(profile) or _is_link_or_junction(profile):
                        continue
                    if entry == "Default" or entry.startswith("Profile ") or entry == "Guest Profile":
                        for sub in ("Cache", "Code Cache", "GPUCache"):
                            cand = os.path.join(profile, sub)
                            if os.path.isdir(cand) and not _is_link_or_junction(cand):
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

        explorer_cache_dir = os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer")
        explorer_cache_norm = (
            _norm_case_clean(_get_long_path(explorer_cache_dir))
            if os.path.isabs(explorer_cache_dir) else ""
        )

        try:
            # Reuse the fresh cached scan from the UI when available (force=False);
            # cleaning only ever uses these server-side resolved paths.
            categories = self.scan_temp_files(force=False)
            cat_map = {c["id"]: c for c in categories}

            seen_cats = set()
            for cat_id in category_ids:
                if not isinstance(cat_id, str) or cat_id in seen_cats or cat_id not in cat_map:
                    continue
                seen_cats.add(cat_id)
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
                        path_long = _norm_case_clean(_get_long_path(path))
                        if explorer_cache_norm and path_long == explorer_cache_norm:
                            sz, cnt, errs = self._clean_explorer_cache_dir(path)
                        else:
                            sz, cnt, errs = clean_dir(path)
                        freed_bytes += sz
                        deleted_files += cnt
                        errors.extend(errs)
        finally:
            # Always invalidate scan cache even if cleaning throws partway through.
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
            iterator = psutil.process_iter(['pid', 'name', 'memory_info', 'exe', 'create_time'])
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
                raw_ct = info.get('create_time')
                create_time = round(float(raw_ct), 3) if isinstance(raw_ct, (int, float)) else None
                is_sys = self._is_system_process(name, exe_path, pid=pid)
                procs.append({
                    "pid": pid,
                    "name": name,
                    "memory_mb": mem_mb,
                    "path": exe_path,
                    "create_time": create_time,
                    "is_system": is_sys
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
        procs.sort(key=lambda x: x['memory_mb'], reverse=True)
        return procs

    @staticmethod
    def _open_folder_select_win32(real_path: str) -> bool:
        """Selects a file in Explorer via SHOpenFolderAndSelectItems without CLI comma ambiguity."""
        if sys.platform != 'win32':
            return False
        ole32 = ctypes.WinDLL('ole32', use_last_error=True)
        shell32 = ctypes.WinDLL('shell32', use_last_error=True)
        ole32.CoInitializeEx.argtypes = (wintypes.LPVOID, wintypes.DWORD)
        ole32.CoInitializeEx.restype = ctypes.c_long
        ole32.CoUninitialize.argtypes = ()
        ole32.CoUninitialize.restype = None
        shell32.ILCreateFromPathW.argtypes = (wintypes.LPCWSTR,)
        shell32.ILCreateFromPathW.restype = ctypes.c_void_p
        shell32.ILFree.argtypes = (ctypes.c_void_p,)
        shell32.ILFree.restype = None
        shell32.SHOpenFolderAndSelectItems.argtypes = (
            ctypes.c_void_p, wintypes.UINT, ctypes.POINTER(ctypes.c_void_p), wintypes.DWORD,
        )
        shell32.SHOpenFolderAndSelectItems.restype = ctypes.c_long

        hr_init = ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
        should_uninit = hr_init >= 0
        try:
            pidl = shell32.ILCreateFromPathW(real_path)
            if not pidl:
                return False
            try:
                hr = shell32.SHOpenFolderAndSelectItems(pidl, 0, None, 0)
                return hr == 0
            finally:
                shell32.ILFree(pidl)
        finally:
            if should_uninit:
                ole32.CoUninitialize()

    def open_file_location(self, path):
        if not path or not isinstance(path, str):
            return {"success": False, "error": "Invalid path or file does not exist."}
        raw = path.strip()
        if not raw or raw.startswith(('\\\\', '//')) or not os.path.isabs(raw):
            return {"success": False, "error": "Invalid path; absolute local path required."}
        try:
            real_path = os.path.realpath(os.path.normpath(raw))
            if real_path.startswith(('\\\\', '//')) or not os.path.exists(real_path):
                return {"success": False, "error": "Invalid path or file does not exist."}
            creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
            explorer_bin = _get_system_tool('explorer')
            if os.path.isdir(real_path):
                subprocess.Popen([explorer_bin, real_path], creationflags=creationflags)
            else:
                if ',' in real_path:
                    if not self._open_folder_select_win32(real_path):
                        return {"success": False, "error": "Could not open file location."}
                else:
                    subprocess.Popen([explorer_bin, '/select,' + real_path],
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

    @staticmethod
    def _is_disallowed_ip(ip_str: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )

    @classmethod
    def _validate_https_public_url(cls, url: str, resolve_dns: bool = False):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() != 'https' or not parsed.hostname:
            raise urllib.error.URLError("Only HTTPS URLs are permitted for speed tests.")
        host = parsed.hostname
        try:
            ipaddress.ip_address(host)
            is_ip_literal = True
        except ValueError:
            is_ip_literal = False
        if is_ip_literal:
            if cls._is_disallowed_ip(host):
                raise urllib.error.URLError(f"Blocked private/local IP address: {host}")
        elif resolve_dns:
            try:
                infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise urllib.error.URLError(f"DNS lookup failed for {host}: {exc}") from exc
            if not infos:
                raise urllib.error.URLError(f"No addresses resolved for {host}")
            for info in infos:
                ip = info[4][0].split('%')[0]
                if cls._is_disallowed_ip(ip):
                    raise urllib.error.URLError(f"Blocked non-public address for {host}: {ip}")

    class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            resolved = urllib.parse.urljoin(req.full_url, newurl)
            Api._validate_https_public_url(resolved, resolve_dns=True)
            return super().redirect_request(req, fp, code, msg, headers, resolved)

    def _run_speed_test(self):
        endpoints = [
            "https://speed.cloudflare.com/__down?bytes=50000000",
            "https://proof.ovh.net/files/10Mb.dat",
        ]
        MIN_TEST_BYTES = 1024 * 1024  # 1 MB minimum data required for reliable throughput
        MAX_TEST_BYTES = 100 * 1024 * 1024  # 100 MB safety cap
        MAX_SAMPLE_SECONDS = 8.0      # Maximum download duration per endpoint
        OVERALL_DEADLINE_SECONDS = 20.0

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        opener = urllib.request.build_opener(
            self._SafeHttpsRedirectHandler(),
            urllib.request.HTTPSHandler(context=ssl_ctx),
        )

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
                self._validate_https_public_url(url, resolve_dns=False)
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'FlowGuard/1.0',
                    'Cache-Control': 'no-cache'
                })
                with opener.open(req, timeout=connect_timeout) as resp:
                    final_url = getattr(resp, 'url', None) or url
                    self._validate_https_public_url(final_url, resolve_dns=False)
                    raw_sock = getattr(getattr(getattr(resp, 'fp', None), 'raw', None), '_sock', None)
                    if raw_sock is not None and hasattr(raw_sock, 'getpeername'):
                        try:
                            peer_ip = raw_sock.getpeername()[0].split('%')[0]
                            if self._is_disallowed_ip(peer_ip):
                                raise urllib.error.URLError(f"Blocked non-public peer: {peer_ip}")
                        except OSError:
                            pass
                    start = time.perf_counter()
                    read_fn = getattr(resp, 'read1', resp.read)
                    while total < MAX_TEST_BYTES:
                        now_perf = time.perf_counter()
                        rem = min(
                            MAX_SAMPLE_SECONDS - (now_perf - start),
                            OVERALL_DEADLINE_SECONDS - (now_perf - overall_start),
                        )
                        if rem <= 0:
                            break
                        if raw_sock is not None and hasattr(raw_sock, 'settimeout'):
                            try:
                                raw_sock.settimeout(max(0.1, rem))
                            except OSError:
                                pass
                        chunk_size = min(65536, MAX_TEST_BYTES - total)
                        chunk = read_fn(chunk_size)
                        if not chunk:
                            break
                        total += len(chunk)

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
        raw_host = str(host or "")
        if any(ch in raw_host for ch in ("\r", "\n", "\x00")):
            return {"success": False, "error": "Invalid hostname or IP address."}
        host = raw_host.strip()
        # A leading '-' would be parsed as a ping.exe/powershell option rather
        # than a host (e.g. '-t' pings forever until the subprocess times out).
        if host.startswith('-') or len(host) > 253 or not re.match(r'^[A-Za-z0-9.\-:]+\Z', host, re.ASCII):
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
        try:
            ps_bin = _get_system_tool('powershell')
            res = subprocess.run(
                [ps_bin, '-NoProfile', '-NonInteractive', '-Command', script],
                capture_output=True, text=True, errors='ignore', timeout=45, creationflags=creationflags)
            m = re.search(r'Count=(\d+);Avg=([\d\.,]+)?;Min=([\d\.,]+)?;Max=([\d\.,]+)?',
                          res.stdout or "")
            if not m or not m.group(1):
                return None
            received = int(m.group(1))
            if received == 0:
                return {
                    "success": False,
                    "error": f"No reply from {host} (100% packet loss).",
                    "host": host,
                    "sent": count,
                    "received": 0,
                    "loss_pct": 100,
                }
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
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Ping timed out."}
        except (ValueError, OSError):
            return None
        except Exception:
            return None

    def _ping_via_ping_exe(self, host, count):
        """Fallback parser for the classic ping.exe output."""
        creationflags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)
        try:
            ping_bin = _get_system_tool('ping')
            res = subprocess.run([ping_bin, '-n', str(count), '-w', '2000', host],
                                 capture_output=True, text=True,
                                 errors='ignore', timeout=30, creationflags=creationflags)
            out = res.stdout or ""
            # Match only individual reply lines; require keyword boundary to
            # avoid matching summary lines (Minimum/Maximum/Average)
            times = []
            ping_pat = r'\b(?:time|zeit|temps|tiempo|tempo|durata|tijd|czas)\s*[=<]\s*(\d+(?:[.,]\d+)?)\s*ms'
            for m in re.finditer(ping_pat, out, re.IGNORECASE):
                match_str = m.group(0).lower()
                if '<' in match_str:
                    times.append(0.5)
                else:
                    try:
                        times.append(float(m.group(1).replace(',', '.')))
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
        exe = sys.executable
        if getattr(sys, 'frozen', False):
            return f'"{exe}"'
        return f'"{exe}" "{os.path.abspath(__file__)}"'

    @staticmethod
    def _normalize_startup_cmd(cmd):
        s = (cmd or "").strip()
        if not s:
            return ()
        tokens = []
        i = 0
        n = len(s)
        while i < n:
            while i < n and s[i].isspace():
                i += 1
            if i >= n:
                break
            if s[i] == '"':
                i += 1
                start = i
                while i < n and s[i] != '"':
                    i += 1
                tokens.append(os.path.normcase(os.path.normpath(s[start:i])))
                if i < n and s[i] == '"':
                    i += 1
            else:
                start = i
                while i < n and not s[i].isspace():
                    i += 1
                tokens.append(os.path.normcase(os.path.normpath(s[start:i])))
        return tuple(tokens)

    def is_startup_enabled(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._RUN_KEY) as key:
                value, _ = winreg.QueryValueEx(key, "FlowGuard")
                if not value:
                    return False
                expected = self._startup_command()
                val_tokens = self._normalize_startup_cmd(value)
                exp_tokens = self._normalize_startup_cmd(expected)
                return bool(val_tokens) and val_tokens == exp_tokens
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


_BRIDGE_TARGETS = weakref.WeakKeyDictionary()


class JsBridge:
    """Narrow JS-exposed API surface omitting internal, DB-checkpoint, and listener controls."""
    __slots__ = ('__weakref__',)

    def __init__(self, api):
        _BRIDGE_TARGETS[self] = api

    def is_admin(self):
        return _BRIDGE_TARGETS[self].is_admin()

    def get_processes(self):
        return _BRIDGE_TARGETS[self].get_processes()

    def kill_process(self, pid, expected_name=None, expected_create_time=None):
        return _BRIDGE_TARGETS[self].kill_process(pid, expected_name, expected_create_time)

    def get_process_connections(self, pid):
        return _BRIDGE_TARGETS[self].get_process_connections(pid)

    def is_lockdown_active(self, force=False):
        return _BRIDGE_TARGETS[self].is_lockdown_active(force=force)

    def toggle_lockdown(self, enabled):
        return _BRIDGE_TARGETS[self].toggle_lockdown(enabled)

    def get_firewall_rules(self):
        return _BRIDGE_TARGETS[self].get_firewall_rules()

    def get_firewall_health(self):
        return _BRIDGE_TARGETS[self].get_firewall_health()

    def toggle_firewall(self, name, path, block, rule_name=None):
        return _BRIDGE_TARGETS[self].toggle_firewall(name, path, block, rule_name=rule_name)

    def get_stats(self):
        return _BRIDGE_TARGETS[self].get_stats()

    def get_app_info(self):
        return _BRIDGE_TARGETS[self].get_app_info()

    def get_prefs(self):
        return _BRIDGE_TARGETS[self].get_prefs()

    def save_prefs(self, prefs):
        return _BRIDGE_TARGETS[self].save_prefs(prefs)

    def get_period_totals(self):
        return _BRIDGE_TARGETS[self].get_period_totals()

    def get_usage_history(self, days=30):
        return _BRIDGE_TARGETS[self].get_usage_history(days=days)

    def export_usage_csv(self):
        return _BRIDGE_TARGETS[self].export_usage_csv()

    def get_network_devices(self):
        return _BRIDGE_TARGETS[self].get_network_devices()

    def scan_temp_files(self, force=True):
        return _BRIDGE_TARGETS[self].scan_temp_files(force=force)

    def clean_temp_files(self, category_ids):
        return _BRIDGE_TARGETS[self].clean_temp_files(category_ids)

    def get_running_processes(self):
        return _BRIDGE_TARGETS[self].get_running_processes()

    def open_file_location(self, path):
        return _BRIDGE_TARGETS[self].open_file_location(path)

    def speed_test(self):
        return _BRIDGE_TARGETS[self].speed_test()

    def ping_host(self, host, count=4):
        return _BRIDGE_TARGETS[self].ping_host(host, count=count)

    def is_startup_enabled(self):
        return _BRIDGE_TARGETS[self].is_startup_enabled()

    def set_startup(self, enabled):
        return _BRIDGE_TARGETS[self].set_startup(enabled)


_UI_ALLOWED_ASSETS = {
    'index.html': 'text/html; charset=utf-8',
    'style.css': 'text/css; charset=utf-8',
    'script.js': 'application/javascript; charset=utf-8',
    'chart.umd.min.js': 'application/javascript; charset=utf-8',
    'icon.ico': 'image/x-icon',
}

_UI_CSP_HEADER = (
    "default-src 'none'; script-src 'self' 'unsafe-eval'; style-src 'self'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'none'; "
    "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


class _LocalUiHttpServer(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True


def _start_local_ui_server(asset_dir: str):
    """Starts an ephemeral, token-prefixed localhost asset server before window creation."""
    token = secrets.token_urlsafe(24)
    real_root = os.path.realpath(asset_dir)
    prefix = f"/{token}/"

    class _UiRequestHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            # Silence BaseHTTPRequestHandler stderr logging (sys.stderr is None in --noconsole).
            return

        def _handle_asset(self, send_body: bool):
            port = self.server.server_address[1]
            host = (self.headers.get('Host') or '').strip().lower()
            if host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                self.send_response(403)
                self.send_header('Content-Length', '0')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                return

            req_path = urllib.parse.urlsplit(self.path).path
            if not req_path.startswith(prefix):
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                return

            asset_name = req_path[len(prefix):]
            content_type = _UI_ALLOWED_ASSETS.get(asset_name)
            if not content_type:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                return

            asset_path = os.path.realpath(os.path.join(real_root, asset_name))
            try:
                in_root = os.path.commonpath([asset_path, real_root]) == real_root
            except ValueError:
                in_root = False
            if not in_root or not os.path.isfile(asset_path):
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                return

            try:
                with open(asset_path, 'rb') as f:
                    data = f.read()
            except OSError:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.end_headers()
                return

            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(data)))
            self.send_header('Content-Security-Policy', _UI_CSP_HEADER)
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Cache-Control', 'no-store')
            self.end_headers()
            if send_body:
                self.wfile.write(data)

        def do_GET(self):
            self._handle_asset(send_body=True)

        def do_HEAD(self):
            self._handle_asset(send_body=False)

    server = _LocalUiHttpServer(('127.0.0.1', 0), _UiRequestHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, name="LocalUiServer", daemon=True)
    thread.start()
    return server, thread, token, port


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
        if not Api.is_admin(None):
            print("[ERROR] Administrator privileges are required to modify firewall rules.")
            print("[ERROR] Please re-run from an elevated (Administrator) Command Prompt or PowerShell.")
            sys.exit(1)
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
    bridge = JsBridge(api)

    if getattr(sys, 'frozen', False):
        current_dir = sys._MEIPASS
    else:
        current_dir = os.path.dirname(os.path.abspath(__file__))

    webview.settings['ALLOW_FILE_URLS'] = False
    webview.settings['ALLOW_DOWNLOADS'] = False
    webview.settings['OPEN_EXTERNAL_LINKS_IN_BROWSER'] = True

    server, server_thread, token, port = _start_local_ui_server(current_dir)
    expected_prefix = f"http://127.0.0.1:{port}/{token}/"
    start_url = f"{expected_prefix}index.html"

    try:
        window = webview.create_window(
            'FlowGuard',
            start_url,
            js_api=bridge,
            width=1100,
            height=750,
            resizable=True,
            min_size=(1020, 680)
        )
        if window is not None:
            def _origin_guard(win=window):
                target = win or window
                gui = getattr(target, 'gui', None)
                uid = getattr(target, 'uid', None)
                current_url = None
                used_gui = False
                if gui is not None and hasattr(gui, 'get_current_url'):
                    try:
                        gui_url = gui.get_current_url(uid)
                        if gui_url is None or isinstance(gui_url, str):
                            current_url = gui_url
                            used_gui = True
                    except Exception:
                        pass
                if not used_gui:
                    current_url = getattr(target, 'real_url', None) or getattr(target, 'original_url', None)
                if not isinstance(current_url, str) or not current_url.startswith(expected_prefix):
                    target._js_api = None
                    if hasattr(target, '_functions') and isinstance(target._functions, dict):
                        target._functions.clear()

            window.events.before_load += _origin_guard
        api._set_window(window)

        storage_dir = None
        try:
            candidate = os.path.join(get_data_dir(), 'webview')
            os.makedirs(candidate, exist_ok=True)
            storage_dir = candidate
        except OSError as e:
            print(f"Could not create webview storage dir ({e}); using pywebview default.")

        icon_candidate = os.path.join(current_dir, 'icon.ico')
        icon_path = icon_candidate if os.path.isfile(icon_candidate) else None
        webview.start(
            debug=False,
            private_mode=False,
            storage_path=storage_dir,
            icon=icon_path,
        )
    finally:
        api._set_window(None)
        api.stop_firewall_listener()
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
        if server_thread.is_alive():
            server_thread.join(timeout=2.0)


if __name__ == '__main__':
    handle_cli_args()
    start_app()
