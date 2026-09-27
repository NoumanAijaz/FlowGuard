import os
import sys
import csv
import shutil
import hashlib
import socket
import psutil
import urllib.request
import subprocess
import webview
import ctypes
import time
import sqlite3
import re
import winreg
from datetime import datetime, timedelta

_DB_MEMORY_FALLBACK = False


def get_app_dir():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(os.path.abspath(__file__))


_DATA_DIR_CACHE = None


def get_data_dir():
    """Writable per-user data directory for the database (survives Program Files installs)."""
    global _DATA_DIR_CACHE
    if _DATA_DIR_CACHE:
        return _DATA_DIR_CACHE

    appdata = os.environ.get('APPDATA')
    base = os.path.join(appdata, 'FlowGuard') if appdata else get_app_dir()
    try:
        os.makedirs(base, exist_ok=True)
        probe = os.path.join(base, '.write_test')
        with open(probe, 'w') as f:
            f.write('ok')
        os.remove(probe)
        _DATA_DIR_CACHE = base
    except OSError:
        _DATA_DIR_CACHE = get_app_dir()
    return _DATA_DIR_CACHE


def _db_path():
    global _DB_MEMORY_FALLBACK
    if _DB_MEMORY_FALLBACK:
        return ':memory:'
    return os.path.join(get_data_dir(), 'flowguard.db')


def _migrate_legacy_db():
    """Moves a pre-existing flowguard.db from the install dir to %APPDATA% (one-time)."""
    legacy = os.path.join(get_app_dir(), 'flowguard.db')
    current = _db_path()
    try:
        if os.path.isfile(legacy) and not os.path.exists(current):
            shutil.copyfile(legacy, current)
            print(f"Migrated database from {legacy} to {current}")
    except OSError as e:
        print(f"Database migration skipped: {e}")


def _db_connect():
    """Creates a sqlite connection tuned for concurrent reads during writes."""
    path = _db_path()
    conn = sqlite3.connect(path, timeout=5)
    conn.execute("PRAGMA busy_timeout=5000")
    if path != ':memory:':
        conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    global _DB_MEMORY_FALLBACK
    try:
        _migrate_legacy_db()
        with _db_connect() as conn:
            c = conn.cursor()
            # Table for global usage history
            c.execute('''CREATE TABLE IF NOT EXISTS usage_history
                         (timestamp REAL, bytes_sent INTEGER, bytes_recv INTEGER)''')
            # Table for known apps to detect "New Apps"
            c.execute('''CREATE TABLE IF NOT EXISTS known_apps
                         (name TEXT PRIMARY KEY, path TEXT, first_seen REAL)''')
            # Create database index on timestamp for speed
            c.execute('''CREATE INDEX IF NOT EXISTS idx_usage_history_timestamp ON usage_history (timestamp)''')

            # Prune usage history older than 30 days
            thirty_days_ago = time.time() - 30 * 86400
            c.execute("DELETE FROM usage_history WHERE timestamp < ?", (thirty_days_ago,))
            conn.commit()
    except sqlite3.Error as e:
        # Unwritable/corrupt DB must not prevent the app from starting
        print(f"Database unavailable ({e}); falling back to in-memory storage.")
        _DB_MEMORY_FALLBACK = True


class NetTotals:
    """Carrier for cumulative non-loopback interface byte counters."""
    __slots__ = ('bytes_sent', 'bytes_recv')

    def __init__(self, sent=0, recv=0):
        self.bytes_sent = sent
        self.bytes_recv = recv


def _loopback_nics():
    """Adapter names actually bound to a loopback address (127.0.0.0/8 or ::1)."""
    loop = set()
    try:
        for nic, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET and addr.address.startswith('127.'):
                    loop.add(nic)
                elif addr.family == socket.AF_INET6 and addr.address.startswith('::1'):
                    loop.add(nic)
    except Exception:
        pass
    return loop


def get_network_totals():
    """Sums byte counters across all non-loopback interfaces.

    Excludes adapters both by name and by their real assigned addresses,
    so totals stay correct regardless of OS language or virtual adapters.
    """
    loop_nics = _loopback_nics()
    total_sent = 0
    total_recv = 0
    try:
        for nic, stats in psutil.net_io_counters(pernic=True).items():
            if "loopback" in nic.lower() or nic in loop_nics:
                continue
            if stats.bytes_sent <= 0 and stats.bytes_recv <= 0:
                continue
            total_sent += stats.bytes_sent
            total_recv += stats.bytes_recv
    except Exception as e:
        print(f"Error reading network counters: {e}")
    return NetTotals(total_sent, total_recv)

def get_dir_stats(path):
    total_size = 0
    file_count = 0
    if os.path.exists(path):
        try:
            for root, dirs, files in os.walk(path):
                for f in files:
                    fp = os.path.join(root, f)
                    try:
                        total_size += os.path.getsize(fp)
                        file_count += 1
                    except (OSError, PermissionError):
                        continue
        except Exception:
            pass
    return total_size, file_count

_PROTECTED_CLEAN_PATHS = {
    "", os.getcwd(),
    os.environ.get('SystemRoot', r'C:\Windows'),
    os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32'),
    os.path.expanduser('~'),
}


def clean_dir(path):
    """Deletes file contents of a temp directory, refusing dangerous targets."""
    deleted_size = 0
    deleted_count = 0
    errors = []

    # Anything at or above drive-root level is suspicious; only real temp
    # subdirectories should ever reach this function.
    norm = os.path.normpath(path or "").lower().rstrip('\\')
    protected = {os.path.normpath(p).lower().rstrip('\\') for p in _PROTECTED_CLEAN_PATHS if p}
    if not norm or norm in protected or len(norm) <= 3:
        return 0, 0, [f"Refused to clean protected path: {path}"]

    if os.path.exists(path):
        for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
            for f in files:
                fp = os.path.join(root, f)
                try:
                    sz = os.path.getsize(fp)
                    try:
                        os.remove(fp)
                    except PermissionError:
                        # Retry once after clearing the read-only flag
                        os.chmod(fp, 0o666)
                        os.remove(fp)
                    deleted_size += sz
                    deleted_count += 1
                except Exception as e:
                    errors.append(f"Failed to delete file {fp}: {e}")
            for d in dirs:
                dp = os.path.join(root, d)
                try:
                    os.rmdir(dp)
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
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7) # no confirmation, no progress UI, no sound
        return res == 0
    except Exception as e:
        print(f"Error emptying Recycle Bin: {e}")
        return False

class Api:
    def __init__(self):
        self._window = None
        init_db()
        self._last_io = {}  # pid -> (time, total_io_bytes) for per-app bandwidth
        self._speed_test_running = False
        self.last_global_stats = get_network_totals()
        self.last_stats_time = time.time()
        self.seed_known_apps()

    def set_window(self, window):
        self._window = window

    def is_admin(self):
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False

    def _get_connections_with_pids(self):
        """Returns objects exposing .pid for processes with active inet connections.

        Prefers the global connection table; falls back to a slower
        per-process scan when access is denied (non-admin sessions).
        """
        try:
            return list(psutil.net_connections(kind='inet'))
        except (psutil.AccessDenied, PermissionError):
            pids = []
            for p in psutil.process_iter(['pid']):
                try:
                    if p.connections(kind='inet'):
                        pids.append(p)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            return pids

    def seed_known_apps(self):
        """Pre-populate the known_apps table with currently running processes to avoid spamming alerts on first run."""
        try:
            connections = self._get_connections_with_pids()
            with _db_connect() as conn:
                c = conn.cursor()
                now = time.time()
                for item in connections:
                    pid = getattr(item, 'pid', None)
                    if pid and pid != 0:
                        try:
                            p = item if isinstance(item, psutil.Process) else psutil.Process(pid)
                            name = p.name()
                            try:
                                exe_path = p.exe()
                            except (psutil.AccessDenied, psutil.NoSuchProcess):
                                exe_path = ""
                            c.execute("INSERT OR IGNORE INTO known_apps (name, path, first_seen) VALUES (?, ?, ?)",
                                      (name, exe_path, now))
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
                conn.commit()
        except Exception as e:
            print(f"Error seeding known apps: {e}")

    def is_system_process(self, name, path):
        """Checks if the process is a core system component or located in Windows folders."""
        name_lower = name.lower()
        path_lower = path.lower() if path else ""
        system_names = {
            'system', 'idle', 'registry', 'smss.exe', 'csrss.exe', 'wininit.exe', 
            'winlogon.exe', 'services.exe', 'lsass.exe', 'svchost.exe', 'fontdrvhost.exe', 
            'dwm.exe', 'spoolsv.exe', 'explorer.exe', 'ctfmon.exe', 'taskhostw.exe', 
            'sihost.exe', 'smartscreen.exe', 'runtimebroker.exe', 'searchindexer.exe',
            'conhost.exe', 'shellexperiencehost.exe', 'spoolsv.exe'
        }
        if name_lower in system_names:
            return True
        if path_lower:
            windir = os.environ.get('SystemRoot', 'C:\\Windows').lower()
            if path_lower.startswith(windir):
                return True
        return False

    def _get_io_rate(self, pid):
        """Approximate per-app transfer rate (bytes/s) using process IO counter deltas.

        On Windows Read/WriteTransferCount include network traffic (the same
        approximation Resource Monitor uses), though disk IO is also counted.
        """
        try:
            io = psutil.Process(pid).io_counters()
            cur = (io.read_bytes or 0) + (io.write_bytes or 0)
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            self._last_io.pop(pid, None)
            return 0.0

        now = time.time()
        rate = 0.0
        prev = self._last_io.get(pid)
        if prev and now > prev[0]:
            dt = now - prev[0]
            delta = cur - prev[1]
            if 0 <= delta:
                rate = delta / dt

        # Prune stale entries to keep memory bounded
        if len(self._last_io) > 800:
            cutoff = now - 120
            self._last_io = {p: v for p, v in self._last_io.items() if v[0] >= cutoff}
        self._last_io[pid] = (now, cur)
        return rate

    def get_processes(self):
        """Returns a list of processes that have active network connections."""
        processes = {}
        try:
            connections = self._get_connections_with_pids()

            fg_rules = self._load_flowguard_rules()
            with _db_connect() as db_conn:
                c = db_conn.cursor()
                for conn_item in connections:
                    if conn_item.pid and conn_item.pid != 0:
                        try:
                            p = psutil.Process(conn_item.pid)
                            name = p.name()
                            if name not in processes:
                                try:
                                    exe_path = p.exe()
                                except (psutil.AccessDenied, psutil.NoSuchProcess):
                                    exe_path = ""
                                
                                is_sys = self.is_system_process(name, exe_path)
                                is_blocked = self._find_block_rule(fg_rules, name, exe_path) is not None
                                
                                # Check if it's a new app
                                c.execute("SELECT name FROM known_apps WHERE name=?", (name,))
                                is_new = c.fetchone() is None
                                if is_new:
                                    c.execute("INSERT OR IGNORE INTO known_apps (name, path, first_seen) VALUES (?, ?, ?)", 
                                              (name, exe_path, time.time()))
                                    db_conn.commit()

                                processes[name] = {
                                    "pid": conn_item.pid,
                                    "name": name,
                                    "path": exe_path,
                                    "status": "Active",
                                    "blocked": is_blocked,
                                    "is_new": is_new,
                                    "is_system": is_sys,
                                    "net_bps": round(self._get_io_rate(conn_item.pid), 1)
                                }
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
        except Exception as e:
            print(f"Error getting connections: {e}")
            
        return list(processes.values())

    def kill_process(self, pid):
        """Terminates a process by PID. Protected system processes are refused."""
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return {"success": False, "error": "Invalid PID."}
        if pid < 100:
            return {"success": False, "error": "Refusing to kill a critical system PID."}
        try:
            p = psutil.Process(pid)
            name = p.name()
            try:
                exe_path = p.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                exe_path = ""
            if self.is_system_process(name, exe_path):
                return {"success": False, "error": f"'{name}' is a protected system process."}
            p.terminate()
            try:
                p.wait(timeout=3)
            except psutil.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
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
            for c in proc.connections(kind='inet'):
                laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
                raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
                proto = 'TCP' if c.type == socket.SOCK_STREAM else 'UDP'
                status = c.status if proto == 'TCP' else '-'
                # Skip pure listeners with no remote endpoint noise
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
        except ValueError:
            return {"success": False, "error": "Invalid PID.", "connections": []}

    def _load_flowguard_rules(self):
        """Parses Windows Firewall rules from the registry and returns the FlowGuard ones.

        Rules are stored under internal identifiers (e.g. 'NETDIS-UPnPHost-Out-TCP');
        the friendly rule name only exists inside the rule data string ('|Name=...|'),
        so we must parse the data instead of querying values by name.
        """
        rules = []
        key_path = r"System\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                index = 0
                while True:
                    try:
                        _, value, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    fields = {}
                    for part in value.split('|'):
                        if '=' in part:
                            k, v = part.split('=', 1)
                            fields[k] = v
                    name = fields.get('Name', '')
                    if not name.startswith('FlowGuard_'):
                        continue
                    app_raw = os.path.expandvars(fields.get('App', ''))
                    rules.append({
                        "name": name,
                        "active": fields.get('Active', '').upper() == 'TRUE',
                        "app_raw": app_raw,
                        "app": app_raw.lower()
                    })
        except OSError as e:
            print(f"Error reading firewall rules from registry: {e}")
        return rules

    @staticmethod
    def _block_rule_name(name, path):
        """Builds the firewall rule name for an app.

        The program path is folded into the name as a short hash so two
        different applications sharing one exe filename get separate,
        independently removable block rules.
        """
        base = f"FlowGuard_Block_{name}"
        if path:
            digest = hashlib.md5(path.lower().encode('utf-8')).hexdigest()[:8]
            return f"{base}[{digest}]"
        return base

    @staticmethod
    def _strip_rule_hash(rule_name):
        """Removes the 'FlowGuard_Block_' prefix and trailing [hash] for display."""
        app = rule_name[len("FlowGuard_Block_"):]
        return re.sub(r'\[[0-9a-f]{8}\]$', '', app)

    @classmethod
    def _find_block_rule(cls, rules, name, path):
        """Finds an active block rule covering the given app.

        Matches the exact path-hashed rule first, then falls back to a
        legacy plain-name rule created before hashing existed.
        """
        wanted = cls._block_rule_name(name, path)
        legacy = f"FlowGuard_Block_{name}"
        target = (path or "").lower()
        fallback = None
        for rule in rules:
            if not rule["active"]:
                continue
            if rule["name"] == wanted:
                return rule
            if rule["name"] == legacy and (not target or rule["app"] in ("", target)):
                fallback = fallback or rule
        return fallback

    def is_lockdown_active(self):
        """Checks if the global lockdown rules are active."""
        for rule in self._load_flowguard_rules():
            if rule["name"] == "FlowGuard_Lockdown_Out":
                return rule["active"]
        return False

    @staticmethod
    def _run_netsh(args):
        """Runs a netsh command, returning (ok, decoded_error). Deleting non-existent
        rules is tolerated as success since the desired end state is already met."""
        result = subprocess.run(['netsh'] + args, capture_output=True)
        ok = result.returncode == 0
        err = ""
        if not ok:
            raw = result.stderr or result.stdout or b""
            err = raw.decode('utf-8', errors='ignore').strip() or f"netsh exited with code {result.returncode}"
        return ok, err

    def toggle_lockdown(self, enabled):
        """Blocks or unblocks ALL internet traffic."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}

        try:
            # Remove any pre-existing lockdown rules first (non-fatal if absent)
            self._run_netsh(['advfirewall', 'firewall', 'delete', 'rule', 'name=FlowGuard_Lockdown_Out'])
            self._run_netsh(['advfirewall', 'firewall', 'delete', 'rule', 'name=FlowGuard_Lockdown_In'])

            if enabled:
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule', 'name=FlowGuard_Lockdown_Out', 'dir=out', 'action=block', 'enable=yes'])
                if not ok:
                    return {"success": False, "error": err}
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule', 'name=FlowGuard_Lockdown_In', 'dir=in', 'action=block', 'enable=yes'])
                if not ok:
                    return {"success": False, "error": err}
                return {"success": True, "lockdown": True}
            else:
                return {"success": True, "lockdown": False}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def check_firewall_rule(self, name, path):
        """Checks if an active block rule exists for the given application."""
        return self._find_block_rule(self._load_flowguard_rules(), name, path) is not None

    def get_firewall_rules(self):
        """Returns a list of all FlowGuard created block rules with their paths from the registry."""
        rules = []
        for rule in self._load_flowguard_rules():
            if rule["name"].startswith("FlowGuard_Block_"):
                rules.append({
                    "name": rule["name"],
                    "app": self._strip_rule_hash(rule["name"]),
                    "path": rule["app_raw"] or "N/A",
                    "action": "Block"
                })
        return rules

    def toggle_firewall(self, name, path, block):
        """Blocks or unblocks an application in Windows Firewall."""
        if not self.is_admin():
            return {"success": False, "error": "Administrator privileges required"}

        try:
            # Remove both the path-hashed rule and any legacy plain-name variant
            self._run_netsh(['advfirewall', 'firewall', 'delete', 'rule',
                             f'name={self._block_rule_name(name, path)}'])
            self._run_netsh(['advfirewall', 'firewall', 'delete', 'rule',
                             f'name=FlowGuard_Block_{name}'])

            if block:
                if not path or "(Access Denied)" in path or not os.path.exists(path):
                    return {"success": False, "error": "Application path unavailable; cannot create rule."}
                rule_name = self._block_rule_name(name, path)
                ok, err = self._run_netsh(['advfirewall', 'firewall', 'add', 'rule',
                                           f'name={rule_name}', 'dir=out', 'action=block',
                                           f'program={path}', 'enable=yes'])
                if not ok:
                    return {"success": False, "error": err}
                return {"success": True, "blocked": True}
            else:
                return {"success": True, "blocked": False}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_stats(self):
        """Returns global network stats and logs to DB (excluding loopback)."""
        stats = get_network_totals()
        now = time.time()

        # Calculate diffs
        sent_diff = stats.bytes_sent - self.last_global_stats.bytes_sent
        recv_diff = stats.bytes_recv - self.last_global_stats.bytes_recv

        # Log only sane samples; skip if a NIC counter was reset (negative diff)
        if sent_diff >= 0 and recv_diff >= 0 and (sent_diff > 0 or recv_diff > 0):
            try:
                with _db_connect() as db_conn:
                    c = db_conn.cursor()
                    c.execute("INSERT INTO usage_history (timestamp, bytes_sent, bytes_recv) VALUES (?, ?, ?)",
                              (now, sent_diff, recv_diff))
                    db_conn.commit()
            except Exception as e:
                print(f"Error saving stats to DB: {e}")

        self.last_global_stats = stats
        self.last_stats_time = now

        return {
            "bytes_sent": stats.bytes_sent,
            "bytes_recv": stats.bytes_recv,
            "timestamp": now
        }

    def get_usage_summary(self):
        """Returns usage summary for today."""
        day_ago = time.time() - 86400
        try:
            with _db_connect() as db_conn:
                c = db_conn.cursor()
                c.execute("SELECT SUM(bytes_sent), SUM(bytes_recv) FROM usage_history WHERE timestamp > ?", (day_ago,))
                row = c.fetchone()
                return {
                    "sent": row[0] or 0,
                    "recv": row[1] or 0
                }
        except Exception as e:
            print(f"Error getting usage summary: {e}")
            return {"sent": 0, "recv": 0}

    def get_period_totals(self):
        """Returns total sent/recv for today (since local midnight), last 7 days and last 30 days."""
        now = datetime.now()
        midnight = datetime(now.year, now.month, now.day).timestamp()
        result = {}
        periods = {
            "today": midnight,
            "week": time.time() - 7 * 86400,
            "month": time.time() - 30 * 86400
        }
        try:
            with _db_connect() as db_conn:
                c = db_conn.cursor()
                for key, since in periods.items():
                    c.execute("SELECT SUM(bytes_sent), SUM(bytes_recv) FROM usage_history WHERE timestamp >= ?", (since,))
                    row = c.fetchone()
                    result[key] = {"sent": row[0] or 0, "recv": row[1] or 0}
        except Exception as e:
            print(f"Error getting period totals: {e}")
            result = {k: {"sent": 0, "recv": 0} for k in periods}
        return result

    def get_usage_history(self, days=30):
        """Returns per-day sent/recv totals for the last N days (local dates)."""
        days = max(1, min(int(days), 90))
        history = {}
        try:
            since = time.time() - days * 86400
            with _db_connect() as db_conn:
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

        # Fill missing days so charts have a continuous axis
        result = []
        today = datetime.now().date()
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
                save_path = result if isinstance(result, str) else list(result)[0]
            else:
                downloads = os.path.join(os.path.expanduser('~'), 'Downloads')
                save_path = os.path.join(downloads if os.path.isdir(downloads) else get_app_dir(),
                                         default_name)
        except Exception as e:
            return {"success": False, "error": f"Could not open save dialog: {e}"}

        if not str(save_path).lower().endswith('.csv'):
            save_path += '.csv'

        rows = []
        try:
            with _db_connect() as db_conn:
                c = db_conn.cursor()
                c.execute("SELECT timestamp, bytes_sent, bytes_recv FROM usage_history ORDER BY timestamp ASC")
                rows = c.fetchall()
            with open(save_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["timestamp_iso", "bytes_sent", "bytes_recv"])
                for ts, sent, recv in rows:
                    writer.writerow([datetime.fromtimestamp(ts).isoformat(), sent, recv])
            return {"success": True, "path": save_path, "rows": len(rows)}
        except PermissionError:
            return {"success": False, "error": "Cannot write to the selected location."}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def get_network_devices(self):
        """Scans ARP table to find local network devices."""
        devices = []
        try:
            result = subprocess.run(['arp', '-a'], capture_output=True, text=True, errors='ignore')
            # Strict regex to match IP and standard 6-octet MAC address format
            for line in result.stdout.split('\n'):
                match = re.search(r'^\s*([0-9\.]+)\s+([0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2}[-:][0-9a-f]{2})\s+(\w+)', line, re.IGNORECASE)
                if match:
                    ip, mac, type_ = match.groups()
                    mac_lower = mac.lower()
                    # Filter out multicast, broadcast, and invalid entries
                    if mac_lower != 'ff-ff-ff-ff-ff-ff' and not mac_lower.startswith('01-00-5e') and mac_lower != '00-00-00-00-00-00':
                        devices.append({
                            "ip": ip,
                            "mac": mac,
                            "type": type_
                        })
        except Exception as e:
            print(f"ARP scan error: {e}")
        return devices

    def scan_temp_files(self):
        categories = []
        
        def add_category(cat_id, name, paths, checked=True):
            total_size = 0
            file_count = 0
            resolved_paths = []
            for p in paths:
                expanded = os.path.expandvars(p)
                if os.path.exists(expanded):
                    sz, cnt = get_dir_stats(expanded)
                    total_size += sz
                    file_count += cnt
                    resolved_paths.append(expanded)
            
            if file_count > 0 or total_size > 0:
                categories.append({
                    "id": cat_id,
                    "name": name,
                    "size_bytes": total_size,
                    "file_count": file_count,
                    "checked": checked,
                    "paths": resolved_paths
                })

        # Windows User Temp
        add_category("user_temp", "User Temporary Files", [r"%TEMP%"])
        
        # Windows System Temp
        system_temp = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Temp')
        add_category("system_temp", "System Temporary Files", [system_temp])
        
        # Chrome Cache
        chrome_paths = [
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\Default\Code Cache"
        ]
        add_category("chrome_cache", "Google Chrome Cache", chrome_paths)
        
        # Edge Cache
        edge_paths = [
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Cache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Code Cache"
        ]
        add_category("edge_cache", "Microsoft Edge Cache", edge_paths)
        
        # Firefox Cache (only cache2/startupCache inside profiles; never whole profile)
        firefox_paths = []
        try:
            profiles_root = os.path.expandvars(r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles")
            if os.path.isdir(profiles_root):
                for entry in os.listdir(profiles_root):
                    profile = os.path.join(profiles_root, entry)
                    if not os.path.isdir(profile) or entry.endswith('.ini'):
                        continue
                    for cache_sub in ('cache2', 'startupCache', 'shader-cache'):
                        candidate = os.path.join(profile, cache_sub)
                        if os.path.isdir(candidate):
                            firefox_paths.append(candidate)
        except OSError:
            pass
        add_category("firefox_cache", "Mozilla Firefox Cache", firefox_paths)
        
        # Windows Prefetch
        prefetch_path = os.path.join(os.environ.get('SystemRoot', 'C:\\Windows'), 'Prefetch')
        add_category("prefetch", "Windows Prefetch Cache", [prefetch_path])
        
        # Recent Files
        add_category("recent_files", "Recent Files History", [r"%APPDATA%\Microsoft\Windows\Recent"])
        
        # Recycle Bin
        rb_size, rb_count = get_recycle_bin_info()
        if rb_count > 0 or rb_size > 0:
            categories.append({
                "id": "recycle_bin",
                "name": "Recycle Bin",
                "size_bytes": rb_size,
                "file_count": rb_count,
                "checked": False, # Keep unchecked by default
                "paths": []
            })
            
        return categories

    def clean_temp_files(self, category_ids):
        freed_bytes = 0
        deleted_files = 0
        errors = []
        
        categories = self.scan_temp_files()
        cat_map = {c["id"]: c for c in categories}
        
        for cat_id in category_ids:
            if cat_id not in cat_map:
                continue
            
            cat = cat_map[cat_id]
            if cat_id == "recycle_bin":
                before_size, _ = get_recycle_bin_info()
                success = empty_recycle_bin()
                if success:
                    after_size, _ = get_recycle_bin_info()
                    freed_bytes += max(0, before_size - after_size)
                else:
                    errors.append("Failed to empty Recycle Bin.")
            else:
                for path in cat["paths"]:
                    sz, cnt, errs = clean_dir(path)
                    freed_bytes += sz
                    deleted_files += cnt
                    errors.extend(errs)
                    
        return {
            "success": True,
            "freed_bytes": freed_bytes,
            "deleted_files": deleted_files,
            "errors": errors[:20]
        }

    def get_running_processes(self):
        procs = []
        system_pids = {0, 4}
        
        # Iterate processes
        for p in psutil.process_iter(['pid', 'name', 'memory_info', 'exe']):
            try:
                info = p.info
                pid = info['pid']
                if pid in system_pids:
                    continue
                
                # Get RAM
                mem_bytes = info['memory_info'].rss if info['memory_info'] else 0
                mem_mb = round(mem_bytes / (1024 * 1024), 2)
                
                exe_path = info['exe'] or ""
                name = info['name'] or ""
                
                is_sys = self.is_system_process(name, exe_path) or pid < 100
                
                procs.append({
                    "pid": pid,
                    "name": name,
                    "memory_mb": mem_mb,
                    "path": exe_path,
                    "is_system": is_sys
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
                
        procs.sort(key=lambda x: x['memory_mb'], reverse=True)
        return procs

    def open_file_location(self, path):
        if not path or not os.path.exists(path):
            return {"success": False, "error": "Invalid path or file does not exist."}
        try:
            # Argument list form: path can never be re-interpreted as a command
            subprocess.Popen(['explorer', f'/select,{os.path.normpath(path)}'])
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def speed_test(self):
        """Measures download speed by pulling test data from public endpoints (max ~8s)."""
        if self._speed_test_running:
            return {"success": False, "error": "A speed test is already running."}
        self._speed_test_running = True
        try:
            return self._run_speed_test()
        finally:
            self._speed_test_running = False

    def _run_speed_test(self):
        endpoints = [
            "https://speed.cloudflare.com/__down?bytes=50000000",
            "https://proof.ovh.net/files/10Mb.dat",
        ]
        last_err = "No test server reachable."
        for url in endpoints:
            total = 0
            try:
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'FlowGuard/1.0',
                    'Cache-Control': 'no-cache'
                })
                start = time.perf_counter()
                with urllib.request.urlopen(req, timeout=15) as resp:
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        elapsed = time.perf_counter() - start
                        if elapsed >= 8.0:
                            break
                elapsed = max(time.perf_counter() - start, 0.001)
                if total > 0:
                    return {
                        "success": True,
                        "mbps": round((total * 8) / elapsed / 1e6, 2),
                        "mb": round(total / 1048576, 2),
                        "seconds": round(elapsed, 2)
                    }
            except Exception as e:
                last_err = str(e)
                continue
        return {"success": False, "error": f"Speed test failed: {last_err}"}

    def ping_host(self, host, count=4):
        """Pings a host and returns latency statistics (locale-independent)."""
        host = str(host or "").strip()
        if len(host) > 253 or not re.match(r'^[\w\.\-:]+$', host):
            return {"success": False, "error": "Invalid hostname or IP address."}
        try:
            count = max(1, min(int(count), 10))
        except ValueError:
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
        try:
            res = subprocess.run(
                ['powershell', '-NoProfile', '-NonInteractive', '-Command', script],
                capture_output=True, text=True, errors='ignore', timeout=45)
            m = re.search(r'Count=(\d+);Avg=([\d\.]+)?;Min=([\d\.]+)?;Max=([\d\.]+)?',
                          res.stdout or "")
            if not m or int(m.group(1)) == 0:
                return None  # fall back to ping.exe parsing
            received = int(m.group(1))
            avg = float(m.group(2) or 0)
            mn = float(m.group(3) or avg)
            mx = float(m.group(4) or avg)
            return {
                "success": True,
                "host": host,
                "sent": count,
                "received": received,
                "loss_pct": round(100 * (count - received) / count),
                "min_ms": round(mn, 1),
                "avg_ms": round(avg, 1),
                "max_ms": round(mx, 1)
            }
        except Exception:
            return None

    def _ping_via_ping_exe(self, host, count):
        """Fallback parser for the classic ping.exe output."""
        try:
            res = subprocess.run(['ping', '-n', str(count), '-w', '2000', host],
                                 capture_output=True, text=True, errors='ignore', timeout=30)
            out = res.stdout or ""
            times = [float(m.group(1)) for m in re.finditer(r'time[=<]\s*(\d+)\s*ms', out, re.IGNORECASE)]
            received = len(times)
            loss = round(100 * (count - received) / count)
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
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ── Start with Windows ──
    _RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

    @staticmethod
    def _startup_command():
        if getattr(sys, 'frozen', False):
            return f'"{sys.executable}"'
        return f'"{sys.executable}" "{os.path.abspath(__file__)}"'

    def is_startup_enabled(self):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self._RUN_KEY) as key:
                value, _ = winreg.QueryValueEx(key, "FlowGuard")
                return bool(value)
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


def start_app():
    api = Api()
    
    # Handle resource paths for PyInstaller bundled executable
    if getattr(sys, 'frozen', False):
        # Running in a bundle
        current_dir = sys._MEIPASS
    else:
        # Running in normal python environment
        current_dir = os.path.dirname(os.path.abspath(__file__))
    
    html_file = os.path.join(current_dir, 'index.html')
    
    if not os.path.exists(html_file):
        # Create a placeholder so the window still opens (dev-mode safety net)
        with open(html_file, 'w') as f:
            f.write("<h1>Loading FlowGuard...</h1>")

    window = webview.create_window(
        'FlowGuard', 
        html_file, 
        js_api=api,
        width=1100,
        height=750,
        resizable=True,
        min_size=(980, 680)
    )
    api.set_window(window)
    webview.start(debug=False)

if __name__ == '__main__':
    start_app()
