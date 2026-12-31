import unittest
from unittest import mock
import hashlib
import os
import pathlib
import sys
import subprocess
import sqlite3
import tempfile
import time
import app
import build_exe


class TestFlowGuardDatabase(unittest.TestCase):
    def setUp(self):
        self.temp_db_fd, self.temp_db_path = tempfile.mkstemp(suffix=".db")
        os.close(self.temp_db_fd)
        self.conn = sqlite3.connect(self.temp_db_path)

    def tearDown(self):
        self.conn.close()
        if os.path.exists(self.temp_db_path):
            try:
                os.remove(self.temp_db_path)
            except OSError:
                pass

    def test_create_tables(self):
        app._create_tables(self.conn)
        cursor = self.conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row[0] for row in cursor.fetchall()}
        self.assertIn("usage_history", tables)
        self.assertIn("known_apps", tables)

    def test_schema_migration_known_apps(self):
        # Create legacy schema where primary key is only name
        cursor = self.conn.cursor()
        cursor.execute('''CREATE TABLE known_apps
                         (name TEXT PRIMARY KEY, path TEXT, first_seen REAL)''')
        cursor.execute("INSERT INTO known_apps VALUES ('chrome.exe', 'C:\\Program Files\\Chrome', 12345.0)")
        self.conn.commit()

        # Run migration
        app._migrate_known_apps_table(self.conn)

        # Verify composite primary key and migrated row
        cursor.execute("PRAGMA table_info(known_apps)")
        columns = cursor.fetchall()
        pk_cols = [col[1] for col in columns if col[5] > 0]
        self.assertEqual(sorted(pk_cols), ['name', 'path'])

        cursor.execute("SELECT name, path, first_seen FROM known_apps")
        rows = cursor.fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 'chrome.exe')

    def test_schema_migration_recovers_from_existing_temp_table(self):
        cursor = self.conn.cursor()
        cursor.execute('''CREATE TABLE known_apps
                         (name TEXT PRIMARY KEY, path TEXT, first_seen REAL)''')
        cursor.execute("INSERT INTO known_apps VALUES ('chrome.exe', 'C:\\Program Files\\Chrome', 12345.0)")
        cursor.execute('''CREATE TABLE known_apps_new (dummy TEXT)''')
        self.conn.commit()

        app._migrate_known_apps_table(self.conn)

        cursor.execute("PRAGMA table_info(known_apps)")
        columns = cursor.fetchall()
        pk_cols = [col[1] for col in columns if col[5] > 0]
        self.assertEqual(sorted(pk_cols), ['name', 'path'])


class TestFlowGuardApi(unittest.TestCase):
    @staticmethod
    def _restore_db_globals(orig_cache, orig_mem_fallback):
        app._DATA_DIR_CACHE = orig_cache
        app._DB_MEMORY_FALLBACK = orig_mem_fallback

    def setUp(self):
        orig_cache = app._DATA_DIR_CACHE
        orig_mem_fallback = app._DB_MEMORY_FALLBACK
        self.addCleanup(self._restore_db_globals, orig_cache, orig_mem_fallback)
        app._DATA_DIR_CACHE = None
        app._DB_MEMORY_FALLBACK = False

        self._temp_data_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp_data_dir.cleanup)

        data_dir_patcher = mock.patch(
            "app.get_data_dir", return_value=self._temp_data_dir.name
        )
        data_dir_patcher.start()
        self.addCleanup(data_dir_patcher.stop)

        migrate_patcher = mock.patch("app._migrate_legacy_db")
        migrate_patcher.start()
        self.addCleanup(migrate_patcher.stop)

        self.api = app.Api(start_listener=False)

    def tearDown(self):
        if hasattr(self, 'api') and self.api:
            self.api.stop_firewall_listener()

    def test_ping_host_validation(self):
        # Invalid / dangerous input should be rejected before running subprocess
        res = self.api.ping_host("-t")
        self.assertFalse(res.get("success"))
        self.assertIn("Invalid", res.get("error", ""))

        res = self.api.ping_host("invalid; rm -rf /")
        self.assertFalse(res.get("success"))

        res = self.api.ping_host("a" * 300)
        self.assertFalse(res.get("success"))

        res = self.api.ping_host("")
        self.assertFalse(res.get("success"))

    def test_net_totals(self):
        totals = app.NetTotals(1024, 2048)
        self.assertEqual(totals.bytes_sent, 1024)
        self.assertEqual(totals.bytes_recv, 2048)

    def test_scan_temp_files_structure(self):
        with tempfile.TemporaryDirectory() as scan_root:
            fake_temp = os.path.join(scan_root, "Temp")
            fake_local = os.path.join(scan_root, "LocalAppData")
            fake_appdata = os.path.join(scan_root, "AppData")
            fake_sysroot = os.path.join(scan_root, "Windows")
            chrome_cache = os.path.join(
                fake_local, "Google", "Chrome", "User Data", "Default", "Cache"
            )
            os.makedirs(fake_temp, exist_ok=True)
            os.makedirs(fake_appdata, exist_ok=True)
            os.makedirs(fake_sysroot, exist_ok=True)
            os.makedirs(chrome_cache, exist_ok=True)
            with open(os.path.join(fake_temp, "sample.tmp"), "wb") as f:
                f.write(b"12345")
            with open(os.path.join(chrome_cache, "cache_0"), "wb") as f:
                f.write(b"abcdef")

            env_overrides = {
                "TEMP": fake_temp,
                "TMP": fake_temp,
                "LOCALAPPDATA": fake_local,
                "APPDATA": fake_appdata,
                "SystemRoot": fake_sysroot,
            }
            with mock.patch.dict(os.environ, env_overrides), \
                 mock.patch("app.get_recycle_bin_info", return_value=(1024, 2)):
                categories = self.api.scan_temp_files()

        self.assertIsInstance(categories, list)
        cat_ids = {cat["id"] for cat in categories}
        self.assertIn("user_temp", cat_ids)
        self.assertIn("chrome_cache", cat_ids)
        self.assertIn("recycle_bin", cat_ids)
        scan_root_norm = os.path.normcase(os.path.abspath(scan_root))
        for cat in categories:
            self.assertIn("id", cat)
            self.assertIn("name", cat)
            self.assertIn("size_bytes", cat)
            self.assertIn("file_count", cat)
            self.assertIn("paths", cat)
            self.assertIsInstance(cat["size_bytes"], (int, float))
            self.assertIsInstance(cat["file_count"], int)
            for p in cat["paths"]:
                self.assertTrue(
                    os.path.normcase(os.path.abspath(p)).startswith(scan_root_norm),
                    f"Unexpected non-isolated scan path: {p}"
                )

    def test_startup_command(self):
        cmd = app.Api._startup_command()
        self.assertIsInstance(cmd, str)
        self.assertTrue(len(cmd) > 0)

    def test_rule_name_digest_and_strip(self):
        norm_path = r"c:\program files\app.exe"
        expected_digest = hashlib.sha256(norm_path.encode("utf-8")).hexdigest()[:16]
        digest = app.Api._rule_name_digest(norm_path)
        self.assertEqual(len(digest), 16)
        self.assertEqual(digest, expected_digest)
        rule_name = app.Api._block_rule_name("TestApp", norm_path)
        self.assertTrue(rule_name.startswith("FlowGuard_Block_TestApp["))
        self.assertTrue(rule_name.endswith(f"[{digest}]"))
        self.assertEqual(app.Api._strip_rule_hash(rule_name), "TestApp")
        self.assertEqual(app.Api._strip_rule_hash("FlowGuard_Block_App[abcd1234]"), "App")

    def test_prefs_persistence(self):
        prefs_payload = {
            "notifications": True,
            "lightMode": False,
            "largeText": True,
            "refreshRateMs": 3000,
            "dataCapGB": 50.5,
            "welcomeVersion": "v1.0"
        }
        res = self.api.save_prefs(prefs_payload)
        self.assertTrue(res.get("success"))

        loaded = self.api.get_prefs()
        self.assertEqual(loaded.get("notifications"), "1")
        self.assertEqual(loaded.get("lightMode"), "0")
        self.assertEqual(loaded.get("largeText"), "1")
        self.assertEqual(loaded.get("refreshRateMs"), "3000")
        self.assertEqual(loaded.get("dataCapGB"), "50.5")
        self.assertEqual(loaded.get("welcomeVersion"), "v1.0")

    def test_get_dir_stats_budget(self):
        # Walking with an already-expired deadline should immediately report truncated
        sz, cnt, truncated = app.get_dir_stats(os.getcwd(), deadline=time.monotonic() - 1.0)
        self.assertTrue(truncated)

    def test_clean_dir_and_stats_junction_protection(self):
        with tempfile.TemporaryDirectory() as temp_root:
            external_dir = os.path.join(temp_root, "external_target")
            os.makedirs(external_dir)
            important_file = os.path.join(external_dir, "important.txt")
            with open(important_file, "w") as f:
                f.write("DO NOT DELETE THIS")

            junk_dir = os.path.join(temp_root, "junk")
            os.makedirs(junk_dir)
            junk_file = os.path.join(junk_dir, "junk.tmp")
            with open(junk_file, "w") as f:
                f.write("temporary data")

            junction_link = os.path.join(junk_dir, "link_to_external")
            junction_created = False
            try:
                import _winapi
                _winapi.CreateJunction(external_dir, junction_link)
                junction_created = True
            except (ImportError, AttributeError, OSError):
                res = subprocess.run(["cmd", "/c", "mklink", "/J", junction_link, external_dir],
                                     capture_output=True, text=True, stdin=subprocess.DEVNULL)
                junction_created = (res.returncode == 0)

            if not junction_created:
                self.skipTest("Filesystem does not support junction creation in this environment")

            # 1. get_dir_stats should not traverse into junction
            sz, cnt, trunc = app.get_dir_stats(junk_dir)
            self.assertEqual(cnt, 1)  # Only junk.tmp counted, not important.txt
            self.assertEqual(sz, len("temporary data"))

            # 2. clean_dir should delete junk_file and junction link, but NOT external files
            del_sz, del_cnt, errors = app.clean_dir(junk_dir)
            self.assertTrue(os.path.exists(important_file))
            with open(important_file, "r") as f:
                self.assertEqual(f.read(), "DO NOT DELETE THIS")
            self.assertFalse(os.path.exists(junk_file))
            self.assertFalse(os.path.exists(junction_link))

    def test_get_stats_zero_baseline(self):
        # When last_global_stats is (0, 0), first non-zero reading must set baseline and NOT log delta
        self.api.last_global_stats = app.NetTotals(0, 0)
        with mock.patch('app.get_network_totals') as mock_totals:
            mock_totals.return_value = app.NetTotals(100_000_000, 200_000_000)
            with mock.patch('app.get_db') as mock_db:
                res = self.api.get_stats()
                mock_db.assert_not_called()
                self.assertEqual(self.api.last_global_stats.bytes_sent, 100_000_000)
                self.assertEqual(self.api.last_global_stats.bytes_recv, 200_000_000)
                self.assertEqual(res["bytes_sent"], 100_000_000)
                self.assertEqual(res["bytes_recv"], 200_000_000)

    def test_delete_firewall_rule_localized_not_found(self):
        with mock.patch.object(self.api, '_run_netsh') as mock_netsh:
            mock_netsh.return_value = (False, "Keine Regeln entsprechen den angegebenen Kriterien.")
            with mock.patch.object(self.api, '_load_flowguard_rules') as mock_rules:
                mock_rules.return_value = []
                ok, err = self.api._delete_firewall_rule("FlowGuard_Block_NonExistent[12345678]")
                self.assertTrue(ok)
                self.assertEqual(err, "")

    def test_clean_dir_rejects_relative_and_cwd_paths(self):
        # Empty and None must be rejected
        sz, cnt, errs = app.clean_dir("")
        self.assertEqual(cnt, 0)
        self.assertTrue(any("Refused" in e for e in errs))

        sz, cnt, errs = app.clean_dir(None)
        self.assertEqual(cnt, 0)
        self.assertTrue(any("Refused" in e for e in errs))

        sz, cnt, errs = app.clean_dir(".")
        self.assertEqual(cnt, 0)
        self.assertTrue(any("Refused" in e for e in errs))

        # Relative paths inside cwd must be rejected without deleting anything
        sz, cnt, errs = app.clean_dir("tests")
        self.assertEqual(cnt, 0)
        self.assertTrue(any("Refused" in e for e in errs))
        self.assertTrue(os.path.exists(__file__))

    def test_save_prefs_partial_update_preserves_unspecified_keys(self):
        # Initial full save
        self.api.save_prefs({
            "refreshRateMs": 4000,
            "dataCapGB": 42.0,
            "notifications": True
        })
        # Partial update with only welcomeVersion
        res = self.api.save_prefs({"welcomeVersion": "v1.2"})
        self.assertTrue(res.get("success"))

        loaded = self.api.get_prefs()
        self.assertEqual(loaded.get("refreshRateMs"), "4000")
        self.assertEqual(loaded.get("dataCapGB"), "42.0")
        self.assertEqual(loaded.get("notifications"), "1")
        self.assertEqual(loaded.get("welcomeVersion"), "v1.2")

    def test_find_block_rule_na_path(self):
        rules = [{
            "name": "FlowGuard_Block_TestApp[12345678]",
            "active": True,
            "app": r"c:\program files\app.exe",
            "app_raw": r"c:\program files\app.exe"
        }]
        found = app.Api._find_block_rule(rules, "TestApp", "N/A")
        self.assertIsNotNone(found)
        self.assertEqual(found["name"], "FlowGuard_Block_TestApp[12345678]")

    def test_strip_rule_hash_non_matching_name(self):
        self.assertEqual(app.Api._strip_rule_hash("Chrome.exe"), "Chrome.exe")
        self.assertEqual(app.Api._strip_rule_hash(""), "")
        self.assertEqual(app.Api._strip_rule_hash("FlowGuard_Block_App[abcd1234]"), "App")

    def test_kill_process_invalid_pids(self):
        self.assertFalse(self.api.kill_process(-1)["success"])
        self.assertFalse(self.api.kill_process(0)["success"])
        self.assertFalse(self.api.kill_process("invalid")["success"])

    def test_run_netsh_handles_timeout_expired(self):
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["netsh"], timeout=30)):
            ok, err = self.api._run_netsh(["advfirewall", "firewall", "show", "rule"])
            self.assertFalse(ok)
            self.assertIn("timed out", err.lower())

    def test_export_usage_csv_timestamp_zero(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "export.csv")
            mock_win = mock.MagicMock()
            mock_win.create_file_dialog.return_value = (csv_path,)
            original_win = self.api._window
            self.api._window = mock_win
            try:
                with mock.patch("app.get_db") as mock_db:
                    mock_conn = sqlite3.connect(":memory:")
                    app._create_tables(mock_conn)
                    c = mock_conn.cursor()
                    c.execute("INSERT INTO usage_history (timestamp, bytes_sent, bytes_recv) VALUES (?, ?, ?)",
                              (0.0, 1024, 2048))
                    mock_conn.commit()
                    mock_db.return_value.__enter__.return_value = mock_conn

                    res = self.api.export_usage_csv()
                    self.assertTrue(res.get("success"))
                    with open(csv_path, "r", encoding="utf-8") as f:
                        lines = f.readlines()
                    self.assertEqual(len(lines), 2)
                    row = lines[1].strip().split(",")
                    self.assertTrue(len(row[0]) > 0)
                    self.assertIn("1970", row[0])
            finally:
                self.api._window = original_win

    def test_get_firewall_rules_filters_inactive_rules(self):
        mock_rules = [
            {"name": "FlowGuard_Block_ActiveApp[12345678]", "active": True,
             "app_raw": "C:\\app.exe", "app": "c:\\app.exe"},
            {"name": "FlowGuard_Block_DisabledApp[87654321]", "active": False,
             "app_raw": "C:\\dis.exe", "app": "c:\\dis.exe"},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=mock_rules):
            rules = self.api.get_firewall_rules()
            names = [r["name"] for r in rules]
            self.assertIn("FlowGuard_Block_ActiveApp[12345678]", names)
            self.assertNotIn("FlowGuard_Block_DisabledApp[87654321]", names)

    def test_seed_known_apps_handles_oserror_on_exe(self):
        mock_proc = mock.MagicMock(spec=app.psutil.Process)
        mock_proc.pid = 9999
        mock_proc.name.return_value = "protected.exe"
        mock_proc.exe.side_effect = OSError(299, "ReadProcessMemory failed")

        with mock.patch.object(self.api, "_get_connections_with_pids", return_value=[mock_proc]):
            with mock.patch("app.get_db") as mock_db:
                mock_conn = sqlite3.connect(":memory:")
                app._create_tables(mock_conn)
                mock_db.return_value.__enter__.return_value = mock_conn

                self.api._seed_known_apps()

                c = mock_conn.cursor()
                c.execute("SELECT name, path FROM known_apps WHERE name='protected.exe'")
                rows = c.fetchall()
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0][0], "protected.exe")
                self.assertEqual(rows[0][1], "")

    def test_get_processes_handles_oserror_on_exe(self):
        mock_conn = mock.MagicMock()
        mock_conn.pid = 12345

        mock_proc = mock.MagicMock()
        mock_proc.name.return_value = "special.exe"
        mock_proc.exe.side_effect = OSError(5, "Access is denied")

        with mock.patch.object(self.api, "_get_connections_with_pids", return_value=[mock_conn]):
            with mock.patch("app.psutil.Process", return_value=mock_proc):
                with mock.patch.object(self.api, "_load_flowguard_rules", return_value=[]):
                    with mock.patch("app.get_db") as mock_db:
                        mock_conn_db = sqlite3.connect(":memory:")
                        app._create_tables(mock_conn_db)
                        mock_db.return_value.__enter__.return_value = mock_conn_db

                        procs = self.api.get_processes()
                        pids = [p["pid"] for p in procs]
                        self.assertIn(12345, pids)
                        target = next(p for p in procs if p["pid"] == 12345)
                        self.assertEqual(target["name"], "special.exe")
                        self.assertEqual(target["path"], "")

    def test_get_connections_with_pids_handles_oserror(self):
        with mock.patch("app.psutil.net_connections", side_effect=app.psutil.AccessDenied):
            mock_p = mock.MagicMock()
            mock_p.net_connections.side_effect = OSError(87, "Invalid parameter")
            with mock.patch("app.psutil.process_iter", return_value=[mock_p]):
                conns = self.api._get_connections_with_pids()
                self.assertEqual(conns, [])

    def test_toggle_firewall_specific_rule_removal_does_not_delete_other_rules_and_verifies_correctly(self):
        current_rules = [
            {"name": "FlowGuard_Block_Chrome[11111111]", "active": True,
             "app_raw": "C:\\Chrome1\\chrome.exe", "app": "c:\\chrome1\\chrome.exe"},
            {"name": "FlowGuard_Block_Chrome[22222222]", "active": True,
             "app_raw": "C:\\Chrome2\\chrome.exe", "app": "c:\\chrome2\\chrome.exe"}
        ]
        deleted_rules = []

        def fake_delete(rule_name):
            deleted_rules.append(rule_name)
            nonlocal current_rules
            current_rules = [r for r in current_rules if r["name"] != rule_name]
            return True, ""

        with mock.patch.object(self.api, "is_admin", return_value=True):
            with mock.patch.object(self.api, "_load_flowguard_rules", side_effect=lambda: list(current_rules)):
                with mock.patch.object(self.api, "_delete_firewall_rule", side_effect=fake_delete):
                    res = self.api.toggle_firewall(
                        "Chrome", path="", block=False,
                        rule_name="FlowGuard_Block_Chrome[11111111]"
                    )
                    self.assertTrue(res.get("success"), f"Failed: {res.get('error')}")
                    self.assertIn("FlowGuard_Block_Chrome[11111111]", deleted_rules)
                    self.assertNotIn("FlowGuard_Block_Chrome[22222222]", deleted_rules)

    def test_clean_dir_allows_temp_cleaning_when_cwd_is_user_home(self):
        with tempfile.TemporaryDirectory() as td:
            temp_sub = os.path.join(td, "AppData", "Local", "Temp")
            os.makedirs(temp_sub, exist_ok=True)
            test_file = os.path.join(temp_sub, "junk.tmp")
            with open(test_file, "w") as f:
                f.write("junk data")

            with mock.patch("os.getcwd", return_value=td):
                with mock.patch("os.path.expanduser", return_value=td):
                    sz, cnt, errs = app.clean_dir(temp_sub)
                    self.assertEqual(cnt, 1)
                    self.assertGreater(sz, 0)
                    self.assertEqual(errs, [])
                    self.assertFalse(os.path.exists(test_file))

    def test_find_block_rule_case_insensitive(self):
        path = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        rule_name = app.Api._block_rule_name("Chrome", path).upper()
        rules = [{
            "name": rule_name,
            "active": True,
            "app": path.lower(),
            "app_raw": path
        }]
        found = app.Api._find_block_rule(rules, "chrome", path.upper())
        self.assertIsNotNone(found)
        self.assertEqual(found["name"], rule_name)

    def test_strip_rule_hash_case_insensitive_and_uppercase_hex(self):
        self.assertEqual(
            app.Api._strip_rule_hash("FLOWGUARD_BLOCK_CHROME[A1B2C3D4]"),
            "CHROME"
        )
        self.assertEqual(
            app.Api._strip_rule_hash("FlowGuard_Block_Firefox[1234abcd]"),
            "Firefox"
        )

    def test_get_processes_handles_access_denied_on_name(self):
        mock_conn = mock.MagicMock()
        mock_conn.pid = 4321

        mock_proc = mock.MagicMock()
        mock_proc.name.side_effect = app.psutil.AccessDenied()
        mock_proc.exe.return_value = ""

        with mock.patch.object(self.api, "_get_connections_with_pids", return_value=[mock_conn]):
            with mock.patch("app.psutil.Process", return_value=mock_proc):
                with mock.patch.object(self.api, "_load_flowguard_rules", return_value=[]):
                    with mock.patch("app.get_db") as mock_db:
                        mock_conn_db = sqlite3.connect(":memory:")
                        app._create_tables(mock_conn_db)
                        mock_db.return_value.__enter__.return_value = mock_conn_db

                        procs = self.api.get_processes()
                        pids = [p["pid"] for p in procs]
                        self.assertIn(4321, pids)
                        target = next(p for p in procs if p["pid"] == 4321)
                        self.assertEqual(target["name"], "PID 4321")

    def test_get_io_rate_handles_oserror(self):
        with mock.patch("app.psutil.Process") as mock_p_cls:
            mock_proc = mock.MagicMock()
            mock_proc.io_counters.side_effect = OSError(299, "ReadProcessMemory failed")
            mock_p_cls.return_value = mock_proc
            rate = self.api._get_io_rate(1234)
            self.assertEqual(rate, 0.0)

    def test_get_connections_with_pids_handles_net_connections_oserror(self):
        with mock.patch("app.psutil.net_connections", side_effect=OSError(10022, "WSAEINVAL")):
            mock_p = mock.MagicMock()
            mock_p.net_connections.return_value = [mock.MagicMock()]
            with mock.patch("app.psutil.process_iter", return_value=[mock_p]):
                conns = self.api._get_connections_with_pids()
                self.assertEqual(conns, [mock_p])

    def test_delete_firewall_rule_case_insensitive(self):
        mock_rules = [{"name": "flowguard_block_chrome[11111111]", "active": True}]
        with mock.patch.object(self.api, "_run_netsh", return_value=(False, "Failed")):
            with mock.patch.object(self.api, "_load_flowguard_rules", return_value=mock_rules):
                # When rule_to_delete has different case but exists in active rules:
                ok, err = self.api._delete_firewall_rule("FlowGuard_Block_Chrome[11111111]")
                self.assertFalse(ok)
                self.assertEqual(err, "Failed")

                # When rule_to_delete is truly not in active rules:
                ok, err = self.api._delete_firewall_rule("FlowGuard_Block_Other[22222222]")
                self.assertTrue(ok)

    def test_is_lockdown_active_case_insensitive(self):
        mock_rules = [
            {"name": "flowguard_lockdown_out", "active": True},
            {"name": "flowguard_lockdown_in", "active": True}
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=mock_rules):
            self.assertTrue(self.api.is_lockdown_active())

    def test_get_system_tool_resolution(self):
        # Known Windows tools must resolve to absolute paths in System32 / SystemRoot
        netsh_path = app._get_system_tool('netsh')
        self.assertTrue(os.path.isabs(netsh_path))
        self.assertTrue(netsh_path.lower().endswith('netsh.exe'))
        self.assertTrue(os.path.isfile(netsh_path))

        explorer_path = app._get_system_tool('explorer')
        self.assertTrue(os.path.isabs(explorer_path))
        self.assertTrue(explorer_path.lower().endswith('explorer.exe'))
        self.assertTrue(os.path.isfile(explorer_path))

        ps_path = app._get_system_tool('powershell')
        self.assertTrue(os.path.isabs(ps_path))
        self.assertTrue(ps_path.lower().endswith('powershell.exe'))
        self.assertTrue(os.path.isfile(ps_path))

        # Unknown tool returns fallback name
        unknown = app._get_system_tool('unknown_tool_xyz')
        self.assertEqual(unknown, 'unknown_tool_xyz')

    def test_get_network_devices_ipv4_parsing_and_normalization(self):
        fake_arp_stdout = (
            "Interface: 192.168.1.100 --- 0x2\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           00-11-22-33-44-55     dynamic   \n"
            "  192.168.1.2\t\tAA:BB:CC:DD:EE:FF\t\tdynamisch\n"
            "  192.168.1.3           12-34-56-78-9a-bc     statisch  \n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static    \n"
            "  224.0.0.22            01-00-5e-00-00-16     static    \n"
            "  192.168.1.5           00-00-00-00-00-00     invalid   \n"
        )
        fake_res_arp = mock.MagicMock(stdout=fake_arp_stdout, returncode=0)
        fake_res_v6 = mock.MagicMock(stdout="", returncode=0)

        def fake_run(args, **kwargs):
            cmd = args[0].lower() if args else ""
            if "arp" in cmd:
                return fake_res_arp
            return fake_res_v6

        with mock.patch("subprocess.run", side_effect=fake_run):
            devices = self.api.get_network_devices()
            self.assertEqual(len(devices), 3)

            dev1 = next(d for d in devices if d["ip"] == "192.168.1.1")
            self.assertEqual(dev1["mac"], "00-11-22-33-44-55")
            self.assertEqual(dev1["type"], "Dynamic")

            dev2 = next(d for d in devices if d["ip"] == "192.168.1.2")
            self.assertEqual(dev2["mac"], "aa-bb-cc-dd-ee-ff")
            self.assertEqual(dev2["type"], "Dynamic")

            dev3 = next(d for d in devices if d["ip"] == "192.168.1.3")
            self.assertEqual(dev3["mac"], "12-34-56-78-9a-bc")
            self.assertEqual(dev3["type"], "Static")

    def test_get_network_devices_ipv6_parsing_and_filtering(self):
        fake_arp = mock.MagicMock(stdout="", returncode=0)
        fake_v6_stdout = (
            "Internet Address                              Physical Address   Type\n"
            "--------------------------------------------  -----------------  -----------\n"
            "fe80::1234:5678:9abc:def0                     a1-b2-c3-d4-e5-f6  Reachable\n"
            "2001:db8::1                                   a1:b2:c3:d4:e5:f7  Stale\n"
            "ff02::1                                       33-33-00-00-00-01  Permanent\n"
            "fe80::dead:beef                               00-00-00-00-00-00  Unreachable\n"
            "fe80::9999                                    12-34-56-78-90-ab  Nicht erreichbar\n"
            "fe80::8888                                    12-34-56-78-90-ac  Inaccessible\n"
            "::1                                           00-00-00-00-00-00  Permanent\n"
        )
        fake_v6 = mock.MagicMock(stdout=fake_v6_stdout, returncode=0)

        def fake_run(args, **kwargs):
            cmd = args[0].lower() if args else ""
            if "arp" in cmd:
                return fake_arp
            return fake_v6

        with mock.patch("subprocess.run", side_effect=fake_run):
            devices = self.api.get_network_devices()
            self.assertEqual(len(devices), 2)

            v6_1 = next(d for d in devices if d["ip"] == "fe80::1234:5678:9abc:def0")
            self.assertEqual(v6_1["mac"], "a1-b2-c3-d4-e5-f6")
            self.assertEqual(v6_1["type"], "IPv6 (Reachable)")

            v6_2 = next(d for d in devices if d["ip"] == "2001:db8::1")
            self.assertEqual(v6_2["mac"], "a1-b2-c3-d4-e5-f7")
            self.assertEqual(v6_2["type"], "IPv6 (Stale)")

    def test_get_network_devices_handles_timeout_and_oserror(self):
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd=["arp"], timeout=10)):
            devices = self.api.get_network_devices()
            self.assertEqual(devices, [])

        with mock.patch("subprocess.run", side_effect=OSError("Command failed")):
            devices = self.api.get_network_devices()
            self.assertEqual(devices, [])

    def test_handle_cli_args_help(self):
        with self.assertRaises(SystemExit) as cm:
            app.handle_cli_args(["--help"])
        self.assertEqual(cm.exception.code, 0)

        with self.assertRaises(SystemExit) as cm:
            app.handle_cli_args(["-h"])
        self.assertEqual(cm.exception.code, 0)

    def test_handle_cli_args_no_flags_returns_cleanly(self):
        # Should not raise SystemExit
        app.handle_cli_args([])

    def test_handle_cli_args_reset_lockdown_non_admin(self):
        with mock.patch.object(app.Api, "is_admin", return_value=False):
            with self.assertRaises(SystemExit) as cm:
                app.handle_cli_args(["--reset-lockdown"])
            self.assertEqual(cm.exception.code, 1)

    def test_handle_cli_args_reset_lockdown_success(self):
        with mock.patch.object(app.Api, "is_admin", return_value=True):
            with mock.patch.object(app.Api, "toggle_lockdown", return_value={"success": True, "lockdown": False}):
                with self.assertRaises(SystemExit) as cm:
                    app.handle_cli_args(["--reset-lockdown"])
                self.assertEqual(cm.exception.code, 0)

    def test_handle_cli_args_reset_lockdown_failure(self):
        with mock.patch.object(app.Api, "is_admin", return_value=True):
            with mock.patch.object(
                app.Api,
                "toggle_lockdown",
                return_value={"success": False, "error": "Rule delete failed"},
            ):
                with self.assertRaises(SystemExit) as cm:
                    app.handle_cli_args(["--reset-lockdown"])
                self.assertEqual(cm.exception.code, 1)

    def test_toggle_firewall_unblock_case_insensitive_legacy(self):
        legacy_md5 = app.Api._legacy_md5_digest(r"c:\chrome\chrome.exe")
        legacy_hashed_name = f"FlowGuard_Block_Chrome.exe[{legacy_md5}]"
        current_rules = [
            {"name": legacy_hashed_name, "active": True,
             "app_raw": "C:\\Chrome\\chrome.exe", "app": "c:\\chrome\\chrome.exe"},
            {"name": "FLOWGUARD_BLOCK_LEGACYAPP", "active": True,
             "app_raw": "", "app": ""},
        ]
        deleted_rules = []

        def fake_delete(rule_name):
            deleted_rules.append(rule_name)
            nonlocal current_rules
            current_rules = [r for r in current_rules if r["name"].lower() != rule_name.lower()]
            return True, ""

        with mock.patch.object(self.api, "is_admin", return_value=True):
            with mock.patch.object(self.api, "_load_flowguard_rules", side_effect=lambda **kw: list(current_rules)):
                with mock.patch.object(self.api, "_delete_firewall_rule", side_effect=fake_delete):
                    # Without path or rule_name, hashed rule must NOT be wildcard-deleted
                    refused = self.api.toggle_firewall("chrome.exe", path="", block=False)
                    self.assertFalse(refused.get("success"))
                    self.assertEqual(deleted_rules, [])

                    # With matching path, legacy 8-hex MD5 rule is matched & removed case-insensitively
                    res = self.api.toggle_firewall(
                        "chrome.exe", path=r"C:\Chrome\chrome.exe", block=False
                    )
                    self.assertTrue(res.get("success"), f"Failed: {res.get('error')}")
                    self.assertIn(legacy_hashed_name, deleted_rules)

                    # Explicit empty-App legacy rule can still be removed with path=""
                    res_legacy = self.api.toggle_firewall("LegacyApp", path="", block=False)
                    self.assertTrue(res_legacy.get("success"), f"Failed: {res_legacy.get('error')}")
                    self.assertIn("FLOWGUARD_BLOCK_LEGACYAPP", deleted_rules)

    def test_load_flowguard_rules_case_insensitive(self):
        fake_values = [
            ("Rule1", "v2.10|Action=Block|Active=TRUE|Dir=Out|Name=flowguard_lockdown_out|", 1),
            ("Rule2", "v2.10|Action=Block|Active=TRUE|Dir=In|Name=FLOWGUARD_LOCKDOWN_IN|", 1),
            ("Rule3", "v2.10|Action=Block|Active=TRUE|Dir=In|Name=SomeOtherApp_Rule|", 1),
        ]

        def fake_enum_value(key, index):
            if index < len(fake_values):
                return fake_values[index]
            raise OSError("No more values")

        self.api._invalidate_firewall_cache()
        with mock.patch("winreg.OpenKey", mock.MagicMock()):
            with mock.patch("winreg.EnumValue", side_effect=fake_enum_value):
                rules = self.api._load_flowguard_rules()
                names = [r["name"] for r in rules]
                self.assertIn("flowguard_lockdown_out", names)
                self.assertIn("FLOWGUARD_LOCKDOWN_IN", names)
                self.assertNotIn("SomeOtherApp_Rule", names)

    def test_get_stats_thread_safety(self):
        self.api.last_global_stats = app.NetTotals(1000, 1000)

        with app.get_db() as db:
            c = db.cursor()
            before_sent = c.execute("SELECT SUM(bytes_sent) FROM usage_history").fetchone()[0] or 0
            before_recv = c.execute("SELECT SUM(bytes_recv) FROM usage_history").fetchone()[0] or 0

        with mock.patch("app.get_network_totals", side_effect=[
            app.NetTotals(1500, 1500),
            app.NetTotals(2000, 2000),
        ]):
            res1 = self.api.get_stats()
            res2 = self.api.get_stats()
            self.assertEqual(res1["bytes_sent"], 1500)
            self.assertEqual(res2["bytes_sent"], 2000)

        with app.get_db() as db:
            c = db.cursor()
            after_sent = c.execute("SELECT SUM(bytes_sent) FROM usage_history").fetchone()[0] or 0
            after_recv = c.execute("SELECT SUM(bytes_recv) FROM usage_history").fetchone()[0] or 0
            self.assertEqual(after_sent - before_sent, 1000)
            self.assertEqual(after_recv - before_recv, 1000)

    def test_schema_migration_known_apps_without_path_column(self):
        """Regression test: migrating legacy known_apps table without path column should not raise OperationalError."""
        conn = sqlite3.connect(":memory:")
        c = conn.cursor()
        c.execute("CREATE TABLE known_apps (name TEXT PRIMARY KEY, first_seen REAL)")
        c.execute("INSERT INTO known_apps (name, first_seen) VALUES ('legacy_app.exe', 123456.7)")
        conn.commit()

        # Should execute cleanly without error
        app._migrate_known_apps_table(conn)

        cols = [col[1] for col in c.execute("PRAGMA table_info(known_apps)").fetchall()]
        self.assertIn("name", cols)
        self.assertIn("path", cols)
        self.assertIn("first_seen", cols)

        row = c.execute("SELECT name, path, first_seen FROM known_apps WHERE name='legacy_app.exe'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "legacy_app.exe")
        self.assertEqual(row[1], "")
        self.assertEqual(row[2], 123456.7)
        conn.close()

    def test_schema_migration_known_apps_without_first_seen_column(self):
        """Regression test: migrating known_apps without first_seen column must not raise OperationalError."""
        conn = sqlite3.connect(":memory:")
        c = conn.cursor()
        c.execute("CREATE TABLE known_apps (name TEXT PRIMARY KEY)")
        c.execute("INSERT INTO known_apps (name) VALUES ('ancient_app.exe')")
        conn.commit()

        app._migrate_known_apps_table(conn)

        cols = [col[1] for col in c.execute("PRAGMA table_info(known_apps)").fetchall()]
        self.assertIn("name", cols)
        self.assertIn("path", cols)
        self.assertIn("first_seen", cols)

        row = c.execute("SELECT name, path, first_seen FROM known_apps WHERE name='ancient_app.exe'").fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row[0], "ancient_app.exe")
        self.assertEqual(row[1], "")
        self.assertEqual(row[2], 0.0)
        conn.close()

    def test_get_firewall_rules_case_insensitive_prefix(self):
        """Regression test: get_firewall_rules should match block rules case-insensitively."""
        fake_rules = [
            {"name": "flowguard_block_chrome.exe_abc123", "app_raw": r"C:\chrome.exe", "active": True},
            {"name": "FLOWGUARD_BLOCK_FIREFOX.EXE_DEF456", "app_raw": r"C:\firefox.exe", "active": True},
            {"name": "FlowGuard_Block_Edge.exe_789ghi", "app_raw": r"C:\edge.exe", "active": True},
            {"name": "FlowGuard_Block_Inactive.exe_000000", "app_raw": r"C:\inactive.exe", "active": False},
            {"name": "OtherApp_Rule", "app_raw": r"C:\other.exe", "active": True},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=fake_rules):
            rules = self.api.get_firewall_rules()
            names = [r["name"] for r in rules]
            self.assertEqual(len(rules), 3)
            self.assertIn("flowguard_block_chrome.exe_abc123", names)
            self.assertIn("FLOWGUARD_BLOCK_FIREFOX.EXE_DEF456", names)
            self.assertIn("FlowGuard_Block_Edge.exe_789ghi", names)

    def test_handle_cli_args_help_takes_precedence_over_reset_lockdown(self):
        """Regression test: --help should display help and exit 0 even if --reset-lockdown is also passed."""
        with mock.patch("builtins.print") as mock_print:
            with self.assertRaises(SystemExit) as cm:
                app.handle_cli_args(["--reset-lockdown", "--help"])
            self.assertEqual(cm.exception.code, 0)
            printed_strings = [call[0][0] for call in mock_print.call_args_list if call[0]]
            self.assertTrue(any("Usage:" in s for s in printed_strings))
            self.assertFalse(any("Emergency Lockdown Reset" in s for s in printed_strings))

    def test_is_lockdown_active_single_pass(self):
        """Regression test: is_lockdown_active accurately identifies active inbound + outbound lockdown rules."""
        # Case 1: Both active -> True
        both = [
            {"name": "FlowGuard_Lockdown_In", "active": True},
            {"name": "FlowGuard_Lockdown_Out", "active": True},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=both):
            self.assertTrue(self.api.is_lockdown_active())

        # Case 2: Only outbound exists and is active -> False (both Out + In required)
        only_out = [
            {"name": "FlowGuard_Lockdown_Out", "active": True},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=only_out):
            self.assertFalse(self.api.is_lockdown_active())

        # Case 2b: Only inbound exists and is active -> False
        only_in = [
            {"name": "FlowGuard_Lockdown_In", "active": True},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=only_in):
            self.assertFalse(self.api.is_lockdown_active())

        # Case 3: Outbound active, but inbound exists and is inactive -> False
        out_active_in_inactive = [
            {"name": "FlowGuard_Lockdown_Out", "active": True},
            {"name": "FlowGuard_Lockdown_In", "active": False},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=out_active_in_inactive):
            self.assertFalse(self.api.is_lockdown_active())

        # Case 4: Inbound active, outbound inactive -> False
        in_active_out_inactive = [
            {"name": "FlowGuard_Lockdown_Out", "active": False},
            {"name": "FlowGuard_Lockdown_In", "active": True},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=in_active_out_inactive):
            self.assertFalse(self.api.is_lockdown_active())

    def test_is_lockdown_active_duplicate_rules(self):
        """Regression test: active lockdown rule should not be overridden by an inactive duplicate rule."""
        rules = [
            {"name": "FlowGuard_Lockdown_In", "active": True},
            {"name": "FlowGuard_Lockdown_Out", "active": True},
            {"name": "FlowGuard_Lockdown_Out", "active": False},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=rules):
            self.assertTrue(self.api.is_lockdown_active())

    def test_get_network_devices_ipv6_loopback_with_scope_id(self):
        """Regression test: loopback IPv6 address with scope id (e.g. ::1%1) should be filtered out."""
        fake_v6_stdout = (
            "Internet Address                              Physical Address   Type\n"
            "--------------------------------------------  -----------------  -----------\n"
            "::1%1                                         12-34-56-78-9a-bc  Reachable\n"
            "fe80::1234:5678:9abc:def0%12                 a1-b2-c3-d4-e5-f6  Reachable\n"
        )
        fake_arp = mock.MagicMock(stdout="", returncode=0)
        fake_v6 = mock.MagicMock(stdout=fake_v6_stdout, returncode=0)

        def fake_run(args, **kwargs):
            cmd = args[0].lower() if args else ""
            if "arp" in cmd:
                return fake_arp
            return fake_v6

        with mock.patch("subprocess.run", side_effect=fake_run):
            devices = self.api.get_network_devices()
            self.assertEqual(len(devices), 1)
            self.assertEqual(devices[0]["ip"], "fe80::1234:5678:9abc:def0%12")

    def test_wal_checkpoint_pragmas(self):
        """Verifies passive WAL checkpoint execution both directly and via Api."""
        with app.get_db() as conn:
            res = app._wal_checkpoint(conn)
            self.assertIsNotNone(res)
            self.assertEqual(len(res), 3)

        api_res = self.api.checkpoint_db()
        self.assertTrue(api_res.get("success"))
        self.assertIn("checkpoint", api_res)
        self.assertIsInstance(api_res["checkpoint"], list)
        self.assertEqual(len(api_res["checkpoint"]), 3)

    def test_periodic_wal_checkpoint_and_pruning(self):
        """Verifies that periodic maintenance in get_stats invokes _wal_checkpoint and _prune_usage_history."""
        self.api._last_prune = time.time() - 4000.0  # past 1 hour interval
        with mock.patch("app._wal_checkpoint") as mock_checkpoint, \
             mock.patch("app._prune_usage_history") as mock_prune:
            mock_checkpoint.return_value = (0, 0, 0)
            self.api.get_stats()
            self.assertTrue(mock_prune.called)
            self.assertTrue(mock_checkpoint.called)

    def test_firewall_event_listener_lifecycle_and_status(self):
        """Verifies that FirewallEventListener starts, reports status, dispatches debounced changes, and stops."""
        dispatches = []

        def callback():
            dispatches.append(time.time())

        listener = app.FirewallEventListener(on_change_callback=callback)
        listener.start()
        time.sleep(0.05)

        status = listener.get_status()
        self.assertTrue(status.get("active"))
        self.assertIn(status.get("mode"), ("eventlog", "registry"))
        self.assertEqual(status.get("events_received"), 0)

        # First dispatch should trigger callback immediately
        listener._dispatch_change()
        self.assertEqual(len(dispatches), 1)
        self.assertEqual(listener.get_status()["events_received"], 1)
        self.assertIsNotNone(listener.get_status()["last_event_time"])

        # Second dispatch within 250ms debounce window increments count but does not re-fire callback
        listener._dispatch_change()
        self.assertEqual(len(dispatches), 1)
        self.assertEqual(listener.get_status()["events_received"], 2)

        listener.stop()
        time.sleep(0.05)
        self.assertFalse(listener.get_status().get("active"))

    def test_api_firewall_listener_evaluates_js_and_invalidates_cache(self):
        """Verifies that on-firewall-change purges cached rules and triggers UI callback via evaluate_js."""
        app._FIREWALL_CACHE["value"] = [{"name": "CachedRule"}]
        app._FIREWALL_CACHE["time"] = time.time()

        mock_window = mock.MagicMock()
        self.api._set_window(mock_window)

        self.api._on_firewall_rule_change()

        # Cache must be invalidated
        self.assertIsNone(app._FIREWALL_CACHE["value"])
        self.assertEqual(app._FIREWALL_CACHE["time"], 0.0)

        # Window evaluate_js must be invoked
        mock_window.evaluate_js.assert_called_once()
        js_code = mock_window.evaluate_js.call_args[0][0]
        self.assertIn("window.FlowGuard.onFirewallChanged()", js_code)

    def test_firewall_listener_fallback_to_registry_when_eventlog_fails(self):
        """Verifies that FirewallEventListener falls back to registry notifications if EventLog subscription raises."""
        listener = app.FirewallEventListener()
        with mock.patch("app._HAS_WIN32EVTLOG", True), \
             mock.patch.object(listener, "_run_eventlog", side_effect=RuntimeError("EventLog unavailable")), \
             mock.patch.object(listener, "_run_registry") as mock_registry:
            listener._run()
            mock_registry.assert_called_once()

    def test_cli_conout_redirection_when_stdout_none(self):
        """Verifies that handle_cli_args safely handles sys.stdout and sys.stderr being None (windowed mode)."""
        orig_stdout = sys.stdout
        orig_stderr = sys.stderr
        try:
            sys.stdout = None
            sys.stderr = None
            with mock.patch("ctypes.windll.kernel32.AttachConsole", return_value=1):
                with self.assertRaises(SystemExit) as cm:
                    app.handle_cli_args(["--help"])
                self.assertEqual(cm.exception.code, 0)
        finally:
            sys.stdout = orig_stdout
            sys.stderr = orig_stderr

    def test_handle_cli_args_reset_lockdown_disables_listener(self):
        """Verifies that handle_cli_args starts Api with start_listener=False."""
        with mock.patch.object(app.Api, "is_admin", return_value=True):
            with mock.patch("app.Api") as mock_api_cls:
                mock_inst = mock.MagicMock()
                mock_inst.is_admin.return_value = True
                mock_inst.toggle_lockdown.return_value = {"success": True, "lockdown": False}
                mock_api_cls.return_value = mock_inst
                with self.assertRaises(SystemExit) as cm:
                    app.handle_cli_args(["--reset-lockdown"])
                self.assertEqual(cm.exception.code, 0)
                mock_api_cls.assert_called_once_with(start_listener=False)

    def test_firewall_cache_version_invalidation_race(self):
        """Verifies that an in-flight registry read does not overwrite a cache invalidation."""
        app._FIREWALL_CACHE["value"] = None
        app._FIREWALL_CACHE["version"] = 10
        stale_rules = [{"name": "FlowGuard_Block_Old[11111111]", "active": True}]

        # Simulate reader starting at version 10
        with app._FIREWALL_CACHE_LOCK:
            start_ver = app._FIREWALL_CACHE.get("version", 0)

        # Mutation invalidates cache and increments version
        self.api._invalidate_firewall_cache()
        self.assertEqual(app._FIREWALL_CACHE["version"], 11)
        self.assertIsNone(app._FIREWALL_CACHE["value"])

        # Stale reader finishes and tries to commit
        with app._FIREWALL_CACHE_LOCK:
            if app._FIREWALL_CACHE.get("version", 0) == start_ver:
                app._FIREWALL_CACHE["value"] = stale_rules

        # Stale rules should have been rejected
        self.assertIsNone(app._FIREWALL_CACHE["value"])

    def test_cleaner_scan_version_invalidation_race(self):
        """Verifies that clean_temp_files increments _scan_version so concurrent scans cannot cache stale data."""
        self.api._scan_version = 5
        self.api._scan_cache = (
            time.monotonic(),
            [{"id": "user_temp", "size_bytes": 1000, "file_count": 5, "paths": []}],
        )

        initial_ver = self.api._scan_version
        with mock.patch.object(self.api, "scan_temp_files", return_value=[]):
            self.api.clean_temp_files([])

        self.assertGreater(self.api._scan_version, initial_ver)
        self.assertIsNone(self.api._scan_cache)

    def test_save_prefs_rejects_nan_and_inf(self):
        """Verifies that NaN and Infinity in dataCapGB are normalized to 0.0 rather than polluting settings."""
        for bad_val in ("NaN", "nan", "Infinity", "-Infinity", float("nan"), float("inf")):
            res = self.api.save_prefs({"dataCapGB": bad_val})
            self.assertTrue(res.get("success"))
            loaded = self.api.get_prefs()
            self.assertEqual(loaded.get("dataCapGB"), "0.0")

    def test_seed_known_apps_deduplicates_pids(self):
        """Verifies that _seed_known_apps inspects each unique PID only once even with multiple sockets."""
        conn1 = mock.MagicMock()
        conn1.pid = 5555
        conn2 = mock.MagicMock()
        conn2.pid = 5555
        conn3 = mock.MagicMock()
        conn3.pid = 5555

        mock_proc = mock.MagicMock()
        mock_proc.name.return_value = "multi_conn.exe"
        mock_proc.exe.return_value = "C:\\multi_conn.exe"

        with mock.patch.object(self.api, "_get_connections_with_pids", return_value=[conn1, conn2, conn3]):
            with mock.patch("app.psutil.Process", return_value=mock_proc) as mock_psutil_proc:
                with mock.patch("app.get_db") as mock_db:
                    mock_conn = sqlite3.connect(":memory:")
                    app._create_tables(mock_conn)
                    mock_db.return_value.__enter__.return_value = mock_conn

                    self.api._seed_known_apps()

                    # Process(5555) must be called exactly once despite 3 sockets
                    self.assertEqual(mock_psutil_proc.call_count, 1)

    def test_firewall_event_listener_trailing_debounce_dispatch(self):
        """Verifies that event bursts trigger leading edge and schedule a trailing debounce dispatch."""
        dispatches = []
        listener = app.FirewallEventListener(on_change_callback=lambda: dispatches.append(time.time()))
        listener._debounce_window = 0.05  # 50ms for snappy test execution

        # First event fires immediately
        listener._dispatch_change()
        self.assertEqual(len(dispatches), 1)

        # Second event within window schedules trailing timer
        listener._dispatch_change()
        self.assertEqual(len(dispatches), 1)  # not fired yet

        # Wait for trailing timer to fire
        time.sleep(0.08)
        self.assertEqual(len(dispatches), 2)  # trailing call fired

        listener.stop()

    def test_firewall_listener_stop_cleans_handles_and_repeated_stops_safe(self):
        """Verifies that FirewallEventListener.stop() cancels timers and safely handles repeated calls."""
        listener = app.FirewallEventListener()
        listener.stop()
        # Second stop must be idempotent and safe
        listener.stop()
        self.assertFalse(listener.get_status().get("active"))

    def test_get_app_info_returns_version_and_db_path(self):
        info = self.api.get_app_info()
        self.assertEqual(info["version"], app.APP_VERSION)
        self.assertIn("db_path", info)
        self.assertIn("data_dir", info)
        self.assertIn("memory_fallback", info)
        self.assertEqual(info["platform"], sys.platform)

    def test_toggle_firewall_handles_none_or_empty_name(self):
        with mock.patch.object(self.api, "is_admin", return_value=True):
            res_none = self.api.toggle_firewall(None, sys.executable, True)
            self.assertFalse(res_none["success"])
            res_empty = self.api.toggle_firewall("   ", sys.executable, True)
            self.assertFalse(res_empty["success"])

    def test_parse_arp_output_localized_and_strict_ipv4(self):
        sample = (
            "Interface: 192.168.1.10 --- 0x5\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1           aa-bb-cc-dd-ee-ff     dinamico\n"
            "  192.168.1.2           11-22-33-44-55-66     estatico\n"
            "  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
            "  999.1.1.1             00-11-22-33-44-55     dynamic\n"
            "  9999.1.1.1            00-11-22-33-44-55     dynamic\n"
        )
        res = mock.Mock(stdout=sample)
        with mock.patch("app.subprocess.run", return_value=res):
            devices = self.api.get_network_devices()
        self.assertEqual(len(devices), 2)
        self.assertEqual(devices[0]["ip"], "192.168.1.1")
        self.assertEqual(devices[0]["type"], "Dynamic")
        self.assertEqual(devices[1]["ip"], "192.168.1.2")
        self.assertEqual(devices[1]["type"], "Static")

    def test_ping_via_ping_exe_localized_and_decimal_latency(self):
        sample = (
            "Respuesta desde 1.1.1.1: bytes=32 tiempo=14.5ms TTL=57\n"
            "Resposta de 1.1.1.1: bytes=32 tempo=12,5ms TTL=57\n"
        )
        res = mock.Mock(stdout=sample, returncode=0)
        with mock.patch("app.subprocess.run", return_value=res):
            out = self.api._ping_via_ping_exe("1.1.1.1", 2)
        self.assertTrue(out["success"])
        self.assertEqual(out["avg_ms"], 13.5)

    def test_get_stats_periodic_maintenance_on_zero_baseline(self):
        self.api.last_global_stats = app.NetTotals(0, 0)
        self.api._last_prune = 0
        with mock.patch("app.get_network_totals", return_value=app.NetTotals(0, 0)), \
             mock.patch("app._prune_usage_history") as mock_prune, \
             mock.patch("app._wal_checkpoint") as mock_cp:
            self.api.get_stats()
        mock_prune.assert_called_once()
        mock_cp.assert_called_once()

    def test_get_processes_includes_connection_counts(self):
        conns = [mock.Mock(pid=4242), mock.Mock(pid=4242), mock.Mock(pid=4242)]
        fake_proc = mock.Mock()
        fake_proc.name.return_value = "demo.exe"
        fake_proc.exe.return_value = r"C:\Apps\demo.exe"
        fake_proc.create_time.return_value = 1700000000.123
        with mock.patch.object(self.api, "_get_connections_with_pids", return_value=conns), \
             mock.patch.object(self.api, "_load_flowguard_rules", return_value=[]), \
             mock.patch.object(self.api, "_get_io_rate", return_value=10.0), \
             mock.patch("app.psutil.Process", return_value=fake_proc):
            procs = self.api.get_processes()
        self.assertEqual(len(procs), 1)
        self.assertEqual(procs[0]["pid"], 4242)
        self.assertEqual(procs[0]["connections"], 3)


class TestBuildScript(unittest.TestCase):
    def _create_temp_build_root(self, tmp_root):
        base = pathlib.Path(tmp_root)
        for name in build_exe.REQUIRED_ASSETS + ["app.py"]:
            (base / name).write_text("stub", encoding="utf-8")
        return base

    def test_required_assets_exist_and_omit_unused_logo(self):
        self.assertNotIn("logo.png", build_exe.REQUIRED_ASSETS)
        self.assertTrue(build_exe.check_assets())
        with tempfile.TemporaryDirectory() as other_cwd:
            orig_cwd = os.getcwd()
            try:
                os.chdir(other_cwd)
                self.assertTrue(build_exe.check_assets())
            finally:
                os.chdir(orig_cwd)

    def test_build_exe_includes_hidden_imports_noupx_and_checksum(self):
        """Verifies default build flags, BASE_DIR asset resolution, and SHA-256 generation."""
        with tempfile.TemporaryDirectory() as tmp_root:
            base = self._create_temp_build_root(tmp_root)
            dist_bin = base / "dist" / ("FlowGuard.exe" if sys.platform == "win32" else "FlowGuard")

            def fake_run(cmd, check=True):
                dist_bin.parent.mkdir(parents=True, exist_ok=True)
                dist_bin.write_bytes(b"flowguard-binary-payload")

            with mock.patch.object(build_exe, "BASE_DIR", base), \
                 mock.patch("build_exe.ensure_pyinstaller", return_value=True), \
                 mock.patch("subprocess.run", side_effect=fake_run) as mock_run, \
                 mock.patch.dict(os.environ, {"FLOWGUARD_SIGN_CERT": ""}):
                build_exe.build()

            cmd = mock_run.call_args[0][0]
            self.assertIn("--noupx", cmd)
            self.assertIn("--onefile", cmd)
            if sys.platform == "win32":
                self.assertIn("--uac-admin", cmd)
                self.assertIn("--hidden-import", cmd)
                self.assertIn("win32evtlog", cmd)
                self.assertIn("win32event", cmd)
            self.assertEqual(cmd[-1], str(base / "app.py"))
            self.assertFalse(any("logo.png" in str(arg) for arg in cmd))

            sha_file = pathlib.Path(f"{dist_bin}.sha256")
            self.assertTrue(sha_file.is_file())
            expected = hashlib.sha256(b"flowguard-binary-payload").hexdigest()
            self.assertEqual(
                sha_file.read_text(encoding="utf-8").strip(),
                f"{expected}  {dist_bin.name}",
            )

    def test_build_onedir_and_as_invoker_flags(self):
        with tempfile.TemporaryDirectory() as tmp_root:
            base = self._create_temp_build_root(tmp_root)
            with mock.patch.object(build_exe, "BASE_DIR", base), \
                 mock.patch("build_exe.ensure_pyinstaller", return_value=True), \
                 mock.patch("subprocess.run") as mock_run:
                build_exe.build(onedir=True, as_invoker=True)

            cmd = mock_run.call_args[0][0]
            self.assertIn("--noupx", cmd)
            self.assertNotIn("--onefile", cmd)
            self.assertNotIn("--uac-admin", cmd)

        parsed = build_exe.parse_args(["--onedir", "--as-invoker", "--auto-install"])
        self.assertTrue(parsed.onedir)
        self.assertTrue(parsed.as_invoker)
        self.assertTrue(parsed.auto_install)

    def test_ensure_pyinstaller_requires_explicit_auto_install(self):
        orig_import = __import__

        def fake_import(name, *args, **kwargs):
            if name == "PyInstaller":
                raise ImportError("missing")
            return orig_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=fake_import), \
             mock.patch("subprocess.run") as mock_run:
            self.assertFalse(build_exe.ensure_pyinstaller(auto_install=False))
            mock_run.assert_not_called()
            self.assertTrue(build_exe.ensure_pyinstaller(auto_install=True))
            mock_run.assert_called_once_with(
                [sys.executable, "-m", "pip", "install", build_exe.PINNED_PYINSTALLER],
                check=True,
            )

    def test_build_log_sanitization_and_optional_signing(self):
        with tempfile.TemporaryDirectory() as tmp_root:
            base = pathlib.Path(tmp_root)
            secret_dir = base / "dist"
            secret_dir.mkdir(parents=True, exist_ok=True)
            target_bin = secret_dir / "FlowGuard.exe"
            target_bin.write_bytes(b"exe")
            with mock.patch.object(build_exe, "BASE_DIR", base):
                cmd = [
                    sys.executable, "-m", "PyInstaller",
                    "--distpath", str(secret_dir),
                    "--add-data", f"{base / 'index.html'};.",
                    str(base / "app.py"),
                ]
                logged = build_exe._format_command_for_log(cmd, ";")
                self.assertNotIn(str(base), logged)
                self.assertIn("index.html;.", logged)
                self.assertIn("dist", logged)

            thumb = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
            with mock.patch.object(sys, "platform", "win32"), \
                 mock.patch("build_exe._find_signtool", return_value=r"C:\SDK\signtool.exe"), \
                 mock.patch("subprocess.run") as mock_sign_run, \
                 mock.patch.dict(os.environ, {
                     "FLOWGUARD_SIGN_CERT": thumb,
                     "FLOWGUARD_TIMESTAMP_URL": "http://timestamp.example",
                 }):
                self.assertTrue(build_exe._sign_binary(target_bin))
                sign_cmd = mock_sign_run.call_args[0][0]
                self.assertIn("/sha1", sign_cmd)
                self.assertIn(thumb, sign_cmd)
                self.assertIn("/tr", sign_cmd)

            with mock.patch.object(sys, "platform", "win32"), \
                 mock.patch("build_exe._find_signtool", return_value=None), \
                 mock.patch.dict(os.environ, {"FLOWGUARD_SIGN_CERT": thumb}):
                self.assertFalse(build_exe._sign_binary(target_bin))

            with mock.patch.object(sys, "platform", "win32"), \
                 mock.patch("build_exe._find_signtool", return_value="signtool.exe"), \
                 mock.patch.dict(os.environ, {"FLOWGUARD_SIGN_CERT": "not-a-cert-or-thumbprint"}):
                self.assertFalse(build_exe._sign_binary(target_bin))


if __name__ == "__main__":
    unittest.main()
