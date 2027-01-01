import csv
import ctypes
import http.client
import os
import re
import sqlite3
import struct
import sys
import tempfile
import threading
import unittest
import urllib.error
import zlib
from contextlib import closing
from pathlib import Path
from unittest import mock

import app


class TestLegacyDatabaseMigration(unittest.TestCase):
    def test_migration_keeps_committed_wal_rows(self):
        with tempfile.TemporaryDirectory() as root:
            install = Path(root, "install")
            data = Path(root, "data")
            install.mkdir()
            data.mkdir()
            source = install / "flowguard.db"
            with closing(sqlite3.connect(source)) as original:
                original.execute("CREATE TABLE records (value TEXT)")
                original.commit()
                original.execute("PRAGMA journal_mode=WAL")
                original.execute("PRAGMA wal_autocheckpoint=0")
                original.execute("INSERT INTO records VALUES ('committed')")
                original.commit()
                with mock.patch("app.get_app_dir", return_value=install), \
                     mock.patch("app.get_data_dir", return_value=data), \
                     mock.patch("app._DB_MEMORY_FALLBACK", False):
                    app._migrate_legacy_db()
                with closing(sqlite3.connect(data / "flowguard.db")) as migrated:
                    self.assertEqual(
                        migrated.execute("SELECT value FROM records").fetchall(),
                        [("committed",)],
                    )

    def test_migration_preserves_database_created_during_backup(self):
        with tempfile.TemporaryDirectory() as root:
            install = Path(root, "install")
            data = Path(root, "data")
            install.mkdir()
            data.mkdir()
            source = install / "flowguard.db"
            current = data / "flowguard.db"
            with closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE legacy (value TEXT)")
            connect = sqlite3.connect

            def connect_with_concurrent_startup(database, *args, **kwargs):
                if Path(str(database)).suffix == ".tmp":
                    with closing(connect(current)) as concurrent:
                        concurrent.execute("CREATE TABLE current (value TEXT)")
                return connect(database, *args, **kwargs)

            with mock.patch("app.get_app_dir", return_value=install), \
                 mock.patch("app.get_data_dir", return_value=data), \
                 mock.patch("app._DB_MEMORY_FALLBACK", False), \
                 mock.patch("app.sqlite3.connect", side_effect=connect_with_concurrent_startup):
                app._migrate_legacy_db()
            with closing(connect(current)) as db:
                self.assertIsNotNone(db.execute("SELECT name FROM sqlite_master WHERE name='current'").fetchone())
            self.assertTrue(source.exists())


class TestCleanerPaths(unittest.TestCase):
    def test_scan_and_clean_refuse_linked_roots_and_ancestors(self):
        with tempfile.TemporaryDirectory() as root:
            linked = os.path.join(root, "linked")
            child = os.path.join(linked, "temp")
            for path in (linked, child):
                with self.subTest(path=path), \
                     mock.patch("app._is_link_or_junction",
                                side_effect=lambda value: os.path.normcase(value)
                                == os.path.normcase(linked)), \
                     mock.patch("app.os.path.exists", return_value=True), \
                     mock.patch("app.os.walk", return_value=[]) as walk:
                    self.assertEqual(app.get_dir_stats(path), (0, 0, False))
                    self.assertEqual(app.clean_dir(path)[:2], (0, 0))
                    walk.assert_not_called()
                    self.assertTrue(app.clean_dir(path)[2])

    def test_cleaner_reports_directory_walk_error(self):
        def failed_walk(path, *, onerror=None, **kwargs):
            if onerror is not None:
                onerror(PermissionError("directory is unreadable"))
            return []

        with tempfile.TemporaryDirectory() as root, \
             mock.patch("app.os.walk", side_effect=failed_walk):
            _, count, errors = app.clean_dir(root)
        self.assertEqual(count, 0)
        self.assertTrue(any("directory is unreadable" in error for error in errors))


class TestFirewallReviewRegressions(unittest.TestCase):
    def setUp(self):
        self.api = app.Api.__new__(app.Api)

    def test_failed_lockdown_rollback_is_reported(self):
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_run_netsh",
                               side_effect=[(True, ""), (False, "inbound failed")]), \
             mock.patch.object(self.api, "_delete_firewall_rule",
                               return_value=(False, "rollback failed")):
            result = self.api.toggle_lockdown(True)
        self.assertFalse(result["success"])
        self.assertIn("rollback failed", result["error"])

    def test_enabling_lockdown_requires_both_rules(self):
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_run_netsh", return_value=(True, "")), \
             mock.patch.object(self.api, "_load_flowguard_rules", return_value=[
                 {"name": "FlowGuard_Lockdown_Out", "active": True},
             ]):
            self.assertFalse(self.api.toggle_lockdown(True)["success"])

    def test_disabling_lockdown_requires_both_rules_to_be_removed(self):
        for direction, active in (("In", True), ("Out", False)):
            with self.subTest(direction=direction, active=active), \
                 mock.patch.object(self.api, "is_admin", return_value=True), \
                 mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")), \
                 mock.patch.object(self.api, "_load_flowguard_rules", return_value=[
                     {"name": "FlowGuard_Lockdown_" + direction, "active": active},
                 ]):
                self.assertFalse(self.api.toggle_lockdown(False)["success"])

    def test_disabling_lockdown_does_not_verify_using_unreadable_registry(self):
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")), \
             mock.patch("app.winreg.OpenKey", side_effect=PermissionError("registry unavailable")):
            result = self.api.toggle_lockdown(False)
        self.assertFalse(result["success"])
        self.assertIn("registry unavailable", result["error"])

    def test_application_toggle_rejects_unmanaged_rule_name(self):
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_delete_firewall_rule",
                               return_value=(True, "")) as delete, \
             mock.patch.object(self.api, "_load_flowguard_rules", return_value=[]):
            result = self.api.toggle_firewall("Example", "", False, "Unmanaged test rule")
        self.assertFalse(result["success"])
        delete.assert_not_called()

    def test_unblocking_preserves_legacy_rule_for_another_executable(self):
        old_path = r"C:\Old\example.exe"
        new_path = r"C:\New\example.exe"
        legacy = {"name": "FlowGuard_Block_Example", "active": True,
                  "app": os.path.normcase(old_path)}
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_delete_firewall_rule",
                               return_value=(True, "")) as delete, \
             mock.patch.object(self.api, "_load_flowguard_rules", return_value=[legacy]):
            result = self.api.toggle_firewall("Example", new_path, False)
        self.assertTrue(result["success"])
        delete.assert_called_once_with(self.api._block_rule_name("Example", new_path))

    def test_blocking_stops_when_replacing_existing_rule_fails(self):
        with tempfile.TemporaryDirectory() as root:
            exe = Path(root) / "example.exe"
            exe.write_bytes(b"")
            with mock.patch.object(self.api, "is_admin", return_value=True), \
                 mock.patch.object(self.api, "_delete_firewall_rule",
                                   return_value=(False, "cannot replace rule")), \
                 mock.patch.object(self.api, "_run_netsh",
                                   return_value=(True, "")) as add, \
                 mock.patch.object(self.api, "_check_firewall_rule", return_value=True):
                result = self.api.toggle_firewall("Example", str(exe), True)
        self.assertFalse(result["success"])
        self.assertIn("cannot replace rule", result["error"])
        add.assert_not_called()


class TestFirewallListenerResources(unittest.TestCase):
    def test_registry_wait_timeout_does_not_register_again(self):
        listener = app.FirewallEventListener()
        kernel32 = mock.Mock()
        kernel32.CreateEventW.side_effect = [100, 101]
        kernel32.WaitForMultipleObjects.side_effect = [258, 258, 1, 0]
        advapi32 = mock.Mock()
        advapi32.RegNotifyChangeKeyValue.return_value = 0

        def fake_windll(name, **kwargs):
            return kernel32 if "kernel32" in str(name).lower() else advapi32

        with mock.patch("app.ctypes.WinDLL", side_effect=fake_windll), \
             mock.patch("app.winreg.OpenKey", return_value=102), \
             mock.patch("app.winreg.CloseKey"):
            listener._run_registry()
        self.assertEqual(advapi32.RegNotifyChangeKeyValue.call_count, 2)
        self.assertEqual(listener.events_received, 1)

    def test_failed_event_log_subscription_closes_both_handles(self):
        listener = app.FirewallEventListener()
        stop_handle, firewall_handle = mock.Mock(), mock.Mock()
        with mock.patch("app.win32event.CreateEvent",
                        side_effect=[stop_handle, firewall_handle]), \
             mock.patch("app.win32evtlog.EvtSubscribe", side_effect=OSError("unavailable")):
            with self.assertRaisesRegex(OSError, "unavailable"):
                listener._run_eventlog()
        stop_handle.Close.assert_called_once()
        firewall_handle.Close.assert_called_once()

    def test_event_log_subscribes_win10_ids_drains_evtnext_and_exits_on_wait_failed(self):
        listener = app.FirewallEventListener()
        for expected_id in (2004, 2005, 2006, 2097, 2052, 2059, 2099):
            self.assertIn(f"EventID={expected_id}", app._FIREWALL_EVENT_QUERY)

        stop_handle, firewall_handle = mock.Mock(), mock.Mock()
        sub_handle = mock.Mock()
        evt_obj = mock.Mock()
        wait_obj_1 = app.win32event.WAIT_OBJECT_0 + 1
        wait_failed = getattr(app.win32event, "WAIT_FAILED", 0xFFFFFFFF)
        with mock.patch("app.win32event.CreateEvent", side_effect=[stop_handle, firewall_handle]), \
             mock.patch("app.win32evtlog.EvtSubscribe", return_value=sub_handle), \
             mock.patch("app.win32event.WaitForMultipleObjects", side_effect=[wait_obj_1, wait_failed]), \
             mock.patch("app.win32evtlog.EvtNext", side_effect=[[evt_obj], []]), \
             mock.patch.object(listener, "_dispatch_change") as dispatch:
            listener._run_eventlog()

        evt_obj.Close.assert_called_once()
        dispatch.assert_called_once()
        sub_handle.Close.assert_called_once()
        stop_handle.Close.assert_called_once()
        firewall_handle.Close.assert_called_once()
        self.assertEqual(listener.get_status()["mode"], "disabled")


class TestUiServerAndBridgeSecurity(unittest.TestCase):
    def test_local_ui_server_allows_only_allowlisted_assets_and_validates_host(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "index.html").write_text("<html>ok</html>", encoding="utf-8")
            Path(root, "script.js").write_text("console.log(1);", encoding="utf-8")
            Path(root, "icon.ico").write_bytes(b"ICO")
            Path(root, "app.py").write_text("SECRET = 1", encoding="utf-8")
            Path(root, "secret.txt").write_text("private", encoding="utf-8")

            server, thread, token, port = app._start_local_ui_server(root)
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    conn.request("GET", f"/{token}/index.html", headers={"Host": f"127.0.0.1:{port}"})
                    resp = conn.getresponse()
                    body = resp.read()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(body, b"<html>ok</html>")
                    csp = resp.getheader("Content-Security-Policy") or ""
                    self.assertIn("default-src 'none'", csp)
                    self.assertIn("frame-ancestors 'none'", csp)
                    self.assertIn("connect-src 'none'", csp)
                    self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(resp.getheader("X-Frame-Options"), "DENY")
                    self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
                    self.assertEqual(resp.getheader("Cache-Control"), "no-store")

                    conn.request("GET", f"/{token}/icon.ico", headers={"Host": f"127.0.0.1:{port}"})
                    ico_resp = conn.getresponse()
                    self.assertEqual(ico_resp.read(), b"ICO")
                    self.assertEqual(ico_resp.status, 200)
                    self.assertEqual(ico_resp.getheader("Content-Type"), "image/x-icon")

                    conn.request("HEAD", f"/{token}/script.js", headers={"Host": f"localhost:{port}"})
                    head_resp = conn.getresponse()
                    self.assertEqual(head_resp.read(), b"")
                    self.assertEqual(head_resp.status, 200)

                    for bad_path in (f"/{token}/app.py", f"/{token}/secret.txt", "/badtoken/index.html"):
                        conn.request("GET", bad_path, headers={"Host": f"127.0.0.1:{port}"})
                        r404 = conn.getresponse()
                        r404.read()
                        self.assertEqual(r404.status, 404, msg=bad_path)

                    conn.request("GET", f"/{token}/index.html", headers={"Host": f"evil.example:{port}"})
                    r403 = conn.getresponse()
                    r403.read()
                    self.assertEqual(r403.status, 403)
                finally:
                    conn.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)

    def test_js_bridge_exposes_only_safe_allowlisted_methods_and_hides_api(self):
        fake_api = mock.MagicMock()
        fake_api.get_firewall_health.return_value = {"healthy": True, "warnings": []}
        bridge = app.JsBridge(fake_api)

        public_methods = {m for m in dir(bridge) if not m.startswith("_")}
        expected_methods = {
            "is_admin", "get_processes", "kill_process", "get_process_connections",
            "is_lockdown_active", "toggle_lockdown", "get_firewall_rules",
            "get_firewall_health", "toggle_firewall", "get_stats", "get_app_info",
            "get_prefs", "save_prefs", "get_period_totals", "get_usage_history",
            "export_usage_csv", "get_network_devices", "scan_temp_files",
            "clean_temp_files", "get_running_processes", "open_file_location",
            "speed_test", "ping_host", "is_startup_enabled", "set_startup",
        }
        self.assertEqual(public_methods, expected_methods)
        self.assertNotIn("checkpoint_db", public_methods)
        self.assertFalse(hasattr(bridge, "_api"))
        self.assertFalse(hasattr(bridge, "__dict__"))
        self.assertEqual(bridge.get_firewall_health(), {"healthy": True, "warnings": []})

    def test_start_app_configures_webview_settings_and_origin_guard(self):
        orig_settings = dict(app.webview.settings)
        self.addCleanup(app.webview.settings.update, orig_settings)

        class _EventSlot:
            def __init__(self):
                self.handlers = []

            def __iadd__(self, fn):
                self.handlers.append(fn)
                return self

        fake_slot = _EventSlot()
        fake_gui = mock.Mock()
        fake_window = mock.Mock()
        fake_window.uid = "win-1"
        fake_window.gui = fake_gui
        fake_window.events = mock.Mock(before_load=fake_slot)
        fake_window._functions = {"is_admin": lambda: True}
        fake_api = mock.Mock()
        fake_server = mock.Mock()
        fake_thread = mock.Mock()
        fake_thread.is_alive.return_value = False

        with tempfile.TemporaryDirectory() as data_dir, \
             mock.patch("app.Api", return_value=fake_api), \
             mock.patch("app.get_data_dir", return_value=data_dir), \
             mock.patch("app._start_local_ui_server", return_value=(fake_server, fake_thread, "tok123", 54321)), \
             mock.patch("app.webview.create_window", return_value=fake_window) as create_win, \
             mock.patch("app.webview.start") as mock_start:
            app.start_app()

        _, start_kwargs = mock_start.call_args
        expected_ico = os.path.join(os.path.dirname(os.path.abspath(app.__file__)), "icon.ico")
        self.assertEqual(start_kwargs.get("icon"), expected_ico if os.path.isfile(expected_ico) else None)

        self.assertFalse(app.webview.settings["ALLOW_FILE_URLS"])
        self.assertFalse(app.webview.settings["ALLOW_DOWNLOADS"])
        self.assertTrue(app.webview.settings["OPEN_EXTERNAL_LINKS_IN_BROWSER"])

        create_args, create_kwargs = create_win.call_args
        self.assertEqual(create_args[1], "http://127.0.0.1:54321/tok123/index.html")
        self.assertIsInstance(create_kwargs["js_api"], app.JsBridge)
        fake_window._js_api = create_kwargs["js_api"]

        self.assertEqual(len(fake_slot.handlers), 1)
        guard = fake_slot.handlers[0]
        fake_gui.get_current_url.return_value = "http://127.0.0.1:54321/tok123/index.html"
        guard(fake_window)
        self.assertIsNotNone(fake_window._js_api)
        self.assertIn("is_admin", fake_window._functions)

        fake_gui.get_current_url.return_value = "https://evil.example/payload.html"
        guard(fake_window)
        self.assertIsNone(fake_window._js_api)
        self.assertEqual(fake_window._functions, {})

        fake_api._set_window.assert_any_call(None)
        fake_api.stop_firewall_listener.assert_called_once()
        fake_server.shutdown.assert_called_once()
        fake_server.server_close.assert_called_once()

    def test_on_firewall_rule_change_uses_run_js_for_real_webview_window(self):
        api = app.Api.__new__(app.Api)
        api._window = None
        api._ui_notify_lock = threading.Lock()
        api._ui_notify_pending = False

        called = threading.Event()
        real_win = mock.MagicMock(spec=app.webview.Window)
        real_win.run_js.side_effect = lambda _js: called.set()
        api._set_window(real_win)

        api._on_firewall_rule_change()
        self.assertTrue(called.wait(timeout=2.0))
        real_win.run_js.assert_called_once()
        real_win.evaluate_js.assert_not_called()


class TestFirewallHardeningRegressions(unittest.TestCase):
    def setUp(self):
        self.api = app.Api.__new__(app.Api)
        self.api._invalidate_firewall_cache()
        self.addCleanup(self.api._invalidate_firewall_cache)

    def test_load_flowguard_rules_parses_fields_and_skips_cache_on_oserror(self):
        raw_val = (
            "v2.10|Action=Allow|Active=TRUE|Dir=In|Profile=Public|Profile=Private|"
            "Svc=BITS|AppPkgId=S-1-15-2-1|Name=FlowGuard_Test|"
        )
        with mock.patch("app.winreg.OpenKey", mock.MagicMock()), \
             mock.patch("app.winreg.EnumValue", side_effect=[("R1", raw_val, 1), OSError(259, "no more")]):
            rules = self.api._load_flowguard_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["action"], "allow")
        self.assertEqual(rules[0]["dir"], "in")
        self.assertEqual(rules[0]["profile"], "public,private")
        self.assertEqual(rules[0]["svc"], "BITS")
        self.assertEqual(rules[0]["app_pkg_id"], "S-1-15-2-1")

        self.api._invalidate_firewall_cache()
        with mock.patch("app.winreg.OpenKey", side_effect=OSError("access denied")):
            rules_err = self.api._load_flowguard_rules(force=False)
        self.assertEqual(rules_err, [])
        self.assertIsNone(app._FIREWALL_CACHE["value"])

    def test_is_lockdown_active_rejects_allow_scoped_app_svc_and_partial_rules(self):
        invalid_pairs = [
            [
                {"name": "FlowGuard_Lockdown_Out", "active": True, "action": "allow", "dir": "out"},
                {"name": "FlowGuard_Lockdown_In", "active": True, "action": "block", "dir": "in"},
            ],
            [
                {"name": "FlowGuard_Lockdown_Out", "active": True, "profile": "public", "dir": "out"},
                {"name": "FlowGuard_Lockdown_In", "active": True, "profile": "any", "dir": "in"},
            ],
            [
                {"name": "FlowGuard_Lockdown_Out", "active": True, "app": r"c:\app.exe"},
                {"name": "FlowGuard_Lockdown_In", "active": True},
            ],
            [
                {"name": "FlowGuard_Lockdown_Out", "active": True, "svc": "BITS"},
                {"name": "FlowGuard_Lockdown_In", "active": True},
            ],
            [
                {"name": "FlowGuard_Lockdown_Out", "active": True, "app_pkg_id": "S-1-15"},
                {"name": "FlowGuard_Lockdown_In", "active": True},
            ],
        ]
        for rules in invalid_pairs:
            with mock.patch.object(self.api, "_load_flowguard_rules", return_value=rules):
                self.assertFalse(self.api.is_lockdown_active(), msg=str(rules))

        valid_multi = [
            {"name": "FlowGuard_Lockdown_Out", "active": True, "action": "block",
             "dir": "out", "profile": "domain,private,public"},
            {"name": "FlowGuard_Lockdown_In", "active": True, "action": "block",
             "dir": "in", "profile": "any"},
        ]
        with mock.patch.object(self.api, "_load_flowguard_rules", return_value=valid_multi):
            self.assertTrue(self.api.is_lockdown_active())

    def test_toggle_lockdown_cleans_stale_rolls_back_both_and_returns_warnings(self):
        stale = [{"name": "FlowGuard_Lockdown_Out", "active": True}]
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_safe_load_rules", return_value=stale), \
             mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")) as mock_del, \
             mock.patch.object(self.api, "_run_netsh", return_value=(True, "")) as mock_netsh, \
             mock.patch.object(self.api, "is_lockdown_active", return_value=True), \
             mock.patch.object(self.api, "get_firewall_health", return_value={"warnings": ["Public disabled"]}):
            res = self.api.toggle_lockdown(True)
        self.assertTrue(res["success"])
        self.assertEqual(res["warnings"], ["Public disabled"])
        mock_del.assert_called_once_with("FlowGuard_Lockdown_Out")
        self.assertIn("profile=any", mock_netsh.call_args_list[0][0][0])
        self.assertIn("profile=any", mock_netsh.call_args_list[1][0][0])

        # Failed verification rolls back BOTH Out and In rules
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch.object(self.api, "_safe_load_rules", return_value=[]), \
             mock.patch.object(self.api, "_run_netsh", return_value=(True, "")), \
             mock.patch.object(self.api, "is_lockdown_active", return_value=False), \
             mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")) as rollback_del:
            res_fail = self.api.toggle_lockdown(True)
        self.assertFalse(res_fail["success"])
        self.assertEqual(
            [c[0][0] for c in rollback_del.call_args_list],
            ["FlowGuard_Lockdown_Out", "FlowGuard_Lockdown_In"],
        )

    def test_get_firewall_health_reports_disabled_profiles_gpo_and_stopped_services(self):
        def fake_open(root, subkey):
            cm = mock.MagicMock()
            cm.__enter__.return_value = subkey
            return cm

        def fake_query(subkey, val_name):
            if subkey.endswith("PublicProfile") and "Policies" not in subkey and val_name == "EnableFirewall":
                return (0, 4)
            if "Policies" in subkey and subkey.endswith("DomainProfile") and val_name == "AllowLocalFirewallRules":
                return (0, 4)
            if "Policies" not in subkey and val_name == "EnableFirewall":
                return (1, 4)
            raise OSError("not present")

        def fake_service(name):
            svc = mock.Mock()
            svc.status.return_value = "stopped" if name == "MpsSvc" else "running"
            return svc

        with mock.patch("app.winreg.OpenKey", side_effect=fake_open), \
             mock.patch("app.winreg.QueryValueEx", side_effect=fake_query), \
             mock.patch("app.psutil.win_service_get", side_effect=fake_service):
            health = self.api.get_firewall_health()
        self.assertFalse(health["healthy"])
        self.assertTrue(health["gpo_blocks_local"])
        self.assertFalse(health["profiles"]["PublicProfile"]["enabled"])
        self.assertEqual(health["services"]["MpsSvc"], "stopped")
        self.assertTrue(any("Public" in w for w in health["warnings"]))
        self.assertTrue(any("AllowLocalFirewallRules=0" in w for w in health["warnings"]))
        self.assertTrue(any("MpsSvc" in w for w in health["warnings"]))

    def test_toggle_firewall_rejects_bad_inputs_svchost_and_wildcard_delete(self):
        with tempfile.TemporaryDirectory() as root:
            svchost = Path(root) / "svchost.exe"
            svchost.write_bytes(b"")
            subdir = Path(root) / "folder"
            subdir.mkdir()

            with mock.patch.object(self.api, "is_admin", return_value=True):
                for bad_rule in ("FlowGuard_Block_Bad;dir", "FlowGuard_Block_" + ("a" * 120), "FlowGuard_Block_   "):
                    res = self.api.toggle_firewall("Example", "", False, rule_name=bad_rule)
                    self.assertFalse(res["success"], msg=bad_rule)

                bad_paths = (
                    r"\\server\share\app.exe",
                    "relative.exe",
                    str(subdir),
                    str(Path(root) / "missing.exe"),
                )
                for bad_path in bad_paths:
                    res = self.api.toggle_firewall("Example", bad_path, True)
                    self.assertFalse(res["success"], msg=bad_path)

                svchost_res = self.api.toggle_firewall("svchost.exe", str(svchost), True)
                self.assertFalse(svchost_res["success"])
                self.assertIn("svchost.exe", svchost_res["error"])

    def test_toggle_firewall_adds_out_and_in_rules_and_deduplicates_list(self):
        with tempfile.TemporaryDirectory() as root:
            exe = Path(root) / "app.exe"
            exe.write_bytes(b"")
            canon_exe = os.path.realpath(os.path.normpath(str(exe)))
            rule_name = self.api._block_rule_name("App", canon_exe)

            # If dir=in fails after dir=out succeeds, rollback deletes rule
            with mock.patch.object(self.api, "is_admin", return_value=True), \
                 mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")) as mock_del, \
                 mock.patch.object(self.api, "_run_netsh", side_effect=[(True, ""), (False, "in failed")]):
                res = self.api.toggle_firewall("App", str(exe), True)
            self.assertFalse(res["success"])
            self.assertIn("in failed", res["error"])
            self.assertEqual([c[0][0] for c in mock_del.call_args_list], [rule_name, rule_name])

            # Verification requires both dir=out and dir=in when directions exist
            only_out = [{"name": rule_name, "active": True, "action": "block", "dir": "out"}]
            with mock.patch.object(self.api, "is_admin", return_value=True), \
                 mock.patch.object(self.api, "_delete_firewall_rule", return_value=(True, "")), \
                 mock.patch.object(self.api, "_run_netsh", return_value=(True, "")), \
                 mock.patch.object(self.api, "_safe_load_rules", return_value=only_out):
                res_partial = self.api.toggle_firewall("App", str(exe), True)
            self.assertFalse(res_partial["success"])

            # get_firewall_rules deduplicates Out+In pair and skips allow rules
            paired = [
                {"name": rule_name, "active": True, "action": "block", "dir": "out",
                 "app_raw": str(exe), "app": str(exe).lower()},
                {"name": rule_name, "active": True, "action": "block", "dir": "in",
                 "app_raw": str(exe), "app": str(exe).lower()},
                {"name": "FlowGuard_Block_Allowed[12345678]", "active": True, "action": "allow", "dir": "out",
                 "app_raw": str(exe), "app": str(exe).lower()},
            ]
            with mock.patch.object(self.api, "_load_flowguard_rules", return_value=paired):
                listed = self.api.get_firewall_rules()
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["name"], rule_name)


class TestBackendSecurityRegressions(unittest.TestCase):
    def setUp(self):
        self.api = app.Api.__new__(app.Api)
        self.api._scan_lock = threading.Lock()
        self.api._scan_cache = None
        self.api._scan_ttl = 45.0
        self.api._scan_version = 0

    def test_get_system_tool_uses_win32_dirs_and_raises_when_missing(self):
        with tempfile.TemporaryDirectory() as root:
            with mock.patch("app._get_windows_dir", return_value=root), \
                 mock.patch("app._get_system_dir", return_value=os.path.join(root, "System32")):
                with self.assertRaises(FileNotFoundError):
                    app._get_system_tool("netsh")
                self.assertEqual(app._get_system_tool("unknown_custom_tool"), "unknown_custom_tool")

    def test_is_link_or_junction_fails_closed_and_clean_dir_protects_subtrees(self):
        with mock.patch("app.os.lstat", side_effect=OSError("unreadable")):
            self.assertTrue(app._is_link_or_junction(r"C:\Temp\x"))

        with tempfile.TemporaryDirectory() as root:
            sample = Path(root) / "real.txt"
            sample.write_text("x", encoding="utf-8")
            with mock.patch("app._win32_is_reparse_or_fail", return_value=True):
                self.assertTrue(app._is_link_or_junction(str(sample)))

            for protected in (
                r"\\server\share\temp",
                r"\\?\C:\Temp",
                str(Path(root) / "does_not_exist"),
                r"C:\Windows\SysWOW64\temp",
                r"C:\Windows\WinSxS\temp",
                r"C:\Program Files\SomeApp",
                r"C:\ProgramData\SomeApp",
            ):
                sz, cnt, errs = app.clean_dir(protected)
                self.assertEqual((sz, cnt), (0, 0), msg=protected)
                self.assertTrue(errs, msg=protected)

            with mock.patch("app.get_data_dir", return_value=root):
                sub = Path(root) / "sub"
                sub.mkdir()
                sz, cnt, errs = app.clean_dir(str(sub))
                self.assertEqual((sz, cnt), (0, 0))
                self.assertTrue(errs)

            # Hardlink / lstat failure in clean_dir must fail closed and avoid chmod
            hardlink_file = Path(root) / "hardlink.tmp"
            hardlink_file.write_text("data", encoding="utf-8")
            fake_stat = mock.Mock(st_mode=0o100644, st_file_attributes=0, st_reparse_tag=0, st_nlink=2, st_size=4)
            with mock.patch("app._has_linked_path_component", return_value=False), \
                 mock.patch("app._is_link_or_junction", return_value=False), \
                 mock.patch("app.os.lstat", return_value=fake_stat), \
                 mock.patch("app.os.remove", side_effect=PermissionError("locked")), \
                 mock.patch("app.os.chmod") as mock_chmod:
                _sz, del_cnt, del_errs = app.clean_dir(root)
            self.assertEqual(del_cnt, 0)
            self.assertTrue(del_errs)
            mock_chmod.assert_not_called()

    def test_temp_scan_defaults_opt_in_and_scopes_explorer_cache(self):
        with tempfile.TemporaryDirectory() as root:
            fake_temp = Path(root, "Temp")
            fake_local = Path(root, "LocalAppData")
            fake_appdata = Path(root, "AppData")
            fake_sysroot = Path(root, "Windows")
            explorer_dir = fake_local / "Microsoft" / "Windows" / "Explorer"
            for d in (
                fake_temp,
                fake_sysroot / "SoftwareDistribution" / "Download",
                fake_sysroot / "Logs",
                fake_sysroot / "Prefetch",
                fake_appdata / "Microsoft" / "Windows" / "Recent",
                explorer_dir,
            ):
                d.mkdir(parents=True, exist_ok=True)
            (fake_temp / "a.tmp").write_bytes(b"1234")
            (fake_sysroot / "SoftwareDistribution" / "Download" / "wu.bin").write_bytes(b"123")
            (fake_sysroot / "Logs" / "app.log").write_bytes(b"123")
            (fake_sysroot / "Prefetch" / "APP.pf").write_bytes(b"123")
            (fake_appdata / "Microsoft" / "Windows" / "Recent" / "doc.lnk").write_bytes(b"123")
            (explorer_dir / "thumbcache_256.db").write_bytes(b"12345")
            (explorer_dir / "iconcache_32.db").write_bytes(b"12345")
            keep_file = explorer_dir / "keep_me.txt"
            keep_file.write_text("keep", encoding="utf-8")

            env_overrides = {
                "TEMP": str(fake_temp),
                "TMP": str(fake_temp),
                "LOCALAPPDATA": str(fake_local),
                "APPDATA": str(fake_appdata),
                "SystemRoot": str(fake_sysroot),
            }
            with mock.patch.dict(os.environ, env_overrides), \
                 mock.patch("app.get_recycle_bin_info", return_value=(0, 0)):
                cats = {c["id"]: c for c in self.api.scan_temp_files()}
                for opt_in in ("win_update_cache", "win_logs_dumps", "dx_thumb_cache", "prefetch", "recent_files"):
                    self.assertIn(opt_in, cats)
                    self.assertFalse(cats[opt_in]["checked"], msg=opt_in)
                self.assertEqual(cats["dx_thumb_cache"]["file_count"], 2)

                res = self.api.clean_temp_files(["dx_thumb_cache"])
                self.assertTrue(res["success"])
                self.assertEqual(res["deleted_files"], 2)
                self.assertTrue(keep_file.exists())
                self.assertFalse((explorer_dir / "thumbcache_256.db").exists())

            # Scan cache must still be invalidated if clean_dir raises
            self.api._scan_cache = (1e12, [{"id": "user_temp", "paths": [str(fake_temp)]}])
            ver_before = self.api._scan_version
            with mock.patch("app.clean_dir", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    self.api.clean_temp_files(["user_temp"])
            self.assertIsNone(self.api._scan_cache)
            self.assertGreater(self.api._scan_version, ver_before)

    def test_open_file_location_rejects_unc_relative_and_uses_safe_launchers(self):
        for bad in ("relative.txt", r"\\server\share\file.txt", r"\\?\C:\file.txt", ""):
            self.assertFalse(self.api.open_file_location(bad)["success"], msg=bad)

        with tempfile.TemporaryDirectory() as root:
            normal = Path(root) / "plain.txt"
            comma_file = Path(root) / "hello,world.txt"
            normal.write_text("a", encoding="utf-8")
            comma_file.write_text("b", encoding="utf-8")

            with mock.patch("app._get_system_tool", return_value=r"C:\Windows\explorer.exe"), \
                 mock.patch("app.subprocess.Popen") as mock_popen, \
                 mock.patch.object(self.api, "_open_folder_select_win32", return_value=True) as mock_select:
                self.assertTrue(self.api.open_file_location(root)["success"])
                self.assertEqual(mock_popen.call_args[0][0], [r"C:\Windows\explorer.exe", os.path.realpath(root)])

                self.assertTrue(self.api.open_file_location(str(normal))["success"])
                self.assertEqual(
                    mock_popen.call_args[0][0],
                    [r"C:\Windows\explorer.exe", "/select," + os.path.realpath(str(normal))],
                )

                mock_popen.reset_mock()
                self.assertTrue(self.api.open_file_location(str(comma_file))["success"])
                mock_select.assert_called_once_with(os.path.realpath(str(comma_file)))
                mock_popen.assert_not_called()

    def test_kill_process_verifies_identity_access_denied_and_protections(self):
        fake_proc = mock.MagicMock()
        fake_proc.ppid.return_value = 99999
        fake_proc.parents.return_value = []
        fake_proc.name.return_value = "other.exe"
        fake_proc.create_time.return_value = 1000.0
        fake_proc.exe.return_value = r"C:\Apps\other.exe"

        with mock.patch("app.psutil.Process", return_value=fake_proc):
            res_name = self.api.kill_process(4242, expected_name="target.exe", expected_create_time=1000.0)
            self.assertFalse(res_name["success"])
            self.assertIn("mismatch", res_name["error"].lower())

            fake_proc.name.return_value = "target.exe"
            res_ct = self.api.kill_process(4242, expected_name="target.exe", expected_create_time=2000.0)
            self.assertFalse(res_ct["success"])
            self.assertIn("creation time", res_ct["error"].lower())

            fake_proc.exe.side_effect = app.psutil.AccessDenied()
            res_denied = self.api.kill_process(4242, expected_name="target.exe", expected_create_time=1000.0)
            self.assertFalse(res_denied["success"])
            self.assertIn("access denied", res_denied["error"].lower())
            fake_proc.terminate.assert_not_called()

            fake_proc.exe.side_effect = None
            fake_proc.name.return_value = "MsMpEng.exe"
            fake_proc.exe.return_value = r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe"
            res_sec = self.api.kill_process(4242)
            self.assertFalse(res_sec["success"])
            self.assertIn("protected", res_sec["error"].lower())

            fake_proc.name.return_value = "child.exe"
            fake_proc.ppid.return_value = os.getpid()
            res_child = self.api.kill_process(4242)
            self.assertFalse(res_child["success"])
            self.assertIn("child", res_child["error"].lower())

        with mock.patch("app._get_windows_dir", return_value=r"C:\Windows"):
            self.assertFalse(self.api._is_system_process("svchost.exe", r"C:\Temp\svchost.exe", pid=4242))
            self.assertTrue(
                self.api._is_system_process("svchost.exe", r"C:\Windows\System32\svchost.exe", pid=4242)
            )

    def test_speed_test_blocks_non_https_and_private_redirects(self):
        handler = app.Api._SafeHttpsRedirectHandler()
        req = mock.Mock(full_url="https://speed.cloudflare.com/__down?bytes=10")
        for bad_target in (
            "http://example.com/file",
            "https://127.0.0.1/payload",
            "https://10.0.0.5/payload",
            "https://169.254.169.254/latest/meta-data",
        ):
            with self.assertRaises(urllib.error.URLError, msg=bad_target):
                handler.redirect_request(req, None, 302, "Found", {}, bad_target)

        private_addrinfo = [(2, 1, 6, "", ("192.168.1.50", 443))]
        with mock.patch("app.socket.getaddrinfo", return_value=private_addrinfo):
            with self.assertRaises(urllib.error.URLError):
                handler.redirect_request(req, None, 302, "Found", {}, "https://internal.example/data")

    def test_ping_host_rejects_non_ascii_and_stops_on_zero_powershell_count(self):
        for bad_host in ("\u0661.\u0661.\u0661.\u0661", "1.1.1.1\n", "-n"):
            res = self.api.ping_host(bad_host)
            self.assertFalse(res["success"], msg=repr(bad_host))

        ps_zero = mock.MagicMock(stdout="Count=0;Avg=;Min=;Max=\n", returncode=0)
        ps_path = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        with mock.patch("app._get_system_tool", return_value=ps_path), \
             mock.patch("app.subprocess.run", return_value=ps_zero), \
             mock.patch.object(self.api, "_ping_via_ping_exe") as ping_fallback:
            res = self.api.ping_host("192.0.2.1", count=4)
        self.assertFalse(res["success"])
        self.assertEqual(res["loss_pct"], 100)
        ping_fallback.assert_not_called()

    def test_legacy_db_migration_rejects_triggers_and_views_and_cleans_sidecars(self):
        with tempfile.TemporaryDirectory() as root:
            install = Path(root, "install")
            data = Path(root, "data")
            install.mkdir()
            data.mkdir()
            source = install / "flowguard.db"
            with closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE t (x TEXT)")
                db.execute("CREATE TRIGGER evil_trig AFTER INSERT ON t BEGIN SELECT 1; END;")
                db.commit()

            with mock.patch("app.get_app_dir", return_value=install), \
                 mock.patch("app.get_data_dir", return_value=data), \
                 mock.patch("app._DB_MEMORY_FALLBACK", False):
                app._migrate_legacy_db()
            self.assertFalse((data / "flowguard.db").exists())
            self.assertTrue(source.exists())

            # Clean DB with -wal and -shm sidecars migrates and cleans sidecars
            source2_dir = Path(root, "install2")
            data2_dir = Path(root, "data2")
            source2_dir.mkdir()
            data2_dir.mkdir()
            src2 = source2_dir / "flowguard.db"
            with closing(sqlite3.connect(src2)) as db:
                db.execute("CREATE TABLE ok_tbl (v INTEGER)")
                db.execute("INSERT INTO ok_tbl VALUES (42)")
                db.commit()
            Path(f"{src2}-wal").write_bytes(b"")
            Path(f"{src2}-shm").write_bytes(b"")

            with mock.patch("app.get_app_dir", return_value=source2_dir), \
                 mock.patch("app.get_data_dir", return_value=data2_dir), \
                 mock.patch("app._DB_MEMORY_FALLBACK", False):
                app._migrate_legacy_db()
            self.assertTrue((data2_dir / "flowguard.db").exists())
            self.assertFalse(Path(f"{src2}-wal").exists())
            self.assertFalse(Path(f"{src2}-shm").exists())

    def test_prefs_whitelist_csv_sanitization_startup_quoting_and_cli_admin_order(self):
        with tempfile.TemporaryDirectory() as root:
            csv_path = Path(root, "out.csv")
            orig_cache = app._DATA_DIR_CACHE
            orig_mem = app._DB_MEMORY_FALLBACK
            self.addCleanup(setattr, app, "_DATA_DIR_CACHE", orig_cache)
            self.addCleanup(setattr, app, "_DB_MEMORY_FALLBACK", orig_mem)
            app._DATA_DIR_CACHE = None
            app._DB_MEMORY_FALLBACK = False

            with mock.patch("app.get_data_dir", return_value=root), \
                 mock.patch("app._migrate_legacy_db"):
                api = app.Api(start_listener=False)
                with app.get_db() as conn:
                    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('evil_key', 'payload')")
                    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('lightMode', '1')")
                    conn.execute("INSERT INTO usage_history (timestamp, bytes_sent, bytes_recv) VALUES (?, ?, ?)",
                                 ("=CMD|'/C calc'!A0", 10, 20))
                    conn.commit()

                prefs = api.get_prefs()
                self.assertEqual(prefs.get("lightMode"), "1")
                self.assertNotIn("evil_key", prefs)

                win = mock.MagicMock()
                win.create_file_dialog.return_value = (str(csv_path),)
                api._set_window(win)
                res = api.export_usage_csv()
                self.assertTrue(res["success"])
                with open(csv_path, newline="", encoding="utf-8") as f:
                    rows = list(csv.reader(f))
                self.assertEqual(rows[1][0], "'=CMD|'/C calc'!A0")
                self.assertEqual(api._sanitize_csv_cell("+1+1"), "'+1+1")
                self.assertEqual(api._sanitize_csv_cell("-1"), "'-1")
                self.assertEqual(api._sanitize_csv_cell("@SUM(A1)"), "'@SUM(A1)")

        cmd = app.Api._startup_command()
        self.assertTrue(cmd.startswith('"'))
        with mock.patch("app.winreg.OpenKey", mock.MagicMock()), \
             mock.patch("app.winreg.QueryValueEx", return_value=(cmd, 1)):
            self.assertTrue(self.api.is_startup_enabled())

        # --reset-lockdown when not admin must exit before instantiating Api()
        with mock.patch("app.Api") as mock_api_cls:
            mock_api_cls.is_admin.return_value = False
            with self.assertRaises(SystemExit) as cm:
                app.handle_cli_args(["--reset-lockdown"])
            self.assertEqual(cm.exception.code, 1)
            mock_api_cls.assert_not_called()

    def test_workflows_pin_40_char_shas_and_requirements_pin_exact_versions(self):
        repo_root = Path(__file__).resolve().parent.parent
        sha_re = re.compile(r"uses:\s+[^\s@]+@([0-9a-f]{40})\b")
        for wf_name in ("ci.yml", "build.yml"):
            wf_text = (repo_root / ".github" / "workflows" / wf_name).read_text(encoding="utf-8")
            uses_lines = [line.strip() for line in wf_text.splitlines() if "uses:" in line]
            self.assertTrue(uses_lines, msg=wf_name)
            for line in uses_lines:
                self.assertRegex(line, sha_re, msg=f"{wf_name}: {line}")

        req_dev = (repo_root / "requirements-dev.txt").read_text(encoding="utf-8")
        for pkg in ("pyinstaller", "pytest", "flake8"):
            self.assertRegex(req_dev, rf"(?im)^{pkg}==\d+\.\d+\.\d+\s*$")

    def test_cleaner_allows_83_short_temp_and_blocks_83_protected_paths(self):
        with tempfile.TemporaryDirectory() as root:
            root = os.path.realpath(root)
            long_base = Path(root, "Runner Long User Name")
            fake_temp = long_base / "Temp Dir"
            fake_local = long_base / "Local App Data"
            explorer_dir = fake_local / "Microsoft" / "Windows" / "Explorer"
            fake_temp.mkdir(parents=True, exist_ok=True)
            explorer_dir.mkdir(parents=True, exist_ok=True)
            (fake_temp / "sample.tmp").write_bytes(b"12345")
            (explorer_dir / "thumbcache_256.db").write_bytes(b"123456")
            keep_explorer = explorer_dir / "keep.txt"
            keep_explorer.write_text("keep", encoding="utf-8")

            # 1. Real Win32 8.3 short paths (when volume supports 8.3 name generation)
            if sys.platform == "win32":
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                buf1 = ctypes.create_unicode_buffer(32768)
                buf2 = ctypes.create_unicode_buffer(32768)
                n1 = k32.GetShortPathNameW(str(fake_temp), buf1, len(buf1))
                n2 = k32.GetShortPathNameW(str(fake_local), buf2, len(buf2))
                short_temp = buf1.value if n1 else str(fake_temp)
                short_local = buf2.value if n2 else str(fake_local)
                if "~" in short_temp and "~" in short_local:
                    self.assertEqual(
                        app._norm_case_clean(app._get_long_path(short_temp)),
                        app._norm_case_clean(os.path.realpath(str(fake_temp))),
                    )
                    fake_app = long_base / "AppData"
                    fake_sys = long_base / "Windows"
                    fake_app.mkdir(parents=True, exist_ok=True)
                    fake_sys.mkdir(parents=True, exist_ok=True)
                    env_83 = {
                        "TEMP": short_temp,
                        "TMP": short_temp,
                        "LOCALAPPDATA": short_local,
                        "APPDATA": str(fake_app),
                        "SystemRoot": str(fake_sys),
                    }
                    with mock.patch.dict(os.environ, env_83), \
                         mock.patch("app.get_recycle_bin_info", return_value=(0, 0)):
                        cats = {c["id"]: c for c in self.api.scan_temp_files()}
                        self.assertIn("user_temp", cats)
                        self.assertIn("dx_thumb_cache", cats)
                        res = self.api.clean_temp_files(["user_temp", "dx_thumb_cache"])
                    self.assertTrue(res["success"], msg=res)
                    self.assertEqual(res["deleted_files"], 2)
                    self.assertFalse((fake_temp / "sample.tmp").exists())
                    self.assertFalse((explorer_dir / "thumbcache_256.db").exists())
                    self.assertTrue(keep_explorer.exists())

            # 2. Deterministic 8.3 expansion vs true symlink divergence
            real_sub = long_base / "Mocked Short Target"
            real_sub.mkdir(parents=True, exist_ok=True)
            junk = real_sub / "junk.tmp"
            junk.write_bytes(b"abc")
            short_alias = str(Path(root, "RUNNER~1", "Mocked Short Target"))
            real_sub_str = str(real_sub)
            orig_exists = os.path.exists
            orig_realpath = os.path.realpath

            def fake_exists(p):
                if app._norm_case_clean(p) == app._norm_case_clean(short_alias):
                    return True
                return orig_exists(p)

            def fake_realpath(p):
                if app._norm_case_clean(p) == app._norm_case_clean(short_alias):
                    return real_sub_str
                return orig_realpath(p)

            def fake_long(p):
                if app._norm_case_clean(p) == app._norm_case_clean(short_alias):
                    return real_sub_str
                return p

            with mock.patch("app.os.path.exists", side_effect=fake_exists), \
                 mock.patch("app.os.path.realpath", side_effect=fake_realpath), \
                 mock.patch("app._has_linked_path_component", return_value=False), \
                 mock.patch("app._get_long_path", side_effect=fake_long):
                sz, cnt, errs = app.clean_dir(short_alias)
            self.assertEqual((sz, cnt, errs), (3, 1, []))
            self.assertFalse(junk.exists())

            # True symlink/junction (realpath != _get_long_path) must still be refused
            with mock.patch("app.os.path.exists", side_effect=fake_exists), \
                 mock.patch("app.os.path.realpath", side_effect=fake_realpath), \
                 mock.patch("app._has_linked_path_component", return_value=False), \
                 mock.patch("app._get_long_path", side_effect=lambda p: p):
                sz_link, cnt_link, errs_link = app.clean_dir(short_alias)
            self.assertEqual((sz_link, cnt_link), (0, 0))
            self.assertTrue(any("linked path" in e.lower() for e in errs_link))

            # 3. 8.3 protected-path rejection (both real C:\PROGRA~1 if present and deterministic mock)
            if os.path.exists(r"C:\PROGRA~1"):
                for p83 in (r"C:\PROGRA~1", r"C:\PROGRA~1\SomeApp"):
                    sz_p, cnt_p, errs_p = app.clean_dir(p83)
                    self.assertEqual((sz_p, cnt_p), (0, 0), msg=p83)
                    self.assertTrue(errs_p, msg=p83)

            prot_root = long_base / "Program Files Custom"
            prot_nested = prot_root / "VendorApp"
            prot_nested.mkdir(parents=True, exist_ok=True)
            prot_file = prot_nested / "app.dll"
            prot_file.write_bytes(b"dll")
            prot_short_nested = str(Path(root, "PROGRA~1", "VendorApp"))

            def fake_prot_long(p):
                if app._norm_case_clean(p) == app._norm_case_clean(prot_short_nested):
                    return str(prot_nested)
                return p

            def fake_prot_real(p):
                if app._norm_case_clean(p) == app._norm_case_clean(prot_short_nested):
                    return str(prot_nested)
                return orig_realpath(p)

            with mock.patch("app._get_protected_subtree_roots", return_value={str(prot_root)}), \
                 mock.patch("app._get_long_path", side_effect=fake_prot_long), \
                 mock.patch("app.os.path.realpath", side_effect=fake_prot_real):
                sz_prot, cnt_prot, errs_prot = app.clean_dir(prot_short_nested)
            self.assertEqual((sz_prot, cnt_prot), (0, 0))
            self.assertTrue(any("protected" in e.lower() for e in errs_prot))
            self.assertTrue(prot_file.exists())

    def test_brand_icon_and_logo_are_transparent_multi_size_png_assets(self):
        repo_root = Path(__file__).resolve().parent.parent
        ico_data = (repo_root / "icon.ico").read_bytes()
        reserved, typ, count = struct.unpack_from("<HHH", ico_data, 0)
        self.assertEqual((reserved, typ), (0, 1))
        self.assertGreaterEqual(count, 5)
        dims = set()
        for i in range(count):
            w, h, _, _, _, bpp, size, offset = struct.unpack_from("<BBBBHHII", ico_data, 6 + i * 16)
            dims.add((256 if w == 0 else w, 256 if h == 0 else h))
            self.assertEqual(bpp, 32)
            self.assertEqual(ico_data[offset:offset + 8], b"\x89PNG\r\n\x1a\n")
        for expected in ((16, 16), (24, 24), (32, 32), (48, 48), (256, 256)):
            self.assertIn(expected, dims)

        logo_data = (repo_root / "logo.png").read_bytes()
        self.assertTrue(logo_data.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(logo_data[12:16], b"IHDR")
        width, height, bit_depth, color_type, _, _, _ = struct.unpack(">IIBBBBB", logo_data[16:29])
        self.assertEqual((width, height, bit_depth, color_type), (512, 512, 8, 6))
        # Top-left corner pixel (0, 0) in scanline 0 must be transparent (alpha == 0)
        idat = bytearray()
        pos = 8
        while pos + 8 <= len(logo_data):
            chunk_len = struct.unpack(">I", logo_data[pos:pos + 4])[0]
            chunk_type = logo_data[pos + 4:pos + 8]
            chunk_data = logo_data[pos + 8:pos + 8 + chunk_len]
            if chunk_type == b"IDAT":
                idat.extend(chunk_data)
            pos += 12 + chunk_len
        raw_pixels = zlib.decompress(bytes(idat))
        self.assertEqual(raw_pixels[0], 0)
        self.assertEqual(raw_pixels[4], 0)

    def test_ping_host_rejects_newline_before_spawning_subprocess(self):
        with mock.patch("app.subprocess.run") as mock_run, \
             mock.patch("app._get_system_tool", return_value="powershell.exe"):
            for bad in ("1.1.1.1\n", "1.1.1.1\r\n", "example.com\x00"):
                res = self.api.ping_host(bad)
                self.assertFalse(res["success"], msg=repr(bad))
                self.assertIn("invalid", res["error"].lower(), msg=repr(bad))
            mock_run.assert_not_called()

    def test_kill_process_rejects_non_finite_or_bool_create_time(self):
        fake_proc = mock.MagicMock()
        fake_proc.ppid.return_value = 99999
        fake_proc.parents.return_value = []
        fake_proc.name.return_value = "target.exe"
        fake_proc.create_time.return_value = 1000.0
        fake_proc.exe.return_value = r"C:\Apps\target.exe"

        with mock.patch("app.psutil.Process", return_value=fake_proc):
            for bad_ct in ("nan", float("nan"), float("inf"), float("-inf"), True, False):
                res = self.api.kill_process(4242, expected_name="target.exe", expected_create_time=bad_ct)
                self.assertFalse(res["success"], msg=repr(bad_ct))
                self.assertIn("creation time", res["error"].lower(), msg=repr(bad_ct))
            fake_proc.terminate.assert_not_called()

    def test_missing_system_tools_are_handled_gracefully(self):
        def missing_tool(name):
            raise FileNotFoundError(f"Missing {name}")

        # _run_netsh must return (False, err) instead of raising
        with mock.patch("app._get_system_tool", side_effect=missing_tool):
            ok, err = app.Api._run_netsh(["advfirewall", "show", "allprofiles"])
            self.assertFalse(ok)
            self.assertIn("Missing netsh", err)

        # _ping_via_powershell must return None so ping_host falls back to ping.exe
        ping_fallback_res = {"success": True, "host": "1.1.1.1", "sent": 1, "received": 1,
                             "loss_pct": 0, "min_ms": 5.0, "avg_ms": 5.0, "max_ms": 5.0}
        with mock.patch("app._get_system_tool", side_effect=missing_tool), \
             mock.patch.object(self.api, "_ping_via_ping_exe", return_value=ping_fallback_res) as fallback:
            res = self.api.ping_host("1.1.1.1", count=1)
            self.assertTrue(res["success"])
            fallback.assert_called_once_with("1.1.1.1", 1)

        # _ping_via_ping_exe must return error dict when ping.exe is missing
        with mock.patch("app._get_system_tool", side_effect=missing_tool):
            res = self.api._ping_via_ping_exe("1.1.1.1", 1)
            self.assertFalse(res["success"])
            self.assertIn("Missing ping", res["error"])

        # get_network_devices must preserve IPv4 results if netsh is missing
        arp_out = "  192.168.1.1           aa-bb-cc-dd-ee-ff     dynamic\n"

        def only_arp(name):
            if name == "arp":
                return "arp.exe"
            raise FileNotFoundError(f"Missing {name}")

        with mock.patch("app._get_system_tool", side_effect=only_arp), \
             mock.patch("app.subprocess.run", return_value=mock.MagicMock(stdout=arp_out)):
            devices = self.api.get_network_devices()
            self.assertEqual(len(devices), 1)
            self.assertEqual(devices[0]["ip"], "192.168.1.1")

    def test_clean_temp_files_deduplicates_category_ids_and_ignores_non_strings(self):
        fake_cats = [{"id": "user_temp", "name": "User Temp", "paths": [r"C:\Fake\Temp"],
                      "size_bytes": 100, "file_count": 1}]
        with mock.patch.object(self.api, "scan_temp_files", return_value=fake_cats), \
             mock.patch("app.clean_dir", return_value=(100, 1, [])) as mock_clean:
            res = self.api.clean_temp_files(["user_temp", "user_temp", {"bad": 1}])
        self.assertTrue(res["success"])
        self.assertEqual(mock_clean.call_count, 1)
        self.assertEqual(res["freed_bytes"], 100)
        self.assertEqual(res["deleted_files"], 1)

    def test_get_process_connections_rejects_bool_and_negative_pids(self):
        with mock.patch("app.psutil.Process") as mock_proc:
            for bad_pid in (True, False, -1):
                res = self.api.get_process_connections(bad_pid)
                self.assertFalse(res["success"], msg=repr(bad_pid))
                self.assertIn("invalid pid", res["error"].lower(), msg=repr(bad_pid))
            mock_proc.assert_not_called()

    def test_get_network_devices_rejects_non_ipv6_hex_tokens(self):
        fake_v6 = (
            "dead                  aa-bb-cc-dd-ee-ff     Reachable\n"
            "fe80::1%12            11-22-33-44-55-66     Reachable\n"
        )
        with mock.patch("app._get_system_tool", side_effect=lambda name: f"{name}.exe"), \
             mock.patch("app.subprocess.run", side_effect=[
                 mock.MagicMock(stdout=""),
                 mock.MagicMock(stdout=fake_v6),
             ]):
            devices = self.api.get_network_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["ip"], "fe80::1%12")
