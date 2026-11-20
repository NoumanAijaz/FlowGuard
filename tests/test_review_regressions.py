import os
import sqlite3
import tempfile
import unittest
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
        path = r"C:\Example\example.exe"
        with mock.patch.object(self.api, "is_admin", return_value=True), \
             mock.patch("app.os.path.exists", return_value=True), \
             mock.patch.object(self.api, "_delete_firewall_rule",
                               return_value=(False, "cannot replace rule")), \
             mock.patch.object(self.api, "_run_netsh",
                               return_value=(True, "")) as add, \
             mock.patch.object(self.api, "_check_firewall_rule", return_value=True):
            result = self.api.toggle_firewall("Example", path, True)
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
        with mock.patch("app.ctypes.windll", kernel32=kernel32, advapi32=advapi32), \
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
