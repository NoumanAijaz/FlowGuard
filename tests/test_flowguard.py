import unittest
import os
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


class TestFlowGuardApi(unittest.TestCase):
    def setUp(self):
        self.api = app.Api()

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
        categories = self.api.scan_temp_files()
        self.assertIsInstance(categories, list)
        for cat in categories:
            self.assertIn("id", cat)
            self.assertIn("name", cat)
            self.assertIn("size_bytes", cat)
            self.assertIn("file_count", cat)
            self.assertIn("paths", cat)
            self.assertIsInstance(cat["size_bytes"], (int, float))
            self.assertIsInstance(cat["file_count"], int)

    def test_startup_command(self):
        cmd = app.Api._startup_command()
        self.assertIsInstance(cmd, str)
        self.assertTrue(len(cmd) > 0)


class TestBuildScript(unittest.TestCase):
    def test_required_assets_exist(self):
        self.assertTrue(build_exe.check_assets())


if __name__ == "__main__":
    unittest.main()
