import http.client
import json
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import droidbridge
import win32_local


class DesktopApiTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), droidbridge.Handler)
        worker = threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, path, headers=None):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            conn.request("GET", path, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_control_page_requires_a_desktop_browser(self):
        for path in ("/", "/index.html", "/?phone_window=main"):
            with self.subTest(path=path):
                status, body = self.get(path)
                self.assertEqual(status, 403)
                self.assertNotIn(droidbridge.API_TOKEN.encode(), body)

    def test_management_token_by_itself_is_insufficient(self):
        status, _ = self.get("/api/connections", {"X-DroidBridge-Token": droidbridge.API_TOKEN})
        self.assertEqual(status, 403)

    def test_query_parameters_cannot_authorize_management_requests(self):
        with (
            patch.object(droidbridge, "API_TOKEN", "isolated-test-token"),
            patch.object(droidbridge.Handler, "_is_desktop_client", return_value=True),
        ):
            status, _ = self.get("/api/connections?token=isolated-test-token")
            self.assertEqual(status, 403)

    @unittest.skipUnless(os.name == "nt", "desktop browser isolation uses a Windows Job Object")
    def test_chromium_can_open_the_control_page_and_phone_websocket(self):
        if not any(Path(browser).is_file() for browser in droidbridge.BROWSERS):
            self.skipTest("Chrome or Edge is required")
        main_ready = threading.Event()
        phone_ready = threading.Event()

        def record_request(handler, code="-", size="-"):
            if code == 200:
                if handler.path == "/api/connections?view=main":
                    main_ready.set()
                if handler.path == "/api/connections?view=phone":
                    phone_ready.set()

        launch_browser = win32_local.BrowserJob.launch

        def launch_headless(job, args):
            return launch_browser(job, [*args, "--headless"])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = root / "index.html"
            index.write_text('''<!doctype html><script>
const token = '__DROIDBRIDGE_TOKEN__';
const opts = {headers: {'X-DroidBridge-Token': token}};
if (!location.search) {
  fetch('/api/connections?view=main', opts).then((r) => {
    if (r.ok) location.replace('/?phone_window=main');
  });
} else {
  const ws = new WebSocket(`ws://${location.host}/api/phone/ws`, ['droidbridge', `auth.${token}`]);
  ws.onopen = () => { fetch('/api/connections?view=phone', opts); ws.close(); };
}
</script>''', encoding="utf-8")
            with (
                patch.object(droidbridge, "HTML_PATH", index),
                patch.object(droidbridge, "CONFIG_PATH", root / "config.json"),
                patch.object(droidbridge, "API_TOKEN", "isolated-test-token"),
                patch.object(droidbridge.Handler, "log_request", record_request),
                patch.object(win32_local.BrowserJob, "launch", launch_headless),
            ):
                try:
                    droidbridge.open_window(f"http://127.0.0.1:{self.server.server_port}/")
                    self.assertTrue(main_ready.wait(12), "Chromium must be able to use the protected API")
                    self.assertTrue(phone_ready.wait(8), "The phone window must complete an authenticated upgrade")
                finally:
                    droidbridge._close_desktop_browser()


@unittest.skipUnless(os.name == "nt", "reopening uses a Windows event")
class ActivationTests(unittest.TestCase):
    def test_second_instance_requests_a_window_without_any_credential(self):
        with tempfile.TemporaryDirectory() as directory:
            first = win32_local.InstanceSignal(Path(directory))
            second = win32_local.InstanceSignal(Path(directory))
            try:
                self.assertTrue(first.owner)
                self.assertFalse(second.owner)
                self.assertFalse(first.window_requested())
                second.request_window()
                self.assertTrue(first.window_requested())
                self.assertFalse(first.window_requested())
            finally:
                second.close()
                first.close()


class PopoutWindowTests(unittest.TestCase):
    """Opening a phone app in its own window must never attach two pages to one session."""

    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), droidbridge.Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        patchers = [
            patch.object(droidbridge.Handler, "_is_desktop_client", return_value=True),
            patch.object(droidbridge, "API_TOKEN", "popout-test-token"),
            patch.object(droidbridge, "_phone_mirror"),
            patch.object(droidbridge, "focus_window_by_title", return_value=False),
            patch.object(droidbridge, "focus_any_ui_window", return_value=False),
            patch.object(droidbridge, "open_window"),
            patch.object(droidbridge, "_schedule_resize_window"),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        droidbridge._phone_mirror.start.return_value = {"ok": True, "clients": 0, "sessions": []}

    def open(self):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        try:
            body = json.dumps({"package": "com.example.app", "name": "Example", "preset": "phone"})
            conn.request(
                "POST",
                "/api/phone/app/open",
                body=body,
                headers={"Content-Type": "application/json", "X-DroidBridge-Token": "popout-test-token"},
            )
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_no_window_and_no_client_opens_a_new_window(self):
        status, body = self.open()
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertFalse(body["already_attached"])
        droidbridge.open_window.assert_called_once()
        droidbridge.focus_any_ui_window.assert_not_called()

    def test_live_client_without_a_matching_window_does_not_open_a_second_one(self):
        droidbridge._phone_mirror.start.return_value = {"ok": True, "clients": 1, "sessions": []}
        status, body = self.open()
        self.assertEqual(status, 200)
        self.assertTrue(body["already_attached"])
        droidbridge.open_window.assert_not_called()
        droidbridge.focus_any_ui_window.assert_called_once()

    def test_live_client_with_a_matching_window_only_focuses_it(self):
        droidbridge._phone_mirror.start.return_value = {"ok": True, "clients": 1, "sessions": []}
        droidbridge.focus_window_by_title.return_value = True
        status, body = self.open()
        self.assertEqual(status, 200)
        self.assertTrue(body["focused_existing"])
        droidbridge.open_window.assert_not_called()


class LocalConfigTests(unittest.TestCase):
    def test_runtime_diagnostics_log_first_error_rotate_cleanly_and_bound_keys(self):
        import droidbridge

        with tempfile.TemporaryDirectory() as directory:
            data_dir = Path(directory)
            log_path = data_dir / "droidbridge_runtime.log"
            with (
                patch.object(droidbridge, "USER_DATA_DIR", data_dir),
                patch.object(droidbridge, "_runtime_diagnostic_last", {}),
                patch.object(droidbridge, "RUNTIME_LOG_MAX_BYTES", 256),
                patch.object(droidbridge, "RUNTIME_LOG_RATE_LIMIT_KEYS", 2),
                patch.object(droidbridge.time, "monotonic", return_value=1.0),
            ):
                droidbridge.append_runtime_diagnostic("test", RuntimeError("首次错误"))
                droidbridge.append_runtime_diagnostic("test", RuntimeError("首次错误"))
                self.assertEqual(log_path.read_text(encoding="utf-8").count("首次错误"), 1)

                log_path.write_text("诊断记录\n" * 60, encoding="utf-8")
                droidbridge.append_runtime_diagnostic("test", RuntimeError("触发截断"))
                self.assertLessEqual(log_path.stat().st_size, 256)
                self.assertIn("触发截断", log_path.read_text(encoding="utf-8"))

                droidbridge.append_runtime_diagnostic("test", RuntimeError("错误二"))
                droidbridge.append_runtime_diagnostic("test", RuntimeError("错误三"))
                self.assertLessEqual(len(droidbridge._runtime_diagnostic_last), 2)

    def test_migrates_legacy_config_and_external_rules_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            previous_rules = root / "old-rules.yaml"
            previous_rules.write_bytes(b"rules:\n  - MATCH,PROXY\n")
            legacy_config = project / "config.json"
            legacy_config.write_text(json.dumps({
                "proxy": {"rules_file": str(previous_rules), "listen_port": 23456},
                "apps": [{"id": "existing", "exe": "existing.exe"}],
            }), encoding="utf-8")
            config_path = root / "user-data" / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                cfg = droidbridge.initialize_config_storage()
                active_rules = droidbridge.rules_path(cfg)
                self.assertEqual(active_rules, config_path.parent / "rules.yaml")
                self.assertEqual(active_rules.read_bytes(), previous_rules.read_bytes())
                self.assertEqual(cfg["proxy"]["listen_port"], 23456)
                self.assertEqual(cfg["apps"][0]["id"], "existing")

                active_rules.write_bytes(b"rules:\n  - MATCH,DIRECT\n")
                legacy_config.write_text("{}", encoding="utf-8")
                cfg = droidbridge.initialize_config_storage()
                self.assertEqual(cfg["apps"][0]["id"], "existing")
                self.assertIn(b"MATCH,DIRECT", active_rules.read_bytes())

    def test_rules_path_must_stay_in_user_data_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            with patch.object(droidbridge, "CONFIG_PATH", path):
                cfg = {"proxy": {"rules_file": "../other.yaml"}}
                with self.assertRaisesRegex(ValueError, "用户数据目录"):
                    droidbridge.rules_path(cfg)

    def test_missing_custom_rule_source_keeps_migration_retryable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            (project / "config.json").write_text(json.dumps({
                "proxy": {"rules_file": "custom.yaml"},
            }), encoding="utf-8")
            config_path = root / "user-data" / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                with self.assertRaisesRegex(OSError, "custom.yaml"):
                    droidbridge.initialize_config_storage()
                self.assertFalse(config_path.exists())
                (project / "custom.yaml").write_text("rules:\n  - MATCH,DIRECT\n", encoding="utf-8")
                cfg = droidbridge.initialize_config_storage()
                self.assertIn("MATCH,DIRECT", droidbridge.rules_path(cfg).read_text(encoding="utf-8"))

    def test_migration_preserves_both_files_on_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "project"
            project.mkdir()
            (project / "config.json").write_text("{}", encoding="utf-8")
            legacy_rules = project / "rules.yaml"
            legacy_rules.write_bytes(b"rules:\n  - MATCH,PROXY\n")
            user_data = root / "user-data"
            user_data.mkdir()
            active_rules = user_data / "rules.yaml"
            active_rules.write_bytes(b"rules:\n  - MATCH,DIRECT\n")
            config_path = user_data / "config.json"
            with patch.object(droidbridge, "ROOT", project), patch.object(droidbridge, "CONFIG_PATH", config_path):
                with self.assertRaisesRegex(OSError, "内容不同"):
                    droidbridge.initialize_config_storage()
            self.assertFalse(config_path.exists())
            self.assertIn(b"MATCH,PROXY", legacy_rules.read_bytes())
            self.assertIn(b"MATCH,DIRECT", active_rules.read_bytes())
