"""Loopback-only routing tests. Run with python -m unittest -v test_routing."""

import http.client
import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import conn_tracker
import droidbridge


class TestPeer(BaseHTTPRequestHandler):
    """A local origin or a stand-in for the upstream HTTP proxy."""

    def log_message(self, *_args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((self.command, self.path, body))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):
        self.server.requests.append((self.command, self.path, b""))
        # The proxy must preserve tunnel data that arrives with the response.
        self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\nready\n")
        self.wfile.write(self.rfile.readline())


class RoutingTests(unittest.TestCase):
    def serve(self, server):
        worker = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.config_path = root / "config.json"
        self.rules_path = root / "rules.yaml"
        patcher = patch.object(droidbridge, "CONFIG_PATH", self.config_path)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app_path = root / "installed" / "Browser.exe"
        self.client_owner = (4242, self.app_path.name, str(self.app_path))
        self.client_ancestors = []
        self.verified_ancestors = []
        registry = conn_tracker.ConnectionRegistry(
            owner_resolver=lambda *_args, **_kwargs: conn_tracker.TcpProcessOwner(*self.client_owner, 100),
            ancestor_resolver=lambda _pid, expected_creation=None: (
                self.client_ancestors if expected_creation is None else self.verified_ancestors
            ),
        )
        registry_patcher = patch.object(droidbridge, "_conn_registry", registry)
        registry_patcher.start()
        self.addCleanup(registry_patcher.stop)
        self.origin = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), TestPeer))
        self.upstream = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), TestPeer))
        self.origin.requests = []
        self.upstream.requests = []
        self.origin_port = self.origin.server_address[1]
        self.write_rules(
            "DOMAIN,127.0.0.1,DIRECT",
            "MATCH,PROXY",
        )
        self.config_path.write_text(json.dumps({
            "proxy": {
                "host": "127.0.0.1",
                "port": self.upstream.server_address[1],
                "rules_file": str(self.rules_path),
            },
            "apps": [{"id": "browser", "exe": str(self.app_path)}],
        }), encoding="utf-8")
        self.router = self.serve(droidbridge.ProxyServer(("127.0.0.1", 0), droidbridge.ProxyHandler))

    def write_rules(self, *entries):
        self.rules_path.write_text(
            "rules:\n" + "".join(f"  - {entry}\n" for entry in entries), encoding="utf-8"
        )

    def post(self, host):
        target = f"http://{host}:{self.origin_port}/api?q=1"
        connection = http.client.HTTPConnection(*self.router.server_address, timeout=3)
        try:
            connection.request("POST", target, body=b"prompt")
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def api_post(self, path, body):
        if not hasattr(self, "_api"):
            desktop_client = patch.object(droidbridge.Handler, "_is_desktop_client", return_value=True)
            desktop_client.start()
            self.addCleanup(desktop_client.stop)
            self._api = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), droidbridge.Handler))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        request = urllib.request.Request(
            f"http://127.0.0.1:{self._api.server_port}{path}",
            data=json.dumps(body).encode("utf-8"),
            headers={"X-DroidBridge-Token": droidbridge.API_TOKEN, "Content-Type": "application/json"},
        )
        try:
            with opener.open(request, timeout=3) as response:
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, json.load(error)

    def tunnel(self, client, reader, host, port):
        authority = f"{host}:{port}"
        client.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
        status = reader.readline().split()
        self.assertEqual(status[1:2], [b"200"])
        while True:
            line = reader.readline()
            self.assertTrue(line, "CONNECT response ended before its headers")
            if line == b"\r\n":
                break

    def assert_proxy_disconnects(self, request):
        with socket.create_connection(self.router.server_address, timeout=3) as client:
            try:
                client.sendall(request)
                response = client.recv(4096)
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                response = b""
        self.assertEqual(response, b"")

    def test_gateway_rejects_a_same_named_executable_before_http_parsing(self):
        unregistered_path = self.app_path.parent.parent / "download" / self.app_path.name
        self.client_owner = (5151, unregistered_path.name, str(unregistered_path))
        self.client_ancestors = [{"pid": 4242, "process": self.app_path.name, "process_path": str(self.app_path)}]
        with patch.object(droidbridge, "_proxy_events", []):
            self.assert_proxy_disconnects(b"UNSUPPORTED / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            with patch.object(droidbridge, "probe_proxy", return_value=(True, 0)):
                events = droidbridge.make_state()["proxy_events"]
        self.assertEqual(len(events), 1)
        event = events[0]
        self.assertEqual(event["action"], "REJECT")
        self.assertFalse(event["ok"])
        self.assertEqual(event["host"], "")
        self.assertEqual(event["pid"], 5151)
        self.assertEqual(event["process"], unregistered_path.name)
        self.assertEqual(event["process_path"], str(unregistered_path))
        self.assertEqual(event["error"], "进程没有网关访问权限")

    def test_rejected_events_record_the_verified_parent_chain(self):
        helper = self.app_path.with_name("helper.exe")
        self.client_owner = (5151, helper.name, str(helper))
        self.client_ancestors = [{"pid": 1, "process": "unverified.exe", "process_path": "C:\\unverified.exe"}]
        self.verified_ancestors = [
            {"pid": 4242, "process": self.app_path.name, "process_path": str(self.app_path), "created_at": 7},
        ]
        with patch.object(droidbridge, "_proxy_events", []) as events:
            self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["ancestors"], [
                {"process": self.app_path.name, "process_path": str(self.app_path)},
            ])

    def test_gateway_rejects_a_client_without_an_executable_path(self):
        self.client_owner = (5151, self.app_path.name, "")
        with patch.object(droidbridge, "_proxy_events", []) as events:
            self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["error"], "无法获取客户端进程路径")
        self.assertEqual(self.upstream.requests, [])

    def test_gateway_records_unidentified_clients_and_skips_its_own_probe(self):
        with patch.object(droidbridge, "_proxy_events", []) as events:
            self.client_owner = (0, "", "")
            self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["error"], "无法识别客户端进程")
            self.client_owner = (os.getpid(), "python.exe", "")
            self.assert_proxy_disconnects(b"")
            self.assertEqual(len(events), 1)

    def test_registering_a_rejected_process_allows_new_connections(self):
        helper = self.app_path.with_name("helper.exe")
        helper.parent.mkdir()
        helper.touch()
        self.client_owner = (5151, helper.name, str(helper))
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")

        desktop_client = patch.object(droidbridge.Handler, "_is_desktop_client", return_value=True)
        desktop_client.start()
        self.addCleanup(desktop_client.stop)
        api = self.serve(ThreadingHTTPServer(("127.0.0.1", 0), droidbridge.Handler))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def add_app(path):
            body = {"name": "Helper", "exe": str(path), "from_rejection": True, "allow_proxy_children": False}
            request = urllib.request.Request(
                f"http://127.0.0.1:{api.server_port}/api/app/add",
                data=json.dumps(body).encode("utf-8"),
                headers={"X-DroidBridge-Token": droidbridge.API_TOKEN, "Content-Type": "application/json"},
            )
            with opener.open(request, timeout=3) as response:
                return json.load(response)

        self.assertTrue(add_app(helper)["ok"])
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
        duplicate = add_app(helper)
        self.assertTrue(duplicate["ok"])
        self.assertEqual(len(duplicate["state"]["apps"]), 2)
        self.assertTrue(duplicate["already_registered"])

        with self.assertRaises(urllib.error.HTTPError) as rejected:
            add_app(helper.with_name("missing.exe"))
        with rejected.exception as response:
            self.assertEqual(response.code, 400)
        self.assertEqual(len(droidbridge.load_config()["apps"]), 2)

    def test_app_parent_is_validated_saved_and_cleared(self):
        def app(app_id, **extra):
            return {"id": app_id, "name": app_id, "exe": f"C:\\Apps\\{app_id}.exe", **extra}

        def saved(app_id):
            return next(a for a in droidbridge.load_config()["apps"] if a["id"] == app_id)

        self.assertEqual(self.api_post("/api/app/add", app("helper", parent_id="browser"))[0], 200)
        self.assertEqual(saved("helper")["parent_id"], "browser")
        self.assertEqual(self.api_post("/api/app/add", app("other", parent_id=""))[0], 200)
        self.assertNotIn("parent_id", saved("other"))

        cases = [
            (app("x1", parent_id=7), "所属应用参数无效"),
            (app("x2", parent_id="x2"), "不能把应用设为自己的子应用"),
            (app("x3", parent_id="missing"), "所属应用不存在"),
            (app("x4", parent_id="helper"), "所属应用本身是子应用，只支持一层归属"),
        ]
        for body, message in cases:
            with self.subTest(message=message):
                status, result = self.api_post("/api/app/add", body)
                self.assertEqual((status, result["error"]), (400, message))
        status, result = self.api_post("/api/app/update", app("browser", exe=str(self.app_path), parent_id="other"))
        self.assertEqual((status, result["error"]), (400, "该应用下已有子应用，不能再归属到其他应用"))
        self.assertNotIn("parent_id", saved("browser"))

        self.assertEqual(self.api_post("/api/app/update", app("helper"))[0], 200)
        self.assertEqual(saved("helper")["parent_id"], "browser")
        self.assertEqual(self.api_post("/api/app/update", app("helper", parent_id=""))[0], 200)
        self.assertNotIn("parent_id", saved("helper"))
        self.assertEqual([a["id"] for a in droidbridge.load_config()["apps"]], ["browser", "helper", "other"])

    def test_deleting_a_parent_app_removes_its_children(self):
        self.api_post("/api/app/add", {"id": "helper", "name": "Helper", "exe": "C:\\Apps\\helper.exe", "parent_id": "browser"})
        self.api_post("/api/app/add", {"id": "other", "name": "Other", "exe": "C:\\Apps\\other.exe"})
        status, result = self.api_post("/api/app/delete", {"id": "browser"})
        self.assertEqual(status, 200)
        self.assertEqual(result["removed"], 2)
        self.assertEqual(result["deleted_app"]["id"], "browser")
        self.assertEqual([a["id"] for a in result["deleted_apps"]], ["browser", "helper"])
        self.assertEqual([a["id"] for a in droidbridge.load_config()["apps"]], ["other"])

        status, result = self.api_post("/api/app/delete", {"id": "missing"})
        self.assertEqual((status, result["removed"], result["deleted_apps"]), (200, 0, []))

    def test_gateway_inherits_access_from_an_opted_in_ancestor(self):
        self.client_owner = (5151, "helper.exe", str(self.app_path.with_name("helper.exe")))
        self.client_ancestors = [
            {"pid": 4343, "process": "node.exe", "process_path": str(self.app_path.with_name("node.exe"))},
            {"pid": 4242, "process": self.app_path.name, "process_path": str(self.app_path)},
        ]
        self.verified_ancestors = list(self.client_ancestors)
        cfg = droidbridge.load_config()
        cfg["apps"][0]["allow_proxy_children"] = True
        droidbridge.save_config(cfg)
        try:
            response = self.post("127.0.0.1")
        except http.client.RemoteDisconnected:
            response = None
        self.assertEqual(response, (200, b"prompt"))

        cfg["apps"][0]["allow_proxy_children"] = False
        droidbridge.save_config(cfg)
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")

        cfg["apps"][0]["allow_proxy_children"] = True
        droidbridge.save_config(cfg)
        self.verified_ancestors = []
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")

    def test_gateway_reloads_allowed_app_paths_after_config_changes(self):
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
        cfg = droidbridge.load_config()
        apps = cfg["apps"]
        cfg["apps"] = []
        droidbridge.save_config(cfg)
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
        self.assertEqual(self.upstream.requests, [])
        cfg["apps"] = apps
        droidbridge.save_config(cfg)
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))

    def test_gateway_resolves_registered_executable_links_on_each_connection(self):
        self.app_path.parent.mkdir()
        self.app_path.touch()
        link = self.app_path.parent.parent / "Launcher.exe"
        try:
            link.symlink_to(self.app_path)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f"File symlinks unavailable: {e}")
        cfg = droidbridge.load_config()
        cfg["apps"][0]["exe"] = str(link)
        droidbridge.save_config(cfg)
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))

        new_exe = self.app_path.with_name("Updated.exe")
        new_exe.touch()
        link.unlink()
        link.symlink_to(new_exe)
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
        self.client_owner = (5151, new_exe.name, str(new_exe))
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))

    def test_gateway_whitelist_defaults_on_and_can_be_disabled_then_restored(self):
        cfg = droidbridge.load_config()
        self.assertIs(cfg["proxy"]["app_whitelist_enabled"], True)

        unregistered = self.app_path.with_name("other-tool.exe")
        self.client_owner = (5151, unregistered.name, str(unregistered))
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
        self.assertEqual(self.upstream.requests, [])

        cfg["proxy"]["app_whitelist_enabled"] = False
        droidbridge.save_config(cfg)
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))

        # Even an unidentifiable local client is allowed once the whitelist is off.
        with patch.object(droidbridge, "_proxy_events", []) as events:
            self.client_owner = (0, "", "")
            self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
            self.assertEqual([e for e in events if e["action"] == "REJECT"], [])

        cfg["proxy"]["app_whitelist_enabled"] = True
        droidbridge.save_config(cfg)
        self.client_owner = (5151, unregistered.name, str(unregistered))
        self.assert_proxy_disconnects(b"CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n")
        self.assertEqual(self.upstream.requests, [])

    def test_settings_api_toggles_app_whitelist(self):
        status, result = self.api_post("/api/settings", {"proxy": {"app_whitelist_enabled": False}})
        self.assertEqual(status, 200)
        self.assertIs(result["state"]["proxy"]["app_whitelist_enabled"], False)
        self.assertIs(droidbridge.load_config()["proxy"]["app_whitelist_enabled"], False)

        status, result = self.api_post("/api/settings", {"proxy": {"app_whitelist_enabled": "yes"}})
        self.assertEqual((status, result["error"]), (400, "应用白名单开关必须为布尔值"))
        self.assertIs(droidbridge.load_config()["proxy"]["app_whitelist_enabled"], False)

        status, result = self.api_post("/api/settings", {"proxy": {"app_whitelist_enabled": True}})
        self.assertEqual(status, 200)
        self.assertIs(result["state"]["proxy"]["app_whitelist_enabled"], True)

    def test_http_body_and_target_on_each_route(self):
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
        self.assertEqual(self.post("localhost"), (200, b"prompt"))
        self.assertEqual(self.origin.requests, [("POST", "/api?q=1", b"prompt")])
        self.assertEqual(self.upstream.requests, [
            ("POST", f"http://localhost:{self.origin_port}/api?q=1", b"prompt")
        ])

    def test_direct_connect_with_client_half_close(self):
        with socket.create_connection(self.router.server_address, timeout=3) as client:
            with client.makefile("rb") as reader:
                self.tunnel(client, reader, "127.0.0.1", self.origin_port)
                client.sendall(b"POST /tunnel HTTP/1.0\r\nContent-Length: 4\r\n\r\nping")
                client.shutdown(socket.SHUT_WR)
                response = reader.read()
        self.assertTrue(response.endswith(b"\r\n\r\nping"), response)
        self.assertEqual(self.origin.requests, [("POST", "/tunnel", b"ping")])
        self.assertEqual(self.upstream.requests, [])

    def test_upstream_connect_preserves_early_data(self):
        with socket.create_connection(self.router.server_address, timeout=3) as client:
            with client.makefile("rb") as reader:
                self.tunnel(client, reader, "localhost", self.origin_port)
                self.assertEqual(reader.readline(), b"ready\n")
                client.sendall(b"through upstream\n")
                self.assertEqual(reader.readline(), b"through upstream\n")
        self.assertEqual(self.upstream.requests, [
            ("CONNECT", f"localhost:{self.origin_port}", b"")
        ])
        self.assertEqual(self.origin.requests, [])

    def test_invalid_rules_stop_forwarding_and_edits_take_effect(self):
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
        self.origin.requests.clear()
        self.write_rules("GEOIP,CN,DIRECT", "MATCH,PROXY")
        self.assertEqual(self.post("127.0.0.1")[0], 503)
        self.assertEqual(self.origin.requests, [])
        self.assertEqual(self.upstream.requests, [])
        self.write_rules("MATCH,PROXY")
        self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
        self.assertEqual(self.origin.requests, [])
        self.assertEqual(len(self.upstream.requests), 1)

    def test_ip_cidr_rules_match_ipv4_and_ipv6_boundaries(self):
        self.write_rules(
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,172.16.0.0/12,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT",
            "IP-CIDR,169.254.0.0/16,DIRECT",
            "IP-CIDR,::1/128,DIRECT",
            "IP-CIDR,fc00::/7,DIRECT",
            "IP-CIDR,fe80::/10,DIRECT",
            "MATCH,PROXY",
        )
        table = droidbridge.RouteTable.load(droidbridge.load_config())
        self.assertFalse(table.error)
        for host, expected in [
            ("10.0.0.1", "DIRECT"), ("10.255.255.255", "DIRECT"),
            ("11.0.0.1", "PROXY"),
            ("172.16.0.1", "DIRECT"), ("172.31.255.255", "DIRECT"),
            ("172.15.255.255", "PROXY"), ("172.32.0.1", "PROXY"),
            ("192.168.1.1", "DIRECT"), ("192.169.0.1", "PROXY"),
            ("127.0.0.1", "DIRECT"), ("169.254.1.1", "DIRECT"),
            ("::1", "DIRECT"), ("[::1]", "DIRECT"),
            ("fd00::1", "DIRECT"), ("fe80::1", "DIRECT"),
            ("2001:4860:4860::8888", "PROXY"),
            ("example.com", "PROXY"),
        ]:
            with self.subTest(host=host):
                self.assertEqual(table.action_for(host), expected)

    def test_invalid_ip_cidr_stops_rule_loading(self):
        self.write_rules("IP-CIDR,999.0.0.0/8,DIRECT", "MATCH,PROXY")
        table = droidbridge.RouteTable.load(droidbridge.load_config())
        self.assertTrue(table.error)
        self.assertIn("IP-CIDR", table.error)
        self.assertEqual(table.rules, [])

    def test_first_match_and_domain_suffix_boundaries(self):
        self.write_rules(
            "'DOMAIN,AI.corp.example,PROXY' # first match wins",
            "DOMAIN-SUFFIX,corp.example,DIRECT",
            "DOMAIN-KEYWORD,internal,DIRECT",
            "MATCH,PROXY",
        )
        table = droidbridge.RouteTable.load(droidbridge.load_config())
        self.assertFalse(table.error)
        for host, expected in [
            ("ai.corp.example.", "PROXY"), ("corp.example", "DIRECT"),
            ("api.corp.example", "DIRECT"), ("notcorp.example", "PROXY"),
            ("internal.test", "DIRECT"), ("other.test", "PROXY"),
        ]:
            with self.subTest(host=host):
                self.assertEqual(table.action_for(host), expected)

    def test_route_table_cache_hits_and_invalidates_on_change(self):
        with patch.object(droidbridge.RouteTable, "load", wraps=droidbridge.RouteTable.load) as spy:
            self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
            self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
            self.assertEqual(spy.call_count, 1)
            self.assertEqual(len(self.origin.requests), 2)

            self.write_rules("MATCH,PROXY")
            self.assertEqual(self.post("127.0.0.1"), (200, b"prompt"))
            self.assertEqual(spy.call_count, 2)
            self.assertEqual(len(self.origin.requests), 2)
            self.assertEqual(len(self.upstream.requests), 1)

    def test_chunked_post_forwarded_on_direct_and_proxy(self):
        def _send_chunked(host):
            target = f"http://{host}:{self.origin_port}/chunked"
            raw_req = (
                f"POST {target} HTTP/1.1\r\n"
                f"Host: {host}:{self.origin_port}\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n"
                "5;ext=1\r\nhello\r\n"
                "6\r\n world\r\n"
                "0\r\nX-Trailer: ignored\r\n\r\n"
            ).encode("ascii")
            with socket.create_connection(self.router.server_address, timeout=3) as sock:
                sock.sendall(raw_req)
                chunks = []
                while True:
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
            return b"".join(chunks)

        direct_resp = _send_chunked("127.0.0.1")
        proxy_resp = _send_chunked("localhost")
        self.assertTrue(direct_resp.endswith(b"\r\n\r\nhello world"), direct_resp)
        self.assertTrue(proxy_resp.endswith(b"\r\n\r\nhello world"), proxy_resp)
        self.assertEqual(self.origin.requests, [("POST", "/chunked", b"hello world")])
        self.assertEqual(self.upstream.requests, [
            ("POST", f"http://localhost:{self.origin_port}/chunked", b"hello world")
        ])

    def test_detailed_error_recorded_for_upstream_failures(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dead_sock:
            dead_sock.bind(("127.0.0.1", 0))
            dead_port = dead_sock.getsockname()[1]

        self.write_rules(
            f"upstream: http://127.0.0.1:{dead_port}",
        )
        # Re-write with rules block including upstream
        self.rules_path.write_text(
            f"upstream: http://127.0.0.1:{dead_port}\nrules:\n  - MATCH,PROXY\n",
            encoding="utf-8",
        )
        with droidbridge._proxy_events_lock:
            droidbridge._proxy_events.clear()

        with socket.create_connection(self.router.server_address, timeout=3) as client:
            client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            resp = client.recv(4096).decode("utf-8", errors="replace")
        self.assertIn("502", resp)
        with droidbridge._proxy_events_lock:
            latest = droidbridge._proxy_events[0]
        self.assertFalse(latest["ok"])
        self.assertIn("手机上游拒绝连接", latest["error"])

    def test_rules_helpers_extract_save_and_quick_add(self):
        self.assertEqual(droidbridge.extract_test_host("https://API.cmaiot.cn:8443/v1?a=1"), "api.cmaiot.cn")
        self.assertEqual(droidbridge.extract_test_host("[::1]:8080"), "::1")

        cfg = droidbridge.load_config()
        table = droidbridge.RouteTable.load_from_text("rules:\n  - DOMAIN,a.test,DIRECT\n  - MATCH,PROXY\n", cfg)
        self.assertFalse(table.error)
        rule, idx = table.match_detail("a.test")
        self.assertEqual((rule.action, idx), ("DIRECT", 1))

        bad_table = droidbridge.save_rules_text(cfg, "rules:\n  - GEOIP,CN,DIRECT\n")
        self.assertTrue(bad_table.error)
        # Disk rules remain untouched and valid
        self.assertFalse(droidbridge.RouteTable.load(cfg).error)

        res1 = droidbridge.quick_add_rule(cfg, "foo.example:443", "DIRECT")
        self.assertTrue(res1["ok"] and res1["changed"] and not res1["updated"])
        self.assertEqual(res1["rule"], "DOMAIN,foo.example,DIRECT")
        self.assertEqual(droidbridge.RouteTable.load(cfg).action_for("foo.example"), "DIRECT")

        res_dup = droidbridge.quick_add_rule(cfg, "foo.example", "DIRECT")
        self.assertTrue(res_dup["ok"] and not res_dup["changed"])

        res_upd = droidbridge.quick_add_rule(cfg, "foo.example", "PROXY")
        self.assertTrue(res_upd["ok"] and res_upd["changed"] and res_upd["updated"])
        self.assertEqual(droidbridge.RouteTable.load(cfg).action_for("foo.example"), "PROXY")

        res_ip = droidbridge.quick_add_rule(cfg, "1.2.3.4", "DIRECT")
        self.assertEqual(res_ip["rule"], "IP-CIDR,1.2.3.4/32,DIRECT")

    def test_firefox_profile_discovery_and_sync(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            appdata = base / "AppData"
            ff_root = appdata / "Mozilla" / "Firefox"
            rel_prof = ff_root / "Profiles" / "rel.default-release"
            old_prof = ff_root / "Profiles" / "old.default"
            (rel_prof / "extensions").mkdir(parents=True)
            old_prof.mkdir(parents=True)

            (ff_root / "profiles.ini").write_text(
                "[Install123]\nDefault=Profiles/rel.default-release\n\n"
                "[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/old.default\nDefault=1\n",
                encoding="utf-8",
            )
            discovered = droidbridge.discover_firefox_default_profile(
                r"C:\Program Files\Mozilla Firefox\firefox.exe", appdata_dir=str(appdata)
            )
            self.assertEqual(discovered, rel_prof)

            (rel_prof / "cookies.sqlite").write_bytes(b"sqlite")
            (rel_prof / "extensions" / "ext@example.xpi").write_bytes(b"xpi")
            (rel_prof / "addonStartup.json.lz4").write_bytes(b"cache")
            (rel_prof / "parent.lock").write_bytes(b"")
            src_escaped = str(rel_prof).replace("\\", "\\\\")
            (rel_prof / "pkcs11.txt").write_text(f"configdir='sql:{src_escaped}'\n", encoding="utf-8")
            (rel_prof / "extensions.json").write_text(
                json.dumps({"addons": [{"path": str(rel_prof / "extensions" / "ext@example.xpi"), "rootURI": rel_prof.as_uri()}]}),
                encoding="utf-8",
            )

            profiles_dir = base / "profiles"
            cfg = {
                "proxy": {"host": "127.0.0.1", "port": 5038, "listen_host": "127.0.0.1", "listen_port": 10086, "enabled": True},
                "apps": [],
            }
            app = {"id": "ff_1", "name": "FireFox", "exe": r"C:\Program Files\Mozilla Firefox\firefox.exe", "args": "", "kind": "firefox"}
            with patch.object(droidbridge, "PROFILES_DIR", profiles_dir):
                res = droidbridge.sync_firefox_profile(app, cfg, source_dir=rel_prof)
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["extensions"], 1)
                dst = profiles_dir / "ff_1"
                self.assertTrue((dst / "cookies.sqlite").is_file())
                self.assertFalse((dst / "addonStartup.json.lz4").exists())
                self.assertFalse((dst / "parent.lock").exists())
                self.assertIn(str(dst).replace("\\", "\\\\"), (dst / "pkcs11.txt").read_text(encoding="utf-8"))
                self.assertNotIn("rel.default-release", (dst / "extensions.json").read_text(encoding="utf-8"))
                self.assertIn("10086", (dst / "user.js").read_text(encoding="utf-8"))

                with patch.object(droidbridge, "is_firefox_profile_locked", return_value=True):
                    blocked = droidbridge.sync_firefox_profile(app, cfg, source_dir=rel_prof)
                    self.assertFalse(blocked["ok"])

    def test_tray_controller_message_loop_and_cleanup(self):
        if droidbridge.os.name != "nt":
            self.skipTest("Windows-only tray test")
        calls = []
        opened = threading.Event()
        toggled = threading.Event()
        tray = droidbridge.TrayController(
            on_open=lambda: (calls.append("open"), opened.set()),
            on_toggle_proxy=lambda: (calls.append("toggle"), toggled.set()),
            on_quit=lambda: calls.append("quit"),
            is_proxy_enabled=lambda: True,
            tooltip="DroidBridge Test",
        )
        with patch.object(droidbridge._shell32, "Shell_NotifyIconW", return_value=1):
            started = tray.start(timeout=2.0)
            self.assertTrue(started)
            self.assertTrue(tray.active)
            tray.update_tooltip("DroidBridge Updated")
            droidbridge._user32.PostMessageW(tray._hwnd, tray.WM_COMMAND, tray.CMD_OPEN, 0)
            droidbridge._user32.PostMessageW(tray._hwnd, tray.WM_COMMAND, tray.CMD_TOGGLE_PROXY, 0)
            self.assertTrue(opened.wait(timeout=2.0))
            self.assertTrue(toggled.wait(timeout=2.0))
            tray.stop()
        self.assertFalse(tray.active)
        self.assertEqual(calls, ["open", "toggle"])


class SingleRouteInjectionTests(unittest.TestCase):
    def config(self):
        return {
            "proxy": {
                "host": "127.0.0.1",
                "port": 5038,
                "listen_host": "127.0.0.1",
                "listen_port": 10086,
                "rules_file": "rules.yaml",
                "enabled": True,
            },
            "apps": [],
        }

    def test_all_injection_targets_use_local_router(self):
        cfg = self.config()
        cfg["proxy"]["router_enabled"] = False
        cfg["proxy"]["bypass"] = ["localhost", "*.corp.example"]

        self.assertEqual(droidbridge.proxy_url(cfg), "http://127.0.0.1:10086")
        self.assertEqual(droidbridge.proxy_probe_target(cfg), ("127.0.0.1", 10086))

        _, env = droidbridge.build_env(cfg)
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:10086")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:10086")
        self.assertEqual(env["ALL_PROXY"], "http://127.0.0.1:10086")
        self.assertEqual(env["NO_PROXY"], "")

        app = {"exe": r"C:\Apps\Chat\Chat.exe", "args": "", "kind": "electron"}
        cmd, kind, injected = droidbridge.build_cmd(app, cfg)
        self.assertEqual(kind, "electron")
        self.assertIn("--proxy-server=http://127.0.0.1:10086", cmd)
        self.assertIn("--proxy-server", injected)
        self.assertFalse(any(arg.startswith("--proxy-bypass-list") for arg in cmd))

    def test_firefox_prefs_have_no_second_exception_path(self):
        text, summary = droidbridge.build_firefox_user_js(self.config())
        self.assertIn('user_pref("network.proxy.http", "127.0.0.1");', text)
        self.assertIn('user_pref("network.proxy.http_port", 10086);', text)
        self.assertIn('user_pref("network.proxy.no_proxies_on", "");', text)
        self.assertIn("http/ssl=127.0.0.1:10086", summary)

    def test_legacy_config_fields_are_removed_on_load(self):
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps({
                "proxy": {
                    "host": "127.0.0.1",
                    "port": 5038,
                    "listen_host": "127.0.0.1",
                    "listen_port": 10086,
                    "rules_file": str(Path(directory) / "rules.yaml"),
                    "router_enabled": False,
                    "bypass": ["localhost", "*.corp.example"],
                },
                "apps": [{
                    "id": "legacy",
                    "name": "Legacy",
                    "exe": r"C:\Apps\Legacy.exe",
                    "bypass": ["internal.example"],
                }],
            }), encoding="utf-8")
            with patch.object(droidbridge, "CONFIG_PATH", config_path):
                cfg = droidbridge.load_config()

            self.assertNotIn("router_enabled", cfg["proxy"])
            self.assertNotIn("bypass", cfg["proxy"])
            self.assertNotIn("bypass", cfg["apps"][0])
            persisted = json.loads(config_path.read_text(encoding="utf-8"))
            self.assertNotIn("router_enabled", persisted["proxy"])
            self.assertNotIn("bypass", persisted["proxy"])
            self.assertNotIn("bypass", persisted["apps"][0])

    def test_proxy_events_retention_cap_and_clear(self):
        droidbridge.clear_proxy_events()
        self.assertGreaterEqual(droidbridge.MAX_PROXY_EVENTS, 300)
        total = droidbridge.MAX_PROXY_EVENTS + 25
        for idx in range(total):
            droidbridge._record_proxy_event(f"host-{idx}.example", "DIRECT", ok=True, rule="MATCH,DIRECT")

        with droidbridge._proxy_events_lock:
            snapshot = list(droidbridge._proxy_events)
        self.assertEqual(len(snapshot), droidbridge.MAX_PROXY_EVENTS)
        self.assertEqual(snapshot[0]["host"], f"host-{total - 1}.example")
        self.assertEqual(snapshot[-1]["host"], "host-25.example")

        cleared = droidbridge.clear_proxy_events()
        self.assertEqual(cleared, droidbridge.MAX_PROXY_EVENTS)
        with droidbridge._proxy_events_lock:
            self.assertEqual(droidbridge._proxy_events, [])

    def test_query_exit_ip_success_offline_and_invalid(self):
        cfg = self.config()

        class FakeResp:
            def __init__(self, body: bytes):
                self._body = body

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self, _limit=-1):
                return self._body

        captured = {}

        class FakeOpener:
            def __init__(self, responses, rendezvous):
                self._responses = responses
                self._rendezvous = rendezvous

            def open(self, req, timeout=None):
                captured.setdefault("urls", []).append(req.full_url)
                if self._rendezvous is not None:
                    try:
                        self._rendezvous.wait(timeout=2)
                    except threading.BrokenBarrierError:
                        pass
                nxt = self._responses[req.full_url]
                if isinstance(nxt, Exception):
                    raise nxt
                return FakeResp(nxt)

        with patch.object(droidbridge, "probe_proxy", return_value=(False, 1)):
            offline = droidbridge.query_exit_ip(cfg)
        self.assertFalse(offline["ok"])
        self.assertIn("离线", offline["error"])

        seen_proxies = []
        real_proxy_handler = droidbridge.urllib.request.ProxyHandler

        def fake_proxy_handler(proxies):
            seen_proxies.append(proxies)
            return real_proxy_handler(proxies)

        primary_payload = {
            "ip": "87.86.22.214",
            "country_code": "JP",
            "country": "Japan",
            "region": "Tokyo",
            "city": "Tokyo",
            "isp": "HYW",
            "asn": 11421,
            "timezone": "Asia/Tokyo",
        }
        geo_payload = json.dumps(primary_payload).encode("utf-8")

        secondary_payload = {
            "ip": "87.86.22.214",
            "countryCode": "JP",
            "country": "Japan",
            "region": "Tokyo",
            "city": "Tokyo",
            "asOrganization": "Private Customer",
            "asn": 11421,
            "timezone": "Asia/Tokyo",
            "fraudScore": 0,
            "isResidential": False,
            "isBroadcast": False,
        }
        ippure_payload = json.dumps(secondary_payload).encode("utf-8")

        primary_url = "https://api.ip.sb/geoip"
        ippure_url = "https://my.ippure.com/v1/info"
        plain_ip_url = "https://api.ip.sb/ip"

        def query(primary, secondary, plain=None, rendezvous=None):
            captured["urls"] = []
            seen_proxies.clear()
            responses = {primary_url: primary, ippure_url: secondary, plain_ip_url: plain}
            with (
                patch.object(droidbridge, "probe_proxy", return_value=(True, 2)),
                patch.object(droidbridge.urllib.request, "ProxyHandler", side_effect=fake_proxy_handler),
                patch.object(droidbridge.urllib.request, "build_opener", return_value=FakeOpener(responses, rendezvous)),
            ):
                return droidbridge.query_exit_ip(cfg)

        both_started = threading.Barrier(2)
        merged = query(geo_payload, ippure_payload, rendezvous=both_started)
        self.assertFalse(both_started.broken, "Both detail lookups must run concurrently")
        self.assertCountEqual(captured["urls"], [primary_url, ippure_url])
        self.assertEqual(seen_proxies, [{"http": "http://127.0.0.1:5038", "https": "http://127.0.0.1:5038"}] * 2)
        self.assertTrue(merged["ok"])
        self.assertEqual(merged["ip"], "87.86.22.214")
        self.assertEqual(merged["country_code"], "JP")
        self.assertEqual(merged["location"], "Japan, Tokyo")
        self.assertEqual(merged["isp"], "HYW")
        self.assertEqual(merged["asn"], 11421)
        self.assertEqual(merged["source"], primary_url)
        self.assertEqual(merged["tag_source"], ippure_url)
        self.assertEqual(merged["fraud_score"], 0)
        self.assertIs(merged["is_residential"], False)
        self.assertIs(merged["is_broadcast"], False)

        for raw, expected in [(True, True), (False, False), ("false", None)]:
            with self.subTest(broadcast=raw):
                broadcast_payload = json.dumps({"ip": merged["ip"], "isBroadcast": raw}).encode("utf-8")
                broadcast_only = query(geo_payload, broadcast_payload)
                self.assertIs(broadcast_only["is_broadcast"], expected)
                self.assertEqual(broadcast_only["tag_source"], ippure_url if expected is not None else "")

        other_ip = json.dumps({**secondary_payload, "ip": "198.51.100.77"}).encode("utf-8")
        for case, secondary in {"different IP": other_ip, "read error": http.client.IncompleteRead(b"")}.items():
            with self.subTest(case=case):
                primary_only = query(geo_payload, secondary)
                self.assertEqual(primary_only["source"], primary_url)
                self.assertEqual(primary_only["ip"], "87.86.22.214")
                self.assertIsNone(primary_only["fraud_score"])
                self.assertIsNone(primary_only["is_residential"])
                self.assertIsNone(primary_only["is_broadcast"])

        primary_failures = {
            "HTTP error": urllib.error.HTTPError(primary_url, 403, "Forbidden", None, None),
            "timeout": TimeoutError("timed out"),
            "missing details": b'{"ip":"87.86.22.214","country":"Japan","asn":11421}',
        }
        for case, primary_response in primary_failures.items():
            with self.subTest(case=case):
                ok_ippure = query(primary_response, ippure_payload)
                self.assertTrue(ok_ippure["ok"])
                self.assertEqual(ok_ippure["source"], ippure_url)
                self.assertEqual(ok_ippure["country_code"], "JP")
                self.assertEqual(ok_ippure["location"], "Japan, Tokyo")
                self.assertEqual(ok_ippure["isp"], "Private Customer")
                self.assertEqual(ok_ippure["asn"], 11421)
                self.assertEqual(ok_ippure["fraud_score"], 0)
                self.assertIs(ok_ippure["is_residential"], False)
                self.assertIs(ok_ippure["is_broadcast"], False)
                self.assertCountEqual(captured["urls"], [primary_url, ippure_url])

        partial = query(b'{"ip":"87.86.22.214","country":"Japan"}', b"<html>error</html>")
        self.assertTrue(partial["ok"])
        self.assertEqual(partial["source"], primary_url)
        self.assertEqual(partial["location"], "Japan")
        self.assertCountEqual(captured["urls"], [primary_url, ippure_url])

        # Fallback to /ip plain-text IPv6 when both detailed endpoints fail.
        ok_fallback = query(b"<html>502</html>", b"not-json", b"2001:db8::1\n")
        self.assertTrue(ok_fallback["ok"])
        self.assertEqual(ok_fallback["ip"], "2001:db8::1")
        self.assertEqual(ok_fallback["source"], plain_ip_url)
        self.assertEqual(ok_fallback["location"], "")
        self.assertIsNone(ok_fallback["fraud_score"])
        self.assertIsNone(ok_fallback["is_residential"])
        self.assertIsNone(ok_fallback["is_broadcast"])
        self.assertCountEqual(captured["urls"][:-1], [primary_url, ippure_url])
        self.assertEqual(captured["urls"][-1], plain_ip_url)

        bad_body = query(b"<html>error</html>", b"{}", b"not-an-ip")
        self.assertFalse(bad_body["ok"])
        self.assertIn("异常", bad_body["error"])

        timed_out = query(TimeoutError("timed out"), TimeoutError("timed out"), TimeoutError("timed out"))
        self.assertFalse(timed_out["ok"])
        self.assertIn("超时", timed_out["error"])

    def test_close_ui_windows_and_tray_quit_close_only_app_windows(self):
        fake_windows = {
            101: (True, "Chrome_WidgetWin_1", 4001, droidbridge.UI_WINDOW_TITLE),
            102: (True, "Chrome_WidgetWin_1", 4002, droidbridge.UI_WINDOW_TITLE),
            103: (True, "CabinetWClass", 4003, "DroidBridge"),
            104: (True, "Chrome_WidgetWin_1", 4010, "Test · DroidBridge 手机应用"),
            105: (False, "Chrome_WidgetWin_1", 4010, droidbridge.UI_WINDOW_TITLE),
        }
        closed_hwnds = []
        still_alive = {101, 102, 103, 104, 105}

        class FakeFunc:
            def __init__(self, fn):
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                return self._fn(*args)

        class FakeUser32:
            def __init__(self):
                self.EnumWindows = FakeFunc(self._enum_windows)
                self.IsWindowVisible = FakeFunc(lambda h: fake_windows[h][0])
                self.GetClassNameW = FakeFunc(self._get_class)
                self.GetWindowThreadProcessId = FakeFunc(self._get_pid)
                self.GetWindowTextLengthW = FakeFunc(lambda h: len(fake_windows[h][3]))
                self.GetWindowTextW = FakeFunc(self._get_text)
                self.PostMessageW = FakeFunc(self._post_msg)
                self.IsWindow = FakeFunc(lambda h: h in still_alive)

            def _enum_windows(self, cb, lparam):
                for hwnd in list(fake_windows):
                    if not cb(hwnd, lparam):
                        break
                return 1

            def _get_class(self, hwnd, buf, _size):
                val = fake_windows[hwnd][1]
                buf.value = val
                return len(val)

            def _get_pid(self, hwnd, pid_ptr):
                pid_ptr._obj.value = fake_windows[hwnd][2]
                return 1

            def _get_text(self, hwnd, buf, _size):
                val = fake_windows[hwnd][3]
                buf.value = val
                return len(val)

            def _post_msg(self, hwnd, msg, _wparam, _lparam):
                closed_hwnds.append((hwnd, msg))
                still_alive.discard(hwnd)
                return 1

        u32 = FakeUser32()
        desktop = type("FakeBrowserJob", (), {"contains": lambda self, pid: pid in {4001, 4010}})()
        with patch.object(droidbridge, "_desktop_job", desktop):
            self.assertEqual(droidbridge._find_ui_windows(u32, title=droidbridge.UI_WINDOW_TITLE), [101])
            fake_windows[101] = (False, *fake_windows[101][1:])
            self.assertFalse(droidbridge.focus_window_by_title(droidbridge.UI_WINDOW_TITLE, user32=u32))
            fake_windows[101] = (True, *fake_windows[101][1:])
            count = droidbridge.close_ui_windows(wait_timeout=0.1, user32=u32)

        self.assertEqual(count, 2)
        self.assertEqual(closed_hwnds, [
            (101, droidbridge.TrayController.WM_CLOSE),
            (104, droidbridge.TrayController.WM_CLOSE),
        ])

        calls = []
        with (
            patch.object(droidbridge, "cancel_pending_quit", side_effect=lambda: calls.append("cancel")),
            patch.object(droidbridge, "close_ui_windows", side_effect=lambda: calls.append("close_ui")),
            patch.object(droidbridge, "stop_tray", side_effect=lambda: calls.append("stop_tray")),
            patch.object(droidbridge, "_do_shutdown", side_effect=lambda: calls.append("shutdown")),
        ):
            droidbridge._quit_from_tray()
        self.assertEqual(calls, ["cancel", "close_ui", "stop_tray", "shutdown"])


if __name__ == "__main__":
    unittest.main()
