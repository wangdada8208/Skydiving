"""End-to-end integration tests for Split-TLS, SOCKS5, CA signing, and Skydive protocol bridge."""

from __future__ import annotations

import http.client
import json
import shutil
import socket
import ssl
import struct
import tempfile
import unittest
from pathlib import Path

from skydiving.certs import ensure_host_leaf_cert, ensure_local_ca, verify_cert_chain
from skydiving.config import SkydivingConfig
from skydiving.routes import render_pf_anchor
from skydiving.split_proxy import Socks5ProxyServer, SplitTLSServer, is_intercepted_path


class TestSplitBridgeE2E(unittest.TestCase):
    def test_intercept_vs_passthrough_separation(self) -> None:
        for p in (
            "/healthz",
            "/robots.txt",
            "/backend-api/tbo/primary",
            "/backend-api/wham/usage",
            "/ces/v1/rgstr",
            "/realtime/sd",
            "/v1/connect",
            "/realtime/sd?model=test",
        ):
            self.assertTrue(is_intercepted_path(p), f"expected intercepted: {p}")

        for p in (
            "/",
            "/backend-api/conversation",
            "/api/auth/session",
            "/auth/login",
            "/c/12345",
        ):
            self.assertFalse(is_intercepted_path(p), f"expected passthrough: {p}")

    def test_pf_anchor_rules_are_loopback_only_without_pass_shortcut(self) -> None:
        rules = render_pf_anchor("com.skydiving.local", 8443)
        self.assertIn("rdr on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 443 -> 127.0.0.1 port 8443", rules)
        self.assertIn("rdr on lo0 inet6 proto tcp from ::1 to ::1 port 443 -> ::1 port 8443", rules)
        self.assertNotIn("rdr pass", rules)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for real TLS cert tests")
    def test_ca_and_leaf_cert_chain_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            ca_res = ensure_local_ca(ca_p, apply=True)
            self.assertEqual(ca_res["status"], "generated")
            self.assertTrue(ca_p.is_file())
            self.assertTrue(ca_p.with_suffix(".key").is_file())

            leaf_res = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            self.assertEqual(leaf_res["status"], "generated")
            self.assertTrue(verify_cert_chain(Path(leaf_res["cert_path"]), ca_p))

            # Second call reuses valid cached leaf cert
            leaf_res2 = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            self.assertEqual(leaf_res2["status"], "exists")
            self.assertFalse(leaf_res2["generated"])

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for live Split-TLS tests")
    def test_live_split_tls_skydive_routes_passthrough_and_socks5(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            cfg.dual_model.primary.provider = "custom"
            cfg.dual_model.primary.model = "group/gpt-6.1-terra"
            cfg.realtime.upstream_url = ""

            passthrough_calls: list[tuple[str, str]] = []

            def fake_passthrough(host: str, method: str, target: str, _hdrs: dict[str, str], _body: bytes):
                passthrough_calls.append((host, target))
                return 200, "OK", b'{"passthrough":true}', "application/json"

            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, passthrough_fn=fake_passthrough)
            tls_port = bridge.start()
            socks = Socks5ProxyServer(port=0, split_tls_port=tls_port, target_hosts=("chatgpt.com",))
            socks_port = socks.start()
            try:
                client_ctx = ssl.create_default_context(cafile=str(ca_p))

                def tls_req(method: str, path: str, body: bytes | None = None) -> tuple[int, dict]:
                    raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5.0)
                    tls_s = client_ctx.wrap_socket(raw, server_hostname="chatgpt.com")
                    conn = http.client.HTTPConnection("chatgpt.com", tls_port, timeout=5.0)
                    conn.sock = tls_s
                    conn.request(method, path, body=body, headers={"Host": "chatgpt.com"})
                    resp = conn.getresponse()
                    data = resp.read()
                    conn.close()
                    return resp.status, (json.loads(data.decode("utf-8")) if data else {})

                # 1. Intercepted Skydive preflight & health routes
                st, health = tls_req("GET", "/healthz")
                self.assertEqual(st, 200)
                self.assertEqual(health["protocol"], "skydive-v1")
                self.assertFalse(health["realtime_upstream_configured"])

                st, _ = tls_req("GET", "/robots.txt")
                self.assertEqual(st, 200)

                st, dot = tls_req("GET", "/backend-api/tbo/primary")
                self.assertEqual(st, 200)
                self.assertTrue(dot["selection"]["available"])

                st, usage = tls_req("GET", "/backend-api/wham/usage")
                self.assertEqual(st, 200)
                self.assertEqual(usage["plan_type"], "pro")

                st, rgstr = tls_req("POST", "/ces/v1/rgstr", b"{}")
                self.assertEqual(st, 200)
                self.assertEqual(rgstr, {})

                # 2. WebRTC signaling without realtime upstream -> clear 501 diagnostic
                st, err = tls_req("POST", "/realtime/sd", b'{"sdp":"v=0"}')
                self.assertEqual(st, 501)
                self.assertEqual(err["error"]["code"], "realtime_voice_not_configured")

                # 3. Non-intercepted ChatGPT route -> transparent passthrough
                st, pt = tls_req("GET", "/backend-api/conversation")
                self.assertEqual(st, 200)
                self.assertTrue(pt["passthrough"])
                self.assertEqual(passthrough_calls, [("chatgpt.com", "/backend-api/conversation")])

                # 4. SOCKS5 CONNECT chatgpt.com:443 -> routes into Split-TLS
                s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
                s.sendall(b"\x05\x01\x00")
                self.assertEqual(s.recv(2), b"\x05\x00")
                host_b = b"chatgpt.com"
                s.sendall(b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", 443))
                reply = s.recv(10)
                self.assertEqual(reply[:2], b"\x05\x00")
                with client_ctx.wrap_socket(s, server_hostname="chatgpt.com") as ts:
                    ts.sendall(b"GET /healthz HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\n\r\n")
                    raw_resp = ts.recv(4096)
                    self.assertIn(b"200 OK", raw_resp)
                    self.assertIn(b"skydive-v1", raw_resp)
            finally:
                socks.stop()
                bridge.stop()

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for live Split-TLS tests")
    def test_realtime_signaling_forwards_when_upstream_configured(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            cfg.realtime.upstream_url = "http://127.0.0.1:19999"

            seen: list[tuple[str, bytes]] = []

            def fake_opener(endpoint: str, body: bytes, _hdrs: dict[str, str]):
                seen.append((endpoint, body))
                return 200, "application/json", b'{"sdp":"v=0-answer","type":"answer"}'

            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, realtime_opener=fake_opener)
            tls_port = bridge.start()
            try:
                ctx = ssl.create_default_context(cafile=str(ca_p))
                raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5.0)
                tls_s = ctx.wrap_socket(raw, server_hostname="chatgpt.com")
                conn = http.client.HTTPConnection("chatgpt.com", tls_port, timeout=5.0)
                conn.sock = tls_s
                conn.request("POST", "/realtime/sd?voice=default", body=b'{"sdp":"offer"}', headers={"Host": "chatgpt.com"})
                resp = conn.getresponse()
                payload = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(payload["type"], "answer")
                self.assertEqual(seen[0][0], "http://127.0.0.1:19999/realtime/sd?voice=default")
            finally:
                bridge.stop()


if __name__ == "__main__":
    unittest.main()
