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

    def test_http_request_repeated_headers_chunked_and_zero_length_framing(self) -> None:
        import threading
        from skydiving.split_proxy import _read_http_request

        # 1. Repeated Cookie (joined with '; ') and repeated custom header (joined with ', ') + Content-Length: 0 slicing
        srv_sock, cli_sock = socket.socketpair()
        try:
            raw = (
                b"POST /backend-api/conversation HTTP/1.1\r\n"
                b"Host: chatgpt.com\r\n"
                b"Cookie: a=1\r\n"
                b"Cookie: b=2\r\n"
                b"X-Custom: first\r\n"
                b"X-Custom: second\r\n"
                b"Content-Length: 0\r\n\r\n"
                b"TRAILING_PIPELINED_BYTES"
            )
            cli_sock.sendall(raw)
            cli_sock.shutdown(socket.SHUT_WR)
            req = _read_http_request(srv_sock)
            self.assertIsNotNone(req)
            assert req is not None
            method, target, _ver, hdrs, body = req
            self.assertEqual(method, "POST")
            self.assertEqual(target, "/backend-api/conversation")
            self.assertEqual(hdrs["cookie"], "a=1; b=2")
            self.assertEqual(hdrs["x-custom"], "first, second")
            self.assertEqual(body, b"")
        finally:
            srv_sock.close()
            cli_sock.close()

        # 2. Chunked transfer encoding with hex sizes, chunk extensions, and trailers
        srv_sock2, cli_sock2 = socket.socketpair()
        try:
            def _send_chunked() -> None:
                cli_sock2.sendall(
                    b"POST /backend-api/conversation HTTP/1.1\r\n"
                    b"Host: chatgpt.com\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n"
                    b"a;ext=val\r\n0123456789\r\n"
                    b"5\r\nhello\r\n"
                    b"0;done=1\r\nX-Checksum: abc\r\n\r\n"
                )
            t = threading.Thread(target=_send_chunked, daemon=True)
            t.start()
            req2 = _read_http_request(srv_sock2)
            t.join(timeout=2.0)
            self.assertIsNotNone(req2)
            assert req2 is not None
            self.assertEqual(req2[4], b"0123456789hello")
        finally:
            srv_sock2.close()
            cli_sock2.close()

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for TLS framing tests")
    def test_sse_incremental_flushing_and_empty_post_content_length_zero(self) -> None:
        import os
        import threading
        from unittest.mock import patch
        from skydiving.certs import ensure_host_leaf_cert
        from skydiving.split_proxy import forward_passthrough_https_ex

        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "ca.pem"
            leaf = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(leaf["fullchain_path"], leaf["key_path"])
            cli_ctx = ssl.create_default_context(cafile=str(ca_p))

            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", 0))
            ls.listen(5)
            up_port = int(ls.getsockname()[1])
            allow_chunk2 = threading.Event()
            seen_posts: list[str] = []
            stop_ev = threading.Event()

            def _upstream() -> None:
                ls.settimeout(0.2)
                while not stop_ev.is_set():
                    try:
                        c, _ = ls.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with srv_ctx.wrap_socket(c, server_side=True) as ts:
                        raw = ts.recv(4096).decode("iso-8859-1", errors="replace")
                        if raw.startswith("GET /sse-live"):
                            ts.sendall(
                                b"HTTP/1.1 200 OK\r\n"
                                b"Content-Type: text/event-stream\r\n"
                                b"Connection: close\r\n\r\n"
                                b"data: first-token\n\n"
                            )
                            # Wait until client confirms receipt of first-token before sending second!
                            allow_chunk2.wait(timeout=5.0)
                            ts.sendall(b"data: second-token\n\n")
                        else:
                            seen_posts.append(raw)
                            ts.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")

            t = threading.Thread(target=_upstream, daemon=True)
            t.start()
            real_conn = socket.create_connection
            try:
                with patch.dict(os.environ, {}, clear=True), patch(
                    "skydiving.dns_bypass.socket.create_connection",
                    side_effect=lambda addr, timeout=None: real_conn(("127.0.0.1", up_port), timeout=timeout),
                ):
                    # 1. Incremental SSE flush test (proves read1 flushes without waiting for 16 KiB or EOF)
                    c_a, c_b = socket.socketpair()
                    c_b.settimeout(3.0)
                    sse_res: list[tuple] = []

                    def _run_sse() -> None:
                        try:
                            sse_res.append(
                                forward_passthrough_https_ex(
                                    "chatgpt.com",
                                    "GET",
                                    "/sse-live",
                                    {"host": "chatgpt.com"},
                                    b"",
                                    upstream_port=443,
                                    dns_resolver=lambda _h: "104.18.32.47",
                                    allow_doh=False,
                                    ssl_context=cli_ctx,
                                    stream_to=c_a,
                                )
                            )
                        finally:
                            c_a.close()

                    t_sse = threading.Thread(target=_run_sse, daemon=True)
                    t_sse.start()
                    got = bytearray()
                    while b"first-token" not in got:
                        part = c_b.recv(4096)
                        if not part:
                            break
                        got.extend(part)
                    self.assertIn(b"first-token", got)
                    self.assertNotIn(b"second-token", got)
                    allow_chunk2.set()
                    while True:
                        part = c_b.recv(4096)
                        if not part:
                            break
                        got.extend(part)
                    c_b.close()
                    t_sse.join(timeout=3.0)
                    self.assertIn(b"second-token", got)
                    self.assertTrue(sse_res and sse_res[0][7])

                    # 2. Empty POST preserves Content-Length: 0
                    st, _, _, _, _, _, _, _ = forward_passthrough_https_ex(
                        "chatgpt.com",
                        "POST",
                        "/empty-post",
                        {"host": "chatgpt.com"},
                        b"",
                        upstream_port=443,
                        dns_resolver=lambda _h: "104.18.32.47",
                        allow_doh=False,
                        ssl_context=cli_ctx,
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(seen_posts)
                    self.assertIn("content-length: 0", seen_posts[0].lower())
            finally:
                stop_ev.set()
                ls.close()
                t.join(timeout=2.0)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is required for WebSocket TLS relay tests")
    def test_websocket_single_thread_tls_relay_and_non_101_full_body(self) -> None:
        import os
        import threading
        from unittest.mock import patch
        from skydiving.certs import ensure_host_leaf_cert
        from skydiving.split_proxy import _forward_websocket_upgrade

        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "ca.pem"
            leaf = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(leaf["fullchain_path"], leaf["key_path"])
            cli_ctx = ssl.create_default_context(cafile=str(ca_p))

            # Upstream TLS server handling /ws-ok (101 bidirectional echo) and /ws-reject (403 with 100 KiB body)
            up_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            up_ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            up_ls.bind(("127.0.0.1", 0))
            up_ls.listen(5)
            up_port = int(up_ls.getsockname()[1])
            large_body = b"X" * 100_000
            stop_ev = threading.Event()

            def _up_srv() -> None:
                up_ls.settimeout(0.2)
                while not stop_ev.is_set():
                    try:
                        c, _ = up_ls.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with srv_ctx.wrap_socket(c, server_side=True) as ts:
                        req = ts.recv(4096)
                        if b"GET /ws-ok " in req:
                            ts.sendall(
                                b"HTTP/1.1 101 Switching Protocols\r\n"
                                b"Upgrade: websocket\r\n"
                                b"Connection: Upgrade\r\n\r\n"
                            )
                            for _ in range(2):
                                data = ts.recv(4096)
                                if not data:
                                    break
                                ts.sendall(b"echo:" + data)
                        else:
                            ts.sendall(
                                f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {len(large_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                                + large_body
                            )

            t_up = threading.Thread(target=_up_srv, daemon=True)
            t_up.start()

            # Local TLS pair helper for client_tls <-> test client
            def _make_tls_pair() -> tuple[ssl.SSLSocket, ssl.SSLSocket]:
                p_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                p_ls.bind(("127.0.0.1", 0))
                p_ls.listen(1)
                p_port = int(p_ls.getsockname()[1])
                box: list[ssl.SSLSocket] = []

                def _acc() -> None:
                    c, _ = p_ls.accept()
                    box.append(srv_ctx.wrap_socket(c, server_side=True))
                    p_ls.close()

                ta = threading.Thread(target=_acc, daemon=True)
                ta.start()
                raw_c = socket.create_connection(("127.0.0.1", p_port), timeout=3.0)
                c_tls = cli_ctx.wrap_socket(raw_c, server_hostname="chatgpt.com")
                ta.join(timeout=3.0)
                return box[0], c_tls

            real_conn = socket.create_connection
            try:
                with patch.dict(os.environ, {}, clear=True), patch(
                    "skydiving.dns_bypass.socket.create_connection",
                    side_effect=lambda addr, timeout=None: real_conn(
                        ("127.0.0.1", up_port) if addr[0] == "104.18.32.47" else addr,
                        timeout=timeout,
                    ),
                ):
                    # 1. Bidirectional 101 WebSocket TLS relay
                    srv_side, cli_side = _make_tls_pair()
                    res_box: list[tuple] = []

                    def _run_ws() -> None:
                        try:
                            res_box.append(
                                _forward_websocket_upgrade(
                                    srv_side,
                                    "chatgpt.com",
                                    "/ws-ok",
                                    {"upgrade": "websocket", "connection": "Upgrade"},
                                    b"",
                                    dns_resolver=lambda _h: "104.18.32.47",
                                    allow_doh=False,
                                    ssl_context=cli_ctx,
                                )
                            )
                        finally:
                            srv_side.close()

                    t_ws = threading.Thread(target=_run_ws, daemon=True)
                    t_ws.start()
                    cli_side.settimeout(3.0)
                    resp_hdr = cli_side.recv(4096)
                    self.assertIn(b"101 Switching Protocols", resp_hdr)
                    cli_side.sendall(b"frame-1")
                    self.assertEqual(cli_side.recv(4096), b"echo:frame-1")
                    cli_side.sendall(b"frame-2")
                    self.assertEqual(cli_side.recv(4096), b"echo:frame-2")
                    cli_side.close()
                    t_ws.join(timeout=3.0)
                    self.assertEqual(res_box[0][0], 101)

                    # 2. Non-101 upgrade response forwards full 100 KiB body without truncation
                    srv_side2, cli_side2 = _make_tls_pair()
                    res_box2: list[tuple] = []

                    def _run_ws_403() -> None:
                        try:
                            res_box2.append(
                                _forward_websocket_upgrade(
                                    srv_side2,
                                    "chatgpt.com",
                                    "/ws-reject",
                                    {"upgrade": "websocket", "connection": "Upgrade"},
                                    b"",
                                    dns_resolver=lambda _h: "104.18.32.47",
                                    allow_doh=False,
                                    ssl_context=cli_ctx,
                                )
                            )
                        finally:
                            srv_side2.close()

                    t_ws2 = threading.Thread(target=_run_ws_403, daemon=True)
                    t_ws2.start()
                    cli_side2.settimeout(3.0)
                    received = bytearray()
                    while True:
                        chunk = cli_side2.recv(65536)
                        if not chunk:
                            break
                        received.extend(chunk)
                    cli_side2.close()
                    t_ws2.join(timeout=3.0)
                    self.assertEqual(res_box2[0][0], 403)
                    _, body_part = bytes(received).split(b"\r\n\r\n", 1)
                    self.assertEqual(len(body_part), len(large_body))
            finally:
                stop_ev.set()
                up_ls.close()
                t_up.join(timeout=2.0)

    def test_socks5_fragmented_handshake_and_post_connect_error_isolation(self) -> None:
        import threading
        import time as _time

        # Echo backend for SOCKS5
        echo_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        echo_ls.bind(("127.0.0.1", 0))
        echo_ls.listen(5)
        echo_port = int(echo_ls.getsockname()[1])
        stop_ev = threading.Event()

        def _echo_srv() -> None:
            echo_ls.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = echo_ls.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with c:
                    data = c.recv(1024)
                    if data:
                        c.sendall(b"OK:" + data)

        t_echo = threading.Thread(target=_echo_srv, daemon=True)
        t_echo.start()
        socks = Socks5ProxyServer(port=0, split_tls_port=8443, target_hosts=("chatgpt.com",))
        socks_port = socks.start()
        try:
            # 1. Fragmented SOCKS5 handshake (sent 1 byte at a time!) succeeds cleanly
            s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
            s.settimeout(3.0)
            for b in b"\x05\x01\x00":
                s.sendall(bytes([b]))
                _time.sleep(0.005)
            self.assertEqual(s.recv(2), b"\x05\x00")
            req_bytes = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port)
            for b in req_bytes:
                s.sendall(bytes([b]))
                _time.sleep(0.005)
            reply = s.recv(10)
            self.assertEqual(reply[:2], b"\x05\x00")
            s.sendall(b"ping")
            self.assertEqual(s.recv(1024), b"OK:ping")
            # After echo server closes, verify NO stray \x05\x05... SOCKS5 error bytes are injected
            tail = s.recv(1024)
            self.assertEqual(tail, b"")
            s.close()

            # 2. Truncated handshake closes cleanly without crashing server
            s_trunc = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
            s_trunc.sendall(b"\x05")
            s_trunc.close()
        finally:
            stop_ev.set()
            socks.stop()
            echo_ls.close()
            t_echo.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
