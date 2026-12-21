"""Tests for macOS Skydive end-to-end fixes: certs, 443 forwarder, DNS bypass, passthrough, e2e-check."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.certs import (
    ensure_host_leaf_cert,
    ensure_local_ca,
    inspect_ca_cert,
    inspect_leaf_cert,
    install_ca_system_trust,
    resolve_macos_user_keychain,
    verify_cert_chain,
    verify_cert_system_trust,
)
from skydiving.platform_ops import build_ca_trust_commands
from skydiving.config import SkydivingConfig
from skydiving.dns_bypass import (
    PassthroughLoopError,
    build_dns_query,
    clear_dns_cache,
    detect_https_proxy,
    is_non_loopback_ip,
    open_upstream_tls_socket,
    parse_dns_response,
    resolve_real_ips,
)
from skydiving.doctor import run_skydive_e2e_check
from skydiving.forwarder import (
    LoopbackTCPForwarder,
    forwarder_status,
    start_forwarder_daemon,
    stop_forwarder,
)
from skydiving.routes import TransactionalRouteManager
from skydiving.server import create_server
from skydiving.split_proxy import SplitTLSServer, forward_passthrough_https, forward_passthrough_https_ex


def _start_mock_udp_dns(answers: dict[str, list[str]], *, include_cname: bool = False) -> tuple[socket.socket, int, threading.Event, threading.Thread]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = int(sock.getsockname()[1])
    stop_ev = threading.Event()

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            tid = data[:2]
            # Parse question section end
            pos = 12
            labels: list[str] = []
            while pos < len(data) and data[pos] != 0:
                ln = data[pos]
                pos += 1
                labels.append(data[pos : pos + ln].decode("ascii", errors="ignore"))
                pos += ln
            pos += 5  # null + qtype + qclass
            qname = ".".join(labels).lower()
            question = data[12:pos]
            ips = answers.get(qname, [])
            ans_buf = bytearray()
            ancount = 0
            if include_cname and ips:
                cname_target = b"\x03cdn\x07example\x03com\x00"
                # Name pointer to question offset 12 (0xC00C)
                ans_buf.extend(b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 120, len(cname_target)) + cname_target)
                ancount += 1
            for ip_str in ips:
                packed = socket.inet_pton(socket.AF_INET, ip_str)
                ans_buf.extend(b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 90, 4) + packed)
                ancount += 1
            hdr = tid + struct.pack("!HHHHH", 0x8180, 1, ancount, 0, 0)
            sock.sendto(hdr + question + bytes(ans_buf), addr)

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return sock, port, stop_ev, t


class TestAppleTLSCerts(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_ca_and_leaf_cert_meet_apple_tls_requirements(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            ca_res = ensure_local_ca(ca_p, apply=True)
            self.assertEqual(ca_res["status"], "generated")
            ca_info = inspect_ca_cert(ca_p)
            self.assertTrue(ca_info["apple_tls_ok"], ca_info["issues"])
            self.assertEqual(ca_info["version"], 3)
            self.assertTrue(ca_info["is_ca"])
            self.assertIn("sha256", ca_info["signature_algorithm"].lower())

            leaf_res = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            self.assertEqual(leaf_res["status"], "generated")
            leaf_p = Path(leaf_res["cert_path"])
            fullchain_p = Path(leaf_res["fullchain_path"])
            self.assertTrue(fullchain_p.is_file())
            self.assertGreaterEqual(fullchain_p.read_text(encoding="utf-8").count("BEGIN CERTIFICATE"), 2)

            leaf_info = inspect_leaf_cert(leaf_p, expected_host="chatgpt.com")
            self.assertTrue(leaf_info["apple_tls_ok"], leaf_info["issues"])
            self.assertEqual(leaf_info["version"], 3)
            self.assertFalse(leaf_info["is_ca"])
            self.assertFalse(leaf_info["is_self_signed"])
            self.assertLessEqual(leaf_info["validity_days"], 398)
            self.assertIn("chatgpt.com", leaf_info["san_dns"])
            self.assertIn("*.chatgpt.com", leaf_info["san_dns"])
            self.assertIn("sha256", leaf_info["signature_algorithm"].lower())
            self.assertTrue(leaf_info["has_ski"])
            self.assertTrue(leaf_info["has_aki"])
            self.assertTrue(verify_cert_chain(leaf_p, ca_p))

            # No stray .srl file left next to CA
            self.assertFalse(ca_p.with_suffix(".srl").exists())

            # Private keys stay 0600 on POSIX
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ca_p.with_suffix(".key").stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(Path(leaf_res["key_path"]).stat().st_mode), 0o600)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_stale_non_compliant_leaf_cert_is_regenerated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            ensure_local_ca(ca_p, apply=True)
            ca_key = ca_p.with_suffix(".key")
            leaf_p = Path(td) / "chatgpt.com.pem"
            leaf_key = Path(td) / "chatgpt.com-key.pem"
            csr_p = Path(td) / "old.csr"
            # Generate legacy non-compliant leaf (825 days, no SAN/EKU/AKI/SKI)
            subprocess.run(
                ["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(leaf_key), "-out", str(csr_p), "-subj", "/CN=chatgpt.com"],
                check=True, capture_output=True,
            )
            subprocess.run(
                ["openssl", "x509", "-req", "-in", str(csr_p), "-CA", str(ca_p), "-CAkey", str(ca_key), "-set_serial", "0x1", "-out", str(leaf_p), "-days", "825"],
                check=True, capture_output=True,
            )
            self.assertTrue(verify_cert_chain(leaf_p, ca_p))
            bad_info = inspect_leaf_cert(leaf_p, expected_host="chatgpt.com")
            self.assertFalse(bad_info["apple_tls_ok"])

            # ensure_host_leaf_cert MUST detect non-compliance and regenerate cleanly
            res = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            self.assertEqual(res["status"], "generated")
            self.assertTrue(res["generated"])
            self.assertTrue(inspect_leaf_cert(leaf_p, expected_host="chatgpt.com")["apple_tls_ok"])


class TestLoopbackForwarder(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_forwarder_relays_tls_to_split_tls_and_handles_port_in_use(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            logs: list[str] = []
            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, log_fn=logs.append, warm_dns=False)
            tls_port = bridge.start()
            fwd = LoopbackTCPForwarder(listen_port=0, target_port=tls_port, listen_v6=None)
            fwd_port = fwd.start()
            try:
                ctx = ssl.create_default_context(cafile=str(ca_p))
                raw = socket.create_connection(("127.0.0.1", fwd_port), timeout=5.0)
                ts = ctx.wrap_socket(raw, server_hostname="chatgpt.com")
                conn = http.client.HTTPConnection("chatgpt.com", fwd_port, timeout=5.0)
                conn.sock = ts
                conn.request("GET", "/healthz", headers={"Host": "chatgpt.com", "Connection": "close"})
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(data["protocol"], "skydive-v1")
                self.assertTrue(any("INTERCEPT GET chatgpt.com/healthz -> 200" in ln for ln in logs))

                # Second forwarder on same port MUST raise clear already-in-use error
                dup = LoopbackTCPForwarder(listen_port=fwd_port, target_port=tls_port, listen_v6=None)
                with self.assertRaises(RuntimeError) as ctx_err:
                    dup.start()
                self.assertIn("already in use", str(ctx_err.exception))
            finally:
                fwd.stop()
                bridge.stop()

    def test_forwarder_daemon_start_idempotent_status_and_stop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pid_file = Path(td) / "state" / "forwarder.pid"
            log_file = Path(td) / "forwarder.log"
            # Pick a free ephemeral port
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                listen_port = int(s.getsockname()[1])

            started = start_forwarder_daemon(
                listen_port=listen_port,
                target_port=18443,
                pid_file=pid_file,
                log_file=log_file,
                listen_v6=None,
            )
            self.assertEqual(started["status"], "started", started)
            self.assertTrue(started["running"])
            self.assertTrue(pid_file.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(pid_file.stat().st_mode), 0o644)
            try:
                st = forwarder_status(pid_file=pid_file, listen_port=listen_port, target_port=18443)
                self.assertTrue(st["running"], st)
                self.assertTrue(st["port_open_v4"], st)

                # Idempotent re-start keeps same PID
                again = start_forwarder_daemon(
                    listen_port=listen_port,
                    target_port=18443,
                    pid_file=pid_file,
                    log_file=log_file,
                    listen_v6=None,
                )
                self.assertEqual(again["status"], "already_running")
                self.assertEqual(again["pid"], started["pid"])
            finally:
                stopped = stop_forwarder(pid_file=pid_file)
                self.assertTrue(stopped["stopped"], stopped)
                self.assertFalse(pid_file.exists())


    def test_windows_pid_command_line_prefers_native_win32_without_powershell(self) -> None:
        from skydiving.forwarder import _pid_command_line

        with patch("skydiving.forwarder.os.name", "nt"), patch(
            "skydiving.forwarder._win32_pid_command_line",
            return_value='C:\\Python312\\python.exe -m skydiving forwarder run --listen-port 443',
        ) as mock_win32, patch("skydiving.forwarder.subprocess.run") as mock_run:
            cmdline = _pid_command_line(4321)

        self.assertIn("skydiving", cmdline.lower())
        self.assertIn("forwarder", cmdline.lower())
        mock_win32.assert_called_once_with(4321)
        mock_run.assert_not_called()

    def test_windows_pid_command_line_falls_back_to_powershell_when_native_empty(self) -> None:
        from skydiving.forwarder import _pid_command_line

        fake_proc = subprocess.CompletedProcess(
            ["powershell"], 0, stdout="python.exe -m skydiving forwarder run\n", stderr=""
        )
        with patch("skydiving.forwarder.os.name", "nt"), patch(
            "skydiving.forwarder._win32_pid_command_line", return_value=""
        ), patch("skydiving.forwarder.subprocess.run", return_value=fake_proc) as mock_run:
            cmdline = _pid_command_line(4321)

        self.assertEqual(cmdline, "python.exe -m skydiving forwarder run")
        mock_run.assert_called_once()
        self.assertGreaterEqual(mock_run.call_args.kwargs.get("timeout", 0), 15.0)


class TestDNSBypassAndPassthrough(unittest.TestCase):
    def tearDown(self) -> None:
        clear_dns_cache()

    def test_dns_query_and_parser_reject_loopback_and_follow_cname(self) -> None:
        self.assertFalse(is_non_loopback_ip("127.0.0.1"))
        self.assertFalse(is_non_loopback_ip("127.0.0.9"))
        self.assertFalse(is_non_loopback_ip("::1"))
        self.assertFalse(is_non_loopback_ip("0.0.0.0"))
        self.assertTrue(is_non_loopback_ip("104.18.32.47"))

        tid, pkt = build_dns_query("chatgpt.com")
        self.assertEqual(struct.unpack("!H", pkt[:2])[0], tid)

        # Mock UDP DNS returning loopback + real IP behind a CNAME
        sock, port, stop_ev, t = _start_mock_udp_dns(
            {"chatgpt.com": ["127.0.0.1", "104.18.32.47"], "loop.test": ["127.0.0.1"]},
            include_cname=True,
        )
        try:
            ips = resolve_real_ips(
                "chatgpt.com",
                dns_servers=[("127.0.0.1", port)],
                allow_doh=False,
                allow_system_fallback=False,
                use_cache=False,
            )
            self.assertEqual(ips, ["104.18.32.47"])

            # Pure loopback answer must be rejected
            loop_ips = resolve_real_ips(
                "loop.test",
                dns_servers=[("127.0.0.1", port)],
                allow_doh=False,
                allow_system_fallback=False,
                use_cache=False,
            )
            self.assertEqual(loop_ips, [])
        finally:
            stop_ev.set()
            sock.close()
            t.join(timeout=2.0)

    def test_dns_prefers_real_ip_over_fake_ip_with_fallback(self) -> None:
        from skydiving.dns_bypass import is_fake_ip

        self.assertTrue(is_fake_ip("198.18.55.204"))
        self.assertTrue(is_fake_ip("198.19.0.1"))
        self.assertFalse(is_fake_ip("104.18.32.47"))
        self.assertFalse(is_fake_ip("127.0.0.1"))

        sock_fake, port_fake, ev1, t1 = _start_mock_udp_dns({"chatgpt.com": ["198.18.55.204"]})
        sock_real, port_real, ev2, t2 = _start_mock_udp_dns({"chatgpt.com": ["104.18.32.47"]})
        try:
            # First server returns Fake-IP, second returns real IP -> real IP wins
            ips = resolve_real_ips(
                "chatgpt.com",
                dns_servers=[("127.0.0.1", port_fake), ("127.0.0.1", port_real)],
                allow_doh=False,
                allow_system_fallback=False,
                use_cache=False,
            )
            self.assertEqual(ips, ["104.18.32.47"])

            # Only Fake-IP available -> strictly rejected and never cached in _DNS_CACHE
            fallback_ips = resolve_real_ips(
                "chatgpt.com",
                dns_servers=[("127.0.0.1", port_fake)],
                allow_doh=False,
                allow_system_fallback=False,
                use_cache=True,
            )
            self.assertEqual(fallback_ips, [])
            from skydiving.dns_bypass import _DNS_CACHE
            self.assertNotIn("chatgpt.com", _DNS_CACHE)
        finally:
            ev1.set()
            ev2.set()
            sock_fake.close()
            sock_real.close()
            t1.join(timeout=2.0)
            t2.join(timeout=2.0)

    def test_strict_public_ip_validation_and_nameserver_filtering(self) -> None:
        from skydiving.dns_bypass import DEFAULT_PUBLIC_DNS, is_public_ip, read_nameservers

        for bad in (
            "198.18.0.2",
            "198.19.255.254",
            "169.254.1.1",
            "100.64.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "not-an-ip",
        ):
            self.assertFalse(is_public_ip(bad), f"expected non-public: {bad}")

        for good in ("104.18.32.47", "1.1.1.1", "8.8.8.8", "2606:4700::1"):
            self.assertTrue(is_public_ip(good), f"expected public: {good}")

        with tempfile.TemporaryDirectory() as td:
            fake_resolv = Path(td) / "resolv.conf"
            fake_resolv.write_text(
                "nameserver 198.18.0.2\n"
                "nameserver 127.0.0.1\n"
                "nameserver 192.168.1.1\n"
                "nameserver 9.9.9.9\n",
                encoding="utf-8",
            )
            with patch("skydiving.dns_bypass.Path", return_value=fake_resolv):
                servers = read_nameservers(platform_name="linux")
            self.assertEqual(servers[: len(DEFAULT_PUBLIC_DNS)], list(DEFAULT_PUBLIC_DNS))
            self.assertIn("9.9.9.9", servers)
            self.assertNotIn("198.18.0.2", servers)
            self.assertNotIn("127.0.0.1", servers)
            self.assertNotIn("192.168.1.1", servers)

    def test_resolve_real_ips_prefers_doh_over_udp_and_tunnels_doh_via_proxies(self) -> None:
        from skydiving.dns_bypass import _DNS_CACHE, _query_doh_json

        call_order: list[str] = []

        def _fake_doh(hostname: str, *, timeout: float = 3.0, proxy=None):
            call_order.append("doh")
            return ["104.18.32.47"], 120

        def _fake_udp(*args, **kwargs):
            call_order.append("udp")
            return ["198.18.0.2"], 60

        with patch("skydiving.dns_bypass._query_doh_json", side_effect=_fake_doh), patch(
            "skydiving.dns_bypass._query_udp_dns_port", side_effect=_fake_udp
        ):
            ips = resolve_real_ips(
                "chatgpt.com",
                dns_servers=[("127.0.0.1", 5353)],
                allow_doh=True,
                allow_system_fallback=False,
                use_cache=True,
            )
        self.assertEqual(ips, ["104.18.32.47"])
        self.assertEqual(call_order, ["doh"])
        self.assertEqual(_DNS_CACHE["chatgpt.com"][1], ["104.18.32.47"])

        # Verify _query_doh_json uses HTTP CONNECT and SOCKS5 tunnel helpers when proxy is passed
        tunnel_calls: list[tuple[str, str, int, str, int]] = []

        def _mock_http_connect(phost, pport, dhost, dport, *, host_hdr, timeout):
            tunnel_calls.append(("http", phost, pport, dhost, dport))
            raise OSError("stop-after-verify")

        def _mock_socks5(phost, pport, dhost, dport, *, timeout):
            tunnel_calls.append(("socks5", phost, pport, dhost, dport))
            raise OSError("stop-after-verify")

        with patch("skydiving.dns_bypass._open_http_connect_tunnel", side_effect=_mock_http_connect), patch(
            "skydiving.dns_bypass._open_socks5_tunnel", side_effect=_mock_socks5
        ), patch("skydiving.dns_bypass.socket.create_connection", side_effect=OSError("no-direct")):
            _query_doh_json("chatgpt.com", timeout=1.0, proxy=("http", "127.0.0.1", 7890))
            _query_doh_json("chatgpt.com", timeout=1.0, proxy=("socks5", "127.0.0.1", 7891))

        self.assertTrue(any(c[0] == "http" and c[1] == "127.0.0.1" and c[2] == 7890 for c in tunnel_calls), tunnel_calls)
        self.assertTrue(any(c[0] == "socks5" and c[1] == "127.0.0.1" and c[2] == 7891 for c in tunnel_calls), tunnel_calls)

    def test_detect_https_proxy_windows_parsing_and_self_proxy_guard(self) -> None:
        from skydiving.dns_bypass import _parse_windows_proxy_server

        # Self-proxy guard skips Skydiving's own 127.0.0.1:1086 and split_tls_port (8443 / custom)
        self.assertIsNone(detect_https_proxy("chatgpt.com", env={"ALL_PROXY": "socks5://127.0.0.1:1086"}, platform_name="linux"))
        self.assertIsNone(detect_https_proxy("chatgpt.com", env={"HTTPS_PROXY": "http://127.0.0.1:8443"}, platform_name="linux"))
        self.assertIsNone(
            detect_https_proxy("chatgpt.com", env={"HTTPS_PROXY": "http://127.0.0.1:9443"}, platform_name="linux", ignore_ports=(1086, 9443))
        )
        # External local proxy (e.g. Clash 7890) is still accepted
        self.assertEqual(
            detect_https_proxy("chatgpt.com", env={"HTTPS_PROXY": "http://127.0.0.1:7890"}, platform_name="linux"),
            ("http", "127.0.0.1", 7890),
        )

        # Windows ProxyServer parsing (single, per-protocol, override bypass, and self-proxy guard)
        self.assertEqual(_parse_windows_proxy_server("127.0.0.1:7890", "", "chatgpt.com"), ("http", "127.0.0.1", 7890))
        self.assertEqual(
            _parse_windows_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892", "", "chatgpt.com"),
            ("http", "127.0.0.1", 7891),
        )
        self.assertEqual(
            _parse_windows_proxy_server("socks=127.0.0.1:7892", "", "chatgpt.com"),
            ("socks5", "127.0.0.1", 7892),
        )
        self.assertIsNone(_parse_windows_proxy_server("127.0.0.1:7890", "*.chatgpt.com;localhost", "api.chatgpt.com"))
        self.assertIsNone(_parse_windows_proxy_server("socks=127.0.0.1:1086", "", "chatgpt.com"))

        with patch("skydiving.dns_bypass._detect_windows_system_proxy", return_value=("http", "127.0.0.1", 7890)):
            self.assertEqual(
                detect_https_proxy("chatgpt.com", env={}, platform_name="win32"),
                ("http", "127.0.0.1", 7890),
            )

    def test_open_upstream_never_sends_fake_ip_in_connect_and_evicts_cache_on_tls_error(self) -> None:
        from skydiving.dns_bypass import _DNS_CACHE

        connect_lines: list[str] = []
        proxy_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_ls.bind(("127.0.0.1", 0))
        proxy_ls.listen(2)
        proxy_port = int(proxy_ls.getsockname()[1])

        def _fake_proxy() -> None:
            c, _ = proxy_ls.accept()
            with c:
                req = c.recv(4096).decode("iso-8859-1", errors="replace")
                connect_lines.append(req.split("\r\n", 1)[0])
                c.sendall(b"HTTP/1.1 502 StopTest\r\nContent-Length: 0\r\n\r\n")

        t = threading.Thread(target=_fake_proxy, daemon=True)
        t.start()
        try:
            with self.assertRaises(OSError):
                open_upstream_tls_socket(
                    "chatgpt.com",
                    443,
                    proxy=("http", "127.0.0.1", proxy_port),
                    dns_resolver=lambda _h: "198.18.0.2",
                    allow_doh=False,
                    timeout=2.0,
                )
            # Fake-IP 198.18.0.2 must NEVER be sent in CONNECT; falls back to hostname
            self.assertEqual(connect_lines, ["CONNECT chatgpt.com:443 HTTP/1.1"])
        finally:
            proxy_ls.close()
            t.join(timeout=2.0)

        # Verify cached IP is evicted on TLS handshake failure
        import time as _time
        _DNS_CACHE["evict.example"] = (_time.monotonic() + 120.0, ["104.18.32.47"])
        # Connect to a local non-TLS TCP server that immediately closes -> TLS handshake fails
        bad_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        bad_ls.bind(("127.0.0.1", 0))
        bad_ls.listen(2)
        bad_port = int(bad_ls.getsockname()[1])

        def _bad_tls_srv() -> None:
            c, _ = bad_ls.accept()
            c.sendall(b"NOT_TLS_DATA")
            c.close()

        t_bad = threading.Thread(target=_bad_tls_srv, daemon=True)
        t_bad.start()
        real_conn = socket.create_connection
        try:
            with patch(
                "skydiving.dns_bypass.socket.create_connection",
                side_effect=lambda addr, timeout=None: real_conn(("127.0.0.1", bad_port), timeout=timeout),
            ):
                with self.assertRaises((ssl.SSLError, OSError)):
                    open_upstream_tls_socket(
                        "evict.example",
                        443,
                        allow_doh=False,
                        env={},
                        timeout=2.0,
                    )
            self.assertNotIn("evict.example", _DNS_CACHE)
        finally:
            bad_ls.close()
            t_bad.join(timeout=2.0)

    def test_passthrough_bypasses_hosts_loop_and_preserves_headers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "ca.pem"
            leaf_res = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(leaf_res["fullchain_path"], leaf_res["key_path"])

            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ls.bind(("127.0.0.1", 0))
            ls.listen(5)
            up_port = int(ls.getsockname()[1])
            seen_reqs: list[str] = []
            stop_ev = threading.Event()

            def _mock_upstream() -> None:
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
                        seen_reqs.append(raw)
                        if raw.startswith("HEAD "):
                            ts.sendall(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 42\r\nConnection: close\r\n\r\n"
                            )
                        elif " /sse" in raw:
                            ts.sendall(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
                                b"data: chunk1\n\ndata: chunk2\n\n"
                            )
                        else:
                            body = b'{"ok":true,"upstream":"real"}'
                            ts.sendall(
                                b"HTTP/1.1 200 OK\r\n"
                                b"Content-Type: application/json\r\n"
                                b"Set-Cookie: a=1; Path=/\r\n"
                                b"Set-Cookie: b=2; Path=/\r\n"
                                b"Content-Encoding: identity\r\n"
                                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                                + body
                            )

            t = threading.Thread(target=_mock_upstream, daemon=True)
            t.start()
            client_ctx = ssl.create_default_context(cafile=str(ca_p))
            try:
                # Simulate /etc/hosts hijacking chatgpt.com -> 127.0.0.1,
                # while explicit dns_resolver returns a real non-loopback IP (redirected in test via create_connection patch).
                real_conn = socket.create_connection

                def _fake_connect(addr, timeout=None, *a, **kw):
                    if addr[0] == "203.0.113.10":
                        return real_conn(("127.0.0.1", up_port), timeout=timeout)
                    return real_conn(addr, timeout=timeout, *a, **kw)

                with patch.dict(os.environ, {}, clear=True), patch(
                    "socket.gethostbyname", return_value="127.0.0.1"
                ), patch(
                    "skydiving.dns_bypass.socket.create_connection", side_effect=_fake_connect
                ):
                    st, _, data, ct, hdrs, via, dst, streamed = forward_passthrough_https_ex(
                        "chatgpt.com",
                        "GET",
                        "/api/auth/session",
                        {"accept-encoding": "br, gzip", "host": "chatgpt.com"},
                        b"",
                        upstream_port=443,
                        dns_resolver=lambda _h: "203.0.113.10",
                        allow_doh=False,
                        ssl_context=client_ctx,
                    )
                    # HEAD request returns empty body without stalling
                    st_h, _, data_h, ct_h, hdrs_h, _, _, _ = forward_passthrough_https_ex(
                        "chatgpt.com", "HEAD", "/robots-custom", {"host": "chatgpt.com"}, b"",
                        upstream_port=443, dns_resolver=lambda _h: "203.0.113.10",
                        allow_doh=False, ssl_context=client_ctx,
                    )
                    self.assertEqual(st_h, 200)
                    self.assertEqual(data_h, b"")
                    self.assertEqual(ct_h, "text/plain")
                    self.assertTrue(any(k.lower() == "content-length" and v == "42" for k, v in hdrs_h))

                    # SSE streams directly onto provided socket without buffering to caller
                    c_pair_a, c_pair_b = socket.socketpair()
                    try:
                        st_sse, _, data_sse, ct_sse, _, _, _, streamed_sse = forward_passthrough_https_ex(
                            "chatgpt.com", "GET", "/sse", {"host": "chatgpt.com"}, b"",
                            upstream_port=443, dns_resolver=lambda _h: "203.0.113.10",
                            allow_doh=False, ssl_context=client_ctx, stream_to=c_pair_a,
                        )
                        c_pair_a.close()
                        raw_sse = c_pair_b.recv(4096)
                    finally:
                        c_pair_b.close()
                    self.assertEqual(st_sse, 200)
                    self.assertTrue(streamed_sse)
                    self.assertEqual(data_sse, b"")
                    self.assertIn("text/event-stream", ct_sse)
                    self.assertIn(b"data: chunk1", raw_sse)
                    self.assertIn(b"data: chunk2", raw_sse)

                self.assertEqual(st, 200)
                self.assertFalse(streamed)
                self.assertEqual(via, "direct")
                self.assertEqual(dst, "203.0.113.10")
                self.assertEqual(json.loads(data)["upstream"], "real")
                cookies = [v for k, v in hdrs if k.lower() == "set-cookie"]
                self.assertEqual(len(cookies), 2)
                self.assertEqual(ct, "application/json")
                # Accept-Encoding was replaced by identity (no br/gzip) and Host is not duplicated
                req_low = seen_reqs[0].lower()
                self.assertNotIn("br", req_low)
                self.assertNotIn("gzip", req_low)
                self.assertEqual(req_low.count("host:"), 1)

                # No resolver and no proxy -> explicit loop prevention 502
                with patch.dict(os.environ, {}, clear=True):
                    st_b, _, data_b, _ = forward_passthrough_https(
                        "chatgpt.com", "GET", "/", {}, b"",
                        dns_resolver=lambda _h: "127.0.0.1",
                        allow_doh=False,
                    )
                self.assertEqual(st_b, 502)
                self.assertEqual(json.loads(data_b)["error"]["code"], "passthrough_loop_prevented")
            finally:
                stop_ev.set()
                ls.close()
                t.join(timeout=2.0)

    def test_detect_https_proxy_and_local_proxy_uses_real_ip_in_connect(self) -> None:
        env = {"HTTPS_PROXY": "http://127.0.0.1:7890", "NO_PROXY": "localhost,127.0.0.1"}
        self.assertEqual(detect_https_proxy("chatgpt.com", env=env, platform_name="linux"), ("http", "127.0.0.1", 7890))
        self.assertIsNone(detect_https_proxy("127.0.0.1", env=env, platform_name="linux"))

        # Verify local proxy receives CONNECT <real_ip>:443 (not chatgpt.com:443) to avoid /etc/hosts loop!
        connect_lines: list[str] = []
        proxy_ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy_ls.bind(("127.0.0.1", 0))
        proxy_ls.listen(2)
        proxy_port = int(proxy_ls.getsockname()[1])

        def _fake_proxy() -> None:
            c, _ = proxy_ls.accept()
            with c:
                req = c.recv(4096).decode("iso-8859-1", errors="replace")
                connect_lines.append(req.split("\r\n", 1)[0])
                c.sendall(b"HTTP/1.1 502 StopTest\r\nContent-Length: 0\r\n\r\n")

        t = threading.Thread(target=_fake_proxy, daemon=True)
        t.start()
        try:
            with self.assertRaises(OSError):
                open_upstream_tls_socket(
                    "chatgpt.com",
                    443,
                    proxy=("http", "127.0.0.1", proxy_port),
                    dns_resolver=lambda _h: "104.18.32.47",
                    allow_doh=False,
                    timeout=2.0,
                )
            self.assertEqual(connect_lines, ["CONNECT 104.18.32.47:443 HTTP/1.1"])
        finally:
            proxy_ls.close()
            t.join(timeout=2.0)


class TestRouteJournalAndE2ECheck(unittest.TestCase):
    def test_route_journal_is_world_readable_non_secret(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            mgr = TransactionalRouteManager(
                state_dir=root / "state", hosts_file=hosts, pf_anchor_file=root / "pf.anchor", target_platform="darwin"
            )
            mgr.apply(dry_run=False)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(mgr.journal_path.stat().st_mode), 0o644)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_e2e_check_api_and_origin_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ca_p = root / "certs" / "skydiving-ca.pem"
            ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            hosts = root / "hosts"
            hosts.write_text(
                "127.0.0.1 localhost\n# BEGIN SKYDIVING MANAGED ROUTE\n127.0.0.1 chatgpt.com\n::1 chatgpt.com\n# END SKYDIVING MANAGED ROUTE\n",
                encoding="utf-8",
            )
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            cfg.routing.hosts_file = str(hosts)
            cfg.routing.state_dir = str(root / "state")
            cfg.trace.dir = str(root / "traces")
            cfg.server.port = 0
            cfg.server.split_tls_port = 0
            cfg.dual_model.primary.model = "my-live-model"
            cfg.dual_model.primary.base_url_override = "https://api.openai.com/v1"

            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, warm_dns=False)
            tls_port = bridge.start()
            cfg.server.split_tls_port = tls_port
            fwd = LoopbackTCPForwarder(listen_port=0, target_port=tls_port, listen_v6=None)
            fwd_port = fwd.start()

            sock, dns_port, stop_ev, t_dns = _start_mock_udp_dns({"chatgpt.com": ["104.18.32.47"]})
            srv = create_server(cfg, config_path=root / "skydiving.toml", env_path=root / ".env")
            http_port = int(srv.server_address[1])
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                res = run_skydive_e2e_check(
                    cfg,
                    forward_port=fwd_port,
                    platform_name="linux",
                    env={"SKYDIVING_API_KEY": "sk-topsecret-value-never-leak"},
                    dns_servers=[("127.0.0.1", dns_port)],
                    allow_doh=False,
                )
                self.assertNotIn("sk-topsecret-value-never-leak", json.dumps(res))
                by_id = {c["id"]: c for c in res["checks"]}
                self.assertEqual(by_id["ca_cert"]["status"], "pass")
                self.assertEqual(by_id["leaf_cert"]["status"], "pass")
                self.assertEqual(by_id["hosts_route"]["status"], "pass")
                self.assertEqual(by_id["split_tls_port"]["status"], "pass")
                self.assertEqual(by_id["port_443_forward"]["status"], "pass")
                self.assertEqual(by_id["upstream_dns_bypass"]["status"], "pass")
                self.assertEqual(by_id["primary_model"]["status"], "pass")

                # Verify UI endpoint blocks cross-origin and serves valid JSON on loopback
                c = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
                c.request("POST", "/skydiving/ui/api/e2e-check", body=b"{}", headers={"Origin": "https://evil.example"})
                r_bad = c.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 403)
                c.close()

                c2 = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
                c2.request("POST", "/skydiving/ui/api/e2e-check", body=json.dumps({"forward_port": fwd_port}).encode("utf-8"), headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{http_port}"})
                r_ok = c2.getresponse()
                payload = json.loads(r_ok.read().decode("utf-8"))
                c2.close()
                self.assertEqual(r_ok.status, 200)
                self.assertIn("checks", payload)
                self.assertEqual(len(payload["checks"]), 9)
            finally:
                stop_ev.set()
                sock.close()
                t_dns.join(timeout=2.0)
                srv.shutdown()
                srv.server_close()
                fwd.stop()
                bridge.stop()


class TestMacOSCATrustAndVerification(unittest.TestCase):
    def test_build_ca_trust_commands_darwin_user_vs_machine_scope(self) -> None:
        ca_path = "/Users/alice/Library/Application Support/Skydiving/certs/skydiving-ca.pem"
        user_plan = build_ca_trust_commands(ca_path, platform_name="darwin", scope="user")
        self.assertEqual(user_plan["platform"], "darwin")
        self.assertEqual(user_plan["scope"], "user")
        self.assertFalse(user_plan["requires_admin"])
        self.assertNotIn("-d", user_plan["apply"])
        self.assertNotIn("-d", user_plan["rollback"])
        self.assertIn("login.keychain-db", " ".join(user_plan["apply"]))
        self.assertEqual(user_plan["apply"][-1], ca_path)

        machine_plan = build_ca_trust_commands(ca_path, platform_name="darwin", scope="machine")
        self.assertEqual(machine_plan["scope"], "machine")
        self.assertTrue(machine_plan["requires_admin"])
        self.assertIn("-d", machine_plan["apply"])
        self.assertIn("-d", machine_plan["rollback"])
        self.assertIn("/Library/Keychains/System.keychain", machine_plan["apply"])

        with self.assertRaises(ValueError):
            build_ca_trust_commands(ca_path, platform_name="darwin", scope="invalid")

    def test_verify_cert_system_trust_strips_ansi_and_separates_streams(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            leaf_p = Path(td) / "chatgpt.com.pem"
            leaf_p.write_text("dummy", encoding="utf-8")
            fake_out = (
                "---\n"
                "No extended validation result found\n"
                "Certificate Transparency (CT) status: \x1b[31mnot verified\x1b[0m\n"
                "Cert Verify Result: CSSMERR_TP_NOT_TRUSTED"
            )
            fake_err = "SecTrustEvaluateWithError: untrusted root"
            calls: list[list[str]] = []

            def _fake_run(cmd: list[str], **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 1, stdout=fake_out, stderr=fake_err)

            with patch("skydiving.certs.shutil.which", return_value=sys.executable), patch(
                "skydiving.certs.subprocess.run", side_effect=_fake_run
            ):
                res = verify_cert_system_trust(leaf_p, host="chatgpt.com", platform_name="darwin")

            self.assertTrue(res["checked"])
            self.assertFalse(res["trusted"])
            self.assertEqual(res["returncode"], 1)
            self.assertEqual(calls[0][1:3], ["verify-cert", "-c"])
            self.assertIn("-p", calls[0])
            self.assertIn("ssl", calls[0])
            self.assertIn("-s", calls[0])
            self.assertIn("chatgpt.com", calls[0])
            # ANSI escape codes stripped and stdout/stderr separated by newline
            self.assertNotIn("\x1b[", res["detail"])
            self.assertIn("not verified", res["detail"])
            self.assertIn("CSSMERR_TP_NOT_TRUSTED\nSecTrustEvaluateWithError", res["detail"])

    def test_install_ca_system_trust_darwin_user_scope_uses_login_keychain_without_d(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            leaf_p = Path(td) / "chatgpt.com.pem"
            ca_p.write_text("ca", encoding="utf-8")
            leaf_p.write_text("leaf", encoding="utf-8")
            calls: list[list[str]] = []

            def _fake_run(cmd: list[str], **kwargs):
                calls.append(cmd)
                if "default-keychain" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='    "/Users/alice/Library/Keychains/login.keychain-db"\n', stderr="")
                if "add-trusted-cert" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "verify-cert" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="...certificate verification successful.\n", stderr="")
                raise AssertionError(f"unexpected command: {cmd}")

            with patch("skydiving.certs.shutil.which", return_value=sys.executable), patch(
                "skydiving.certs.subprocess.run", side_effect=_fake_run
            ):
                res = install_ca_system_trust(
                    ca_p,
                    scope="user",
                    platform_name="darwin",
                    verify_leaf_path=leaf_p,
                    verify_host="chatgpt.com",
                )

            self.assertEqual(res["status"], "trusted")
            self.assertTrue(res["trusted"])
            self.assertEqual(res["scope"], "user")
            self.assertEqual(res["keychain"], "/Users/alice/Library/Keychains/login.keychain-db")
            add_cmd = [c for c in calls if "add-trusted-cert" in c][0]
            self.assertNotIn("-d", add_cmd)
            self.assertIn("/Users/alice/Library/Keychains/login.keychain-db", add_cmd)
            verify_cmd = [c for c in calls if "verify-cert" in c][0]
            self.assertIn(str(leaf_p.resolve()), verify_cmd)
            self.assertIn("chatgpt.com", verify_cmd)

    def test_install_ca_system_trust_darwin_interaction_denied_returns_actionable_hint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            ca_p.write_text("ca", encoding="utf-8")
            calls: list[list[str]] = []

            def _fake_run(cmd: list[str], **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(
                    cmd,
                    1,
                    stdout="",
                    stderr="SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible.\n",
                )

            with patch("skydiving.certs.shutil.which", return_value=sys.executable), patch(
                "skydiving.certs.subprocess.run", side_effect=_fake_run
            ):
                res = install_ca_system_trust(ca_p, scope="machine", platform_name="darwin")

            self.assertEqual(res["status"], "install_failed")
            self.assertFalse(res["trusted"])
            self.assertTrue(res["interaction_denied"])
            self.assertEqual(res["returncode"], 1)
            self.assertIn("-d", calls[0])
            self.assertIn("/Library/Keychains/System.keychain", calls[0])
            self.assertIn("sudo /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain", res["hint"])

    def test_resolve_macos_user_keychain_fallback(self) -> None:
        with patch("skydiving.certs.subprocess.run", side_effect=OSError("no security")):
            kc = resolve_macos_user_keychain("/usr/bin/security")
        self.assertTrue(Path(kc).as_posix().endswith("Library/Keychains/login.keychain-db"), kc)
        self.assertTrue(kc.endswith("Library/Keychains/login.keychain-db"), kc)

    def test_macos_menubar_swift_wave4_hardening(self) -> None:
        swift_path = Path(__file__).resolve().parents[1] / "scripts" / "skydiving_menubar.swift"
        src = swift_path.read_text(encoding="utf-8")
        # Balanced braces & parens
        self.assertEqual(src.count("{"), src.count("}"), "unbalanced braces in skydiving_menubar.swift")
        self.assertEqual(src.count("("), src.count(")"), "unbalanced parens in skydiving_menubar.swift")
        # Python >= 3.11 verification + CLT stub guard
        self.assertIn("isPython311OrNewer", src)
        self.assertIn("sys.version_info >= (3, 11)", src)
        self.assertIn("/Library/Developer/CommandLineTools/usr/bin/python3", src)
        # Graceful quit & route teardown
        self.assertIn("applicationShouldTerminate", src)
        self.assertIn("reply(toApplicationShouldTerminate:", src)
        # External server process cleanup
        self.assertIn("stopExternalServeProcessesSync", src)
        # Streamlined Wave 3 menubar: dynamic icon/tooltip, plain-language errors, retired native settings form
        self.assertIn("updateStatusBarAppearance", src)
        self.assertIn("showErrorAlert", src)
        self.assertNotIn("SettingsWindowController", src)
        self.assertNotIn("kVoicePresetKeys", src)
        # Hardened update swap script
        self.assertIn("set -eu", src)
        self.assertIn("BACKUP_APP", src)
        self.assertIn("with administrator privileges", src)


if __name__ == "__main__":
    unittest.main()
