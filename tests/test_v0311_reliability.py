"""Tests for v0.3.11 runtime reliability: macOS per-process L4 passthrough, 0-byte probes,
HTTP/1.1 keep-alive, WebRTC SDP diagnostics, and skybridge_agent preset."""

from __future__ import annotations

import ctypes
import http.client
import json
import shutil
import socket
import ssl
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from skydiving.config import (
    REALTIME_PRESET_SPECS,
    SkydivingConfig,
    build_realtime_url,
    resolve_realtime_dialect,
)
from skydiving.doctor import run_doctor, run_skydive_e2e_check
from skydiving.forwarder import (
    IPPROTO_TCP,
    OFFSET_INSI_FPORT,
    OFFSET_INSI_LPORT,
    OFFSET_SOI_KIND,
    OFFSET_SOI_PROTOCOL,
    PROC_ALL_PIDS,
    PROC_PIDFDSOCKETINFO,
    PROC_PIDLISTFDS,
    PROX_FDTYPE_SOCKET,
    SOCKET_FDINFO_SIZE,
    SOCKINFO_TCP,
    LoopbackTCPForwarder,
    _extract_tls_sni,
    is_intercepted_owner,
    lookup_local_tcp_owner,
    probe_tcp_port,
)
from skydiving.split_proxy import (
    SplitTLSServer,
    _handle_skydive_request_full,
    _summarize_sdp_answer,
)


def _start_raw_echo_server() -> tuple[socket.socket, int, threading.Event, threading.Thread, list[bytes]]:
    """Start a raw TCP server (no TLS) that records received bytes and replies with a sentinel."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.2)
    port = int(srv.getsockname()[1])
    stop_ev = threading.Event()
    received: list[bytes] = []

    def _serve() -> None:
        while not stop_ev.is_set():
            try:
                cli, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with cli:
                cli.settimeout(2.0)
                try:
                    data = cli.recv(4096)
                    if data:
                        received.append(data)
                        cli.sendall(b"RAW-UPSTREAM-OK:" + data)
                except OSError:
                    pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, stop_ev, t, received


class TestPerProcessL4Passthrough(unittest.TestCase):
    def test_is_intercepted_owner_classification(self) -> None:
        # Fail-open when owner is None
        self.assertTrue(is_intercepted_owner(None, ("Skydive",), self_pid=99999))
        # Self-PID always intercepted
        self.assertTrue(is_intercepted_owner((99999, "/usr/bin/python3"), ("Skydive",), self_pid=99999))
        # Target Skydive app and helper
        self.assertTrue(
            is_intercepted_owner((1001, "/Applications/Skydive.app/Contents/MacOS/Skydive"), ("Skydive",), self_pid=99999)
        )
        self.assertTrue(
            is_intercepted_owner(
                (1002, "/Applications/Skydive.app/Contents/Frameworks/SkydiveHelper.app/Contents/MacOS/SkydiveHelper"),
                ("Skydive",),
                self_pid=99999,
            )
        )
        # Skydiving's own menubar & python e2e-check/doctor probes
        self.assertTrue(
            is_intercepted_owner(
                (1003, "/Applications/Skydiving.app/Contents/MacOS/skydiving-menubar"),
                ("Skydive",),
                self_pid=99999,
            )
        )
        self.assertTrue(
            is_intercepted_owner(
                (1004, "/opt/homebrew/bin/python3.12"),
                ("Skydive",),
                cmdline_fn=lambda _p: "python3 -m skydiving e2e-check",
                self_pid=99999,
            )
        )
        # Non-Skydive apps MUST be passed through at L4 (not intercepted)
        for path in (
            "/Applications/Codex.app/Contents/MacOS/Codex",
            "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Safari.app/Contents/MacOS/Safari",
            "/usr/local/bin/node",
            "/Applications/Electron.app/Contents/MacOS/Electron",
        ):
            self.assertFalse(
                is_intercepted_owner((2000, path), ("Skydive",), self_pid=99999),
                f"Expected L4 passthrough (False) for {path}",
            )
        # Unrelated python script should also be passed through
        self.assertFalse(
            is_intercepted_owner(
                (2001, "/usr/bin/python3"),
                ("Skydive",),
                cmdline_fn=lambda _p: "python3 unrelated_script.py",
                self_pid=99999,
            )
        )

    def test_darwin_libproc_lookup_and_fast_path_cache(self) -> None:
        import skydiving.forwarder as fw_mod

        class FakeLibproc:
            def __init__(self) -> None:
                self.listpids_calls = 0

            def proc_listpids(self, ptype: int, _tinfo: int, buf: object, bufsize: int) -> int:
                assert ptype == PROC_ALL_PIDS
                self.listpids_calls += 1
                pids = [4242, 5353]
                if buf is None:
                    return len(pids) * 4
                for idx, p in enumerate(pids):
                    buf[idx] = p
                return len(pids) * 4

            def proc_pidinfo(self, pid: int, flavor: int, _arg: int, buf: object, bufsize: int) -> int:
                assert flavor == PROC_PIDLISTFDS
                if pid != 5353:
                    return 0
                raw = struct.pack("<iI", 7, PROX_FDTYPE_SOCKET)
                if buf is None:
                    return len(raw)
                ctypes.memmove(buf, raw, len(raw))
                return len(raw)

            def proc_pidfdinfo(self, pid: int, fd: int, flavor: int, buf: object, bufsize: int) -> int:
                assert flavor == PROC_PIDFDSOCKETINFO
                assert bufsize == SOCKET_FDINFO_SIZE
                if pid != 5353 or fd != 7:
                    return 0
                raw = bytearray(SOCKET_FDINFO_SIZE)
                struct.pack_into("<i", raw, OFFSET_SOI_PROTOCOL, IPPROTO_TCP)
                struct.pack_into("<i", raw, OFFSET_SOI_KIND, SOCKINFO_TCP)
                struct.pack_into("<i", raw, OFFSET_INSI_FPORT, socket.htons(443))
                struct.pack_into("<i", raw, OFFSET_INSI_LPORT, socket.htons(51234))
                ctypes.memmove(buf, bytes(raw), SOCKET_FDINFO_SIZE)
                return SOCKET_FDINFO_SIZE

            def proc_pidpath(self, pid: int, buf: object, bufsize: int) -> int:
                if pid != 5353:
                    return 0
                path_b = b"/Applications/Codex.app/Contents/MacOS/Codex\x00"
                ctypes.memmove(buf, path_b, len(path_b))
                return len(path_b) - 1

        fake_lib = FakeLibproc()
        with patch.object(fw_mod, "_get_darwin_libproc", return_value=fake_lib), patch.object(
            fw_mod, "_LAST_MATCHED_OWNER", None
        ):
            res1 = lookup_local_tcp_owner(51234, 443)
            self.assertEqual(res1, (5353, "/Applications/Codex.app/Contents/MacOS/Codex"))
            self.assertEqual(fake_lib.listpids_calls, 2)  # size probe + fill

            # Second lookup hits the cached PID fast-path without calling proc_listpids again
            res2 = lookup_local_tcp_owner(51234, 443)
            self.assertEqual(res2, (5353, "/Applications/Codex.app/Contents/MacOS/Codex"))
            self.assertEqual(fake_lib.listpids_calls, 2)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_forwarder_routes_skydive_to_split_tls_and_others_to_raw_l4_upstream(self) -> None:
        raw_srv, raw_port, stop_ev, raw_thread, raw_received = _start_raw_echo_server()
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            bridge_logs: list[str] = []
            fwd_logs: list[str] = []

            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, log_fn=bridge_logs.append, warm_dns=False)
            tls_port = bridge.start()

            current_owner: list[tuple[int, str] | None] = [(1111, "/Applications/Skydive.app/Contents/MacOS/Skydive")]
            upstream_hosts_seen: list[tuple[str, int]] = []

            def fake_owner_lookup(_cport: int, _lport: int) -> tuple[int, str] | None:
                return current_owner[0]

            def fake_upstream_connector(host: str, port: int) -> tuple[socket.socket, str, str]:
                upstream_hosts_seen.append((host, port))
                sock = socket.create_connection(("127.0.0.1", raw_port), timeout=5.0)
                return sock, "direct", f"127.0.0.1:{raw_port}"

            fwd = LoopbackTCPForwarder(
                listen_port=0,
                target_port=tls_port,
                listen_v6=None,
                per_process_passthrough=True,
                intercept_processes=("Skydive",),
                upstream_host="chatgpt.com",
                owner_lookup_fn=fake_owner_lookup,
                upstream_connector=fake_upstream_connector,
                log_fn=fwd_logs.append,
            )
            fwd_port = fwd.start()
            try:
                # 1. Skydive process -> routed to Split-TLS (:8443)
                ctx = ssl.create_default_context(cafile=str(ca_p))
                raw_cli = socket.create_connection(("127.0.0.1", fwd_port), timeout=5.0)
                ts = ctx.wrap_socket(raw_cli, server_hostname="chatgpt.com")
                conn = http.client.HTTPConnection("chatgpt.com", fwd_port, timeout=5.0)
                conn.sock = ts
                conn.request("GET", "/healthz", headers={"Host": "chatgpt.com", "Connection": "close"})
                resp = conn.getresponse()
                payload = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(payload["protocol"], "skydive-v1")
                self.assertEqual(len(raw_received), 0)

                # 2. Codex process -> spliced raw L4 TCP straight to upstream WITHOUT TLS termination
                current_owner[0] = (2222, "/Applications/Codex.app/Contents/MacOS/Codex")
                with socket.create_connection(("127.0.0.1", fwd_port), timeout=5.0) as cli2:
                    cli2.sendall(b"HELLO-CODEX-RAW-L4")
                    reply = cli2.recv(4096)
                self.assertEqual(reply, b"RAW-UPSTREAM-OK:HELLO-CODEX-RAW-L4")
                self.assertEqual(raw_received[-1], b"HELLO-CODEX-RAW-L4")
                self.assertEqual(upstream_hosts_seen[-1], ("chatgpt.com", 443))
                self.assertTrue(any("L4-PASSTHROUGH pid=2222 proc=Codex" in ln for ln in fwd_logs), fwd_logs)
                # SplitTLSServer MUST NOT have logged any TLS handshake error for Codex's raw traffic
                self.assertFalse(any("TLS handshake failed" in ln for ln in bridge_logs), bridge_logs)
            finally:
                fwd.stop()
                bridge.stop()
                stop_ev.set()
                raw_srv.close()
                raw_thread.join(timeout=2.0)

    def test_extract_tls_sni_from_client_hello(self) -> None:
        # Build minimal valid TLS ClientHello with SNI = "ab.chatgpt.com"
        host = b"ab.chatgpt.com"
        sni_entry = b"\x00" + struct.pack("!H", len(host)) + host
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
        exts = struct.pack("!H", len(ext)) + ext
        body = (
            b"\x03\x03"  # TLS 1.2
            + b"\x00" * 32  # random
            + b"\x00"  # session_id len
            + struct.pack("!H", 2) + b"\x13\x01"  # cipher suites
            + b"\x01\x00"  # compression methods
            + exts
        )
        hs = b"\x01" + len(body).to_bytes(3, "big") + body
        record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
        self.assertEqual(_extract_tls_sni(record), "ab.chatgpt.com")
        self.assertEqual(_extract_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), "")


class TestZeroByteProbesAndKeepAlive(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_zero_byte_tcp_probes_produce_zero_tls_handshake_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            bridge_logs: list[str] = []
            fwd_logs: list[str] = []
            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, log_fn=bridge_logs.append, warm_dns=False)
            tls_port = bridge.start()
            fwd = LoopbackTCPForwarder(listen_port=0, target_port=tls_port, listen_v6=None, log_fn=fwd_logs.append)
            fwd_port = fwd.start()
            try:
                for _ in range(5):
                    self.assertTrue(probe_tcp_port("127.0.0.1", fwd_port, timeout=1.0))
                    self.assertTrue(probe_tcp_port("127.0.0.1", tls_port, timeout=1.0))
                time.sleep(0.15)
                self.assertFalse(
                    any("TLS handshake failed" in ln or "UNEXPECTED_EOF_WHILE_READING" in ln for ln in bridge_logs),
                    f"Unexpected TLS probe spam: {bridge_logs}",
                )
                self.assertFalse(
                    any("failed" in ln.lower() for ln in fwd_logs),
                    f"Unexpected forwarder probe logs: {fwd_logs}",
                )
            finally:
                fwd.stop()
                bridge.stop()

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_split_tls_http11_keep_alive_multiple_sequential_requests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            logs: list[str] = []
            bridge = SplitTLSServer(cfg, port=0, ca_cert_path=ca_p, log_fn=logs.append, warm_dns=False)
            tls_port = bridge.start()
            try:
                ctx = ssl.create_default_context(cafile=str(ca_p))
                raw = socket.create_connection(("127.0.0.1", tls_port), timeout=5.0)
                ts = ctx.wrap_socket(raw, server_hostname="chatgpt.com")
                conn = http.client.HTTPConnection("chatgpt.com", tls_port, timeout=5.0)
                conn.sock = ts
                try:
                    # Request 1 (keep-alive default in HTTP/1.1)
                    conn.request("GET", "/healthz", headers={"Host": "chatgpt.com"})
                    r1 = conn.getresponse()
                    b1 = json.loads(r1.read().decode("utf-8"))
                    self.assertEqual(r1.status, 200)
                    self.assertEqual(b1["protocol"], "skydive-v1")
                    self.assertEqual((r1.getheader("Connection") or "").lower(), "keep-alive")
                    self.assertIs(conn.sock, ts)

                    # Request 2 on the exact same TLS socket
                    conn.request("GET", "/robots.txt", headers={"Host": "chatgpt.com"})
                    r2 = conn.getresponse()
                    b2 = r2.read()
                    self.assertEqual(r2.status, 200)
                    self.assertEqual(b2, b"")
                    self.assertEqual((r2.getheader("Connection") or "").lower(), "keep-alive")
                    self.assertIs(conn.sock, ts)

                    # Request 3 with explicit Connection: close
                    conn.request("GET", "/backend-api/tbo/primary", headers={"Host": "chatgpt.com", "Connection": "close"})
                    r3 = conn.getresponse()
                    b3 = json.loads(r3.read().decode("utf-8"))
                    self.assertEqual(r3.status, 200)
                    self.assertTrue(b3["selection"]["available"])
                    self.assertEqual((r3.getheader("Connection") or "").lower(), "close")
                finally:
                    conn.close()

                time.sleep(0.1)
                self.assertFalse(any("[Split-TLS] ERROR" in ln for ln in logs), logs)
            finally:
                bridge.stop()


class TestRealtimeDiagnosticsAndSkyBridgePreset(unittest.TestCase):
    def test_skybridge_agent_preset_url_and_dialect(self) -> None:
        preset_ids = [p["id"] for p in REALTIME_PRESET_SPECS]
        self.assertIn("skybridge_agent", preset_ids)
        spec = next(p for p in REALTIME_PRESET_SPECS if p["id"] == "skybridge_agent")
        self.assertEqual(spec["default_host"], "http://127.0.0.1:8765")

        self.assertEqual(build_realtime_url("skybridge_agent", "", ""), "http://127.0.0.1:8765")
        self.assertEqual(build_realtime_url("skybridge_agent", "127.0.0.1:9000", "omni-deepseek-cascade"), "http://127.0.0.1:9000")
        self.assertEqual(build_realtime_url("skybridge_agent", "https://agent.example.com/", ""), "https://agent.example.com")
        self.assertEqual(
            resolve_realtime_dialect("http://127.0.0.1:8765", preset="skybridge_agent"),
            "passthrough",
        )

    def test_realtime_sd_logs_sdp_diagnostics_and_oai_events_mismatch_warning(self) -> None:
        sdp_answer = (
            "v=0\r\n"
            "o=- 1 1 IN IP4 127.0.0.1\r\n"
            "s=answer\r\n"
            "t=0 0\r\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
            "a=candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host\r\n"
            "a=candidate:2 1 udp 1686052607 198.51.100.2 50001 typ srflx\r\n"
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        )
        diag = _summarize_sdp_answer(sdp_answer.encode("utf-8"), "application/sdp")
        self.assertTrue(diag["has_sdp"])
        self.assertEqual(diag["ice_candidates"], 2)
        self.assertTrue(diag["has_datachannel"])
        self.assertTrue(diag["has_audio"])
        self.assertFalse(diag["has_video"])

        # 1. openai_webrtc -> logs SDP summary + skydive-events vs oai-events warning
        cfg = SkydivingConfig()
        cfg.realtime.voice_mode = "auto"
        cfg.realtime.preset = "openai_realtime"
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime?model=gpt-realtime"
        logs: list[str] = []

        def fake_opener(_ep: str, _b: bytes, _h: dict[str, str]):
            return 201, "application/sdp", sdp_answer.encode("utf-8")

        envelope = json.dumps({
            "session": {"model": "skydive"},
            "transport": {"type": "webrtc", "sdp": "v=0\r\ns=offer\r\n"},
        }).encode("utf-8")
        st, _, _, _, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-type": "application/json"},
            envelope,
            env={"SKYDIVING_REALTIME_API_KEY": "sk-test-1234"},
            realtime_opener=fake_opener,
            log_fn=logs.append,
        )
        self.assertEqual(st, 201)
        self.assertTrue(
            any("ice_candidates=2" in ln and "datachannel=yes" in ln and "audio=yes" in ln and "video=no" in ln for ln in logs),
            logs,
        )
        self.assertTrue(
            any("skydive-events" in ln and "oai-events" in ln and "skybridge_agent" in ln for ln in logs),
            logs,
        )

        # 2. skybridge_agent (passthrough) -> forwards full BootstrapOfferEnvelope untouched & emits NO mismatch warning
        cfg2 = SkydivingConfig()
        cfg2.realtime.voice_mode = "auto"
        cfg2.realtime.preset = "skybridge_agent"
        cfg2.realtime.upstream_url = "http://127.0.0.1:8765"
        logs2: list[str] = []
        seen_body: list[bytes] = []

        def fake_agent(_ep: str, body: bytes, _h: dict[str, str]):
            seen_body.append(body)
            ans = json.dumps({"session": {"id": "s1"}, "transport": {"type": "webrtc", "sdp": sdp_answer + "m=video 9 UDP/TLS/RTP/SAVPF 96\r\n"}}).encode("utf-8")
            return 201, "application/json", ans

        st2, _, _, _, _ = _handle_skydive_request_full(
            cfg2,
            "POST",
            "/realtime/sd",
            {"content-type": "application/json"},
            envelope,
            realtime_opener=fake_agent,
            log_fn=logs2.append,
        )
        self.assertEqual(st2, 201)
        self.assertEqual(seen_body[0], envelope)
        self.assertTrue(any("video=yes" in ln and "dialect=passthrough" in ln for ln in logs2), logs2)
        self.assertFalse(any("WARNING: dialect=" in ln for ln in logs2), logs2)

    @patch("skydiving.doctor.probe_bridge_capabilities", return_value={"available": True, "mode":"in_process"})
    def test_doctor_with_local_bridge(self, _probe):
        cfg = SkydivingConfig()
        cfg.realtime.preset = "bailian_cn"
        cfg.realtime.upstream_url = "https://example.invalid/api/v1/webrtc/realtime"
        env = {"SKYDIVING_REALTIME_API_KEY": "fixture"}
        doc = run_doctor(cfg, platform_name="linux", env=env)
        self.assertTrue(any("bridge is ready" in n for n in doc["notes"]))
        checks = run_skydive_e2e_check(cfg, platform_name="linux", env=env, allow_doh=False, dns_servers=[])
        self.assertEqual(next(c for c in checks["checks"] if c["id"] == "voice_model")["status"], "pass")

    @patch("skydiving.doctor.probe_bridge_capabilities", new=lambda *a, **kw: {"available": False})
    def test_doctor_and_e2e_check_surface_protocol_compatibility_note(self) -> None:
        # Bailian WebRTC -> doctor notes + e2e-check warn
        cfg = SkydivingConfig()
        cfg.realtime.voice_mode = "auto"
        cfg.realtime.preset = "bailian_cn"
        cfg.realtime.upstream_url = "https://llm-abc.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        env = {"SKYDIVING_REALTIME_API_KEY": "sk-bailian-real-key"}

        doc = run_doctor(cfg, platform_name="linux", env=env)
        self.assertEqual(doc["realtime"]["dialect"], "bailian_webrtc")
        self.assertTrue(any("skydive-events" in n and "oai-events" in n for n in doc["notes"]), doc["notes"])

        e2e = run_skydive_e2e_check(cfg, platform_name="linux", env=env, allow_doh=False, dns_servers=[])
        voice_chk = next(c for c in e2e["checks"] if c["id"] == "voice_model")
        self.assertEqual(voice_chk["status"], "warn")
        self.assertIn("skydive-events", voice_chk["hint"])
        self.assertIn("oai-events", voice_chk["hint"])

        # SkyBridge Agent Server -> pass
        cfg_sb = SkydivingConfig()
        cfg_sb.realtime.voice_mode = "auto"
        cfg_sb.realtime.preset = "skybridge_agent"
        cfg_sb.realtime.upstream_url = "http://127.0.0.1:8765"
        e2e_sb = run_skydive_e2e_check(cfg_sb, platform_name="linux", env={}, allow_doh=False, dns_servers=[])
        voice_sb = next(c for c in e2e_sb["checks"] if c["id"] == "voice_model")
        self.assertEqual(voice_sb["status"], "pass")


if __name__ == "__main__":
    unittest.main()
