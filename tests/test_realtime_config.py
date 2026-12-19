"""Tests for [realtime] voice config round-trip, .env fallback, doctor, and split_proxy."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from skydiving.config import SkydivingConfig, load_config
from skydiving.doctor import run_doctor
from skydiving.split_proxy import handle_skydive_request
from skydiving.ui import apply_ui_config_update, build_ui_state


class TestRealtimeConfig(unittest.TestCase):
    def test_realtime_toml_roundtrip_and_masked_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            cfg = SkydivingConfig()
            with patch.dict(os.environ, {}, clear=False):
                apply_ui_config_update(
                    cfg,
                    {
                        "provider": "custom",
                        "primary_model": "my-model",
                        "base_url": "https://api.example.com/v1",
                        "voice_mode": "webrtc_upstream",
                        "realtime_upstream_url": "https://rt.example.com/realtime/sd",
                        "realtime_api_key": "rt-secret-value-9876",
                    },
                    config_path=cp,
                    env_path=ep,
                )
                os.environ.pop("SKYDIVING_REALTIME_API_KEY", None)

            loaded = load_config(cp, env={})
            self.assertEqual(loaded.realtime.voice_mode, "webrtc_upstream")
            self.assertEqual(loaded.realtime.upstream_url, "https://rt.example.com/realtime/sd")
            self.assertEqual(loaded.realtime.api_key_env, "SKYDIVING_REALTIME_API_KEY")

            st = build_ui_state(loaded, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
            self.assertEqual(st["voice_mode"], "webrtc_upstream")
            self.assertEqual(st["realtime_upstream_url"], "https://rt.example.com/realtime/sd")
            self.assertTrue(st["realtime_api_key_set"])
            self.assertEqual(st["realtime_api_key_hint"], "****9876")
            self.assertNotIn("rt-secret-value-9876", json.dumps(st))

    def test_realtime_key_fallback_and_doctor_boolean_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            cp.parent.mkdir(parents=True)
            cp.write_text(
                '[dual_model.primary]\nprovider = "custom"\n\n'
                '[realtime]\nvoice_mode = "auto"\nupstream_url = "https://rt.example.com"\n',
                encoding="utf-8",
            )
            (root / ".env").write_text("SKYDIVING_API_KEY=primary-secret-1234\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                cfg = load_config(cp)
                doc = run_doctor(cfg, config_path=cp)
            self.assertTrue(doc["realtime"]["upstream_configured"])
            self.assertTrue(doc["realtime"]["realtime_api_key_configured"])
            self.assertNotIn("primary-secret-1234", json.dumps(doc))

    def test_split_proxy_voice_mode_off_and_auth_header(self) -> None:
        cfg = SkydivingConfig()
        cfg.realtime.voice_mode = "off"
        cfg.realtime.upstream_url = "https://rt.example.com"
        st, _, body, _ = handle_skydive_request(cfg, "POST", "/realtime/sd", {}, b'{"sdp":"v=0"}')
        self.assertEqual(st, 501)
        self.assertEqual(json.loads(body)["error"]["code"], "realtime_voice_disabled")

        cfg.realtime.voice_mode = "webrtc_upstream"
        seen_hdrs: dict[str, str] = {}

        def fake_opener(_ep: str, _b: bytes, hdrs: dict[str, str]):
            seen_hdrs.update(hdrs)
            return 200, "application/json", b'{"type":"answer"}'

        with patch.dict(os.environ, {"SKYDIVING_REALTIME_API_KEY": "rt-bearer-token"}, clear=False):
            st2, _, _, _ = handle_skydive_request(cfg, "POST", "/realtime/sd", {}, b'{"sdp":"v=0"}', realtime_opener=fake_opener)
        self.assertEqual(st2, 200)
        self.assertEqual(seen_hdrs.get("Authorization"), "Bearer rt-bearer-token")

    def test_build_and_parse_realtime_url_presets(self) -> None:
        from skydiving.config import build_realtime_url, parse_realtime_url

        # Beijing workspace ID
        u_cn_id = build_realtime_url("bailian_cn", "llm-abc123", "qwen3.8-omni-flash-realtime")
        self.assertEqual(u_cn_id, "https://llm-abc123.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime")
        self.assertEqual(parse_realtime_url(u_cn_id), {
            "preset": "bailian_cn",
            "host": "llm-abc123.cn-beijing.maas.aliyuncs.com",
            "model": "qwen3.8-omni-flash-realtime",
        })

        # Singapore full host
        u_sg_host = build_realtime_url("bailian_intl", "https://llm-xyz.ap-southeast-1.maas.aliyuncs.com/", "qwen3.5-omni-plus-realtime")
        self.assertEqual(u_sg_host, "https://llm-xyz.ap-southeast-1.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.5-omni-plus-realtime")
        self.assertEqual(parse_realtime_url(u_sg_host), {
            "preset": "bailian_intl",
            "host": "llm-xyz.ap-southeast-1.maas.aliyuncs.com",
            "model": "qwen3.5-omni-plus-realtime",
        })

        # Custom passthrough
        u_custom = build_realtime_url("custom", "ignored", "ignored", custom_url="https://my-agent.example/realtime/sd")
        self.assertEqual(u_custom, "https://my-agent.example/realtime/sd")
        self.assertEqual(parse_realtime_url(u_custom)["preset"], "custom")

    def test_realtime_sd_json_offer_translated_to_raw_sdp_and_rewrapped(self) -> None:
        from skydiving.split_proxy import _handle_skydive_request_full

        cfg = SkydivingConfig()
        cfg.realtime.voice_mode = "auto"
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime"
        cfg.realtime.model = "gpt-realtime"

        seen: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_opener(ep: str, body: bytes, hdrs: dict[str, str]):
            seen.append((ep, body, dict(hdrs)))
            return 201, "application/sdp", b"v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=answer\r\nt=0 0\r\n"

        # Client sends JSON-wrapped SDP with LF-only line endings & ChatGPT internal model query
        offer_json = json.dumps({"sdp": "v=0\no=- 0 0 IN IP4 127.0.0.1\ns=offer\nt=0 0\n", "type": "offer"}).encode("utf-8")
        st, _, resp_body, ct, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd?model=chatgpt-internal-voice",
            {"content-type": "application/json", "accept": "application/json"},
            offer_json,
            env={"SKYDIVING_REALTIME_API_KEY": "sk-rt-test-1234"},
            realtime_opener=fake_opener,
        )
        self.assertEqual(st, 201)
        self.assertEqual(ct, "application/json")
        self.assertEqual(seen[0][0], "https://api.openai.com/v1/realtime?model=gpt-realtime")
        self.assertEqual(seen[0][2]["Content-Type"], "application/sdp")
        self.assertIn("application/sdp", seen[0][2]["Accept"])
        self.assertEqual(seen[0][1], b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=offer\r\nt=0 0\r\n")
        ans = json.loads(resp_body.decode("utf-8"))
        self.assertEqual(ans["type"], "answer")
        self.assertTrue(ans["sdp"].startswith("v=0\r\n"))

    def test_realtime_sd_multipart_gzip_and_raw_sdp_normalization(self) -> None:
        import gzip
        import zlib
        from skydiving.split_proxy import _handle_skydive_request_full

        # 1. Multipart form-data to Bailian /api/v1/webrtc/realtime -> extracted to raw application/sdp
        cfg = SkydivingConfig()
        cfg.realtime.upstream_url = "https://llm-abc.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        captured: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_opener(ep: str, body: bytes, hdrs: dict[str, str]):
            captured.append((ep, body, dict(hdrs)))
            return 200, "application/sdp", b"v=0\r\ns=ok\r\n"

        boundary = "----SkydiveBoundary7MA4YWxkTrZu0gW"
        mp_body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="session"\r\n'
            "Content-Type: application/json\r\n\r\n"
            '{"type":"realtime"}\r\n'
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="sdp"\r\n'
            "Content-Type: application/sdp\r\n\r\n"
            "v=0\no=- 0 0 IN IP4 127.0.0.1\ns=mp-offer\nt=0 0\n\r\n"
            f"--{boundary}--\r\n"
        ).encode("utf-8")

        st, _, resp_body, ct, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-type": f"multipart/form-data; boundary={boundary}"},
            mp_body,
            realtime_opener=fake_opener,
        )
        self.assertEqual(st, 200)
        self.assertEqual(ct, "application/sdp")
        self.assertEqual(resp_body, b"v=0\r\ns=ok\r\n")
        self.assertEqual(captured[-1][2]["Content-Type"], "application/sdp")
        self.assertEqual(captured[-1][1], b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=mp-offer\r\nt=0 0\r\n")

        # 2. Multipart to OpenAI GA /v1/realtime/calls stays multipart/form-data
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime/calls"
        st_calls, _, _, _, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-type": f"multipart/form-data; boundary={boundary}"},
            mp_body,
            realtime_opener=fake_opener,
        )
        self.assertEqual(st_calls, 200)
        self.assertIn("multipart/form-data", captured[-1][2]["Content-Type"])
        self.assertEqual(captured[-1][1], mp_body)

        # 3. Gzipped raw SDP with missing Content-Type -> decompressed & Content-Type fixed to application/sdp
        raw_sdp = b"v=0\no=- 0 0 IN IP4 127.0.0.1\ns=gz\nt=0 0\n"
        gz_sdp = gzip.compress(raw_sdp)
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime?model=gpt-realtime"
        st_gz, _, _, _, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-encoding": "gzip"},
            gz_sdp,
            realtime_opener=fake_opener,
        )
        self.assertEqual(st_gz, 200)
        self.assertEqual(captured[-1][2]["Content-Type"], "application/sdp")
        self.assertEqual(captured[-1][1], b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=gz\r\nt=0 0\r\n")

        # 4. Deflate-compressed nested JSON offer -> decompressed & unwrapped
        nested_json = json.dumps({"offer": {"sdp": "v=0\ns=deflated\n", "type": "offer"}}).encode("utf-8")
        st_df, _, resp_df, ct_df, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-type": "application/json; charset=utf-8", "content-encoding": "deflate"},
            zlib.compress(nested_json),
            realtime_opener=fake_opener,
        )
        self.assertEqual(st_df, 200)
        self.assertEqual(ct_df, "application/json")
        self.assertEqual(captured[-1][1], b"v=0\r\ns=deflated\r\n")
        self.assertEqual(json.loads(resp_df.decode("utf-8"))["type"], "answer")

    def test_realtime_non_2xx_logs_redacted_diagnostics(self) -> None:
        from skydiving.split_proxy import _handle_skydive_request_full

        cfg = SkydivingConfig()
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime?model=gpt-realtime"
        logs: list[str] = []

        def fake_400(_ep: str, _body: bytes, _hdrs: dict[str, str]):
            return 400, "application/json", b'{"error":{"message":"Invalid SDP; token sk-super-secret-9999 rejected"}}'

        st, _, _, _, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd",
            {"content-type": "application/sdp; charset=utf-8"},
            b"v=0\r\ns=bad\r\n",
            env={"SKYDIVING_REALTIME_API_KEY": "sk-super-secret-9999"},
            realtime_opener=fake_400,
            log_fn=logs.append,
        )
        self.assertEqual(st, 400)
        self.assertTrue(any("REALTIME POST /realtime/sd -> 400" in ln for ln in logs), logs)
        self.assertTrue(any("fwd_ct=application/sdp" in ln for ln in logs), logs)
        self.assertTrue(any("Invalid SDP" in ln for ln in logs), logs)
        self.assertFalse(any("sk-super-secret-9999" in ln for ln in logs), logs)

    def test_read_http_request_expect_100_continue_and_chunked_trailers(self) -> None:
        import socket
        import threading
        from skydiving.split_proxy import _is_chunked_complete, _read_http_request

        self.assertTrue(_is_chunked_complete(b"4\r\nWiki\r\n0;ext=1\r\nX-Trailer: ok\r\n\r\n"))
        self.assertFalse(_is_chunked_complete(b"4\r\nWiki\r\n0\r\n"))

        srv_sock, cli_sock = socket.socketpair()
        try:
            def _client() -> None:
                cli_sock.sendall(
                    b"POST /realtime/sd HTTP/1.1\r\n"
                    b"Host: chatgpt.com\r\n"
                    b"Expect: 100-continue\r\n"
                    b"Content-Type: application/sdp\r\n"
                    b"Content-Length: 10\r\n\r\n"
                )
                cont = cli_sock.recv(1024)
                assert b"100 Continue" in cont, cont
                cli_sock.sendall(b"v=0\r\ns=ok\n")

            t = threading.Thread(target=_client, daemon=True)
            t.start()
            req = _read_http_request(srv_sock)
            t.join(timeout=2.0)
            self.assertIsNotNone(req)
            assert req is not None
            self.assertEqual(req[0], "POST")
            self.assertEqual(req[1], "/realtime/sd")
            self.assertEqual(req[4], b"v=0\r\ns=ok\n")
        finally:
            srv_sock.close()
            cli_sock.close()

    def test_realtime_dialect_resolution_allowlist_openai_beta_and_method_preservation(self) -> None:
        import io
        import urllib.error
        from skydiving.config import resolve_realtime_dialect
        from skydiving.providers import resolve_realtime_endpoint
        from skydiving.split_proxy import _handle_skydive_request_full

        # 1. Dialect resolution from preset, URL, and explicit override
        self.assertEqual(resolve_realtime_dialect("https://api.openai.com/v1/realtime"), "openai_webrtc")
        self.assertEqual(resolve_realtime_dialect("https://relay.example.com/v1/realtime"), "openai_webrtc")
        self.assertEqual(resolve_realtime_dialect("https://llm-abc.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime"), "bailian_webrtc")
        self.assertEqual(resolve_realtime_dialect("http://127.0.0.1:19999"), "passthrough")
        self.assertEqual(resolve_realtime_dialect("https://api.openai.com/v1/realtime", dialect="passthrough"), "passthrough")
        self.assertEqual(resolve_realtime_dialect("http://127.0.0.1:19999", dialect="openai_webrtc"), "openai_webrtc")

        # 2. Query allowlist for OpenAI Realtime vs Bailian vs passthrough
        self.assertEqual(
            resolve_realtime_endpoint(
                "https://api.openai.com/v1/realtime",
                "/realtime/sd",
                "voice=default&extra=1",
                default_model="gpt-realtime",
                dialect="openai_webrtc",
            ),
            "https://api.openai.com/v1/realtime?model=gpt-realtime",
        )
        self.assertEqual(
            resolve_realtime_endpoint(
                "https://llm-abc.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime",
                "/realtime/sd",
                "voice=alloy&extra=1&client_id=abc",
                dialect="bailian_webrtc",
            ),
            "https://llm-abc.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime&voice=alloy",
        )
        self.assertEqual(
            resolve_realtime_endpoint(
                "http://127.0.0.1:19999",
                "/realtime/sd",
                "voice=default&extra=1",
                dialect="passthrough",
            ),
            "http://127.0.0.1:19999/realtime/sd?voice=default&extra=1",
        )

        # 3. POST /realtime/sd?voice=default&extra=1 with JSON offer to OpenAI Realtime preset
        #    -> raw SDP, Content-Type: application/sdp, OpenAI-Beta: realtime=v1, only ?model=...
        cfg = SkydivingConfig()
        cfg.realtime.preset = "openai_realtime"
        cfg.realtime.upstream_url = "https://api.openai.com/v1/realtime"
        cfg.realtime.model = "gpt-realtime"
        seen: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_opener(ep: str, body: bytes, hdrs: dict[str, str]):
            seen.append((ep, body, dict(hdrs)))
            return 201, "application/sdp", b"v=0\r\ns=ans\r\n"

        offer_json = json.dumps({"sdp": "v=0\ns=offer\n", "type": "offer"}).encode("utf-8")
        st, _, resp_body, ct, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd?voice=default&extra=1",
            {"content-type": "application/json"},
            offer_json,
            env={"SKYDIVING_REALTIME_API_KEY": "sk-rt-live-key"},
            realtime_opener=fake_opener,
        )
        self.assertEqual(st, 201)
        self.assertEqual(ct, "application/json")
        self.assertEqual(seen[0][0], "https://api.openai.com/v1/realtime?model=gpt-realtime")
        self.assertEqual(seen[0][1], b"v=0\r\ns=offer\r\n")
        self.assertEqual(seen[0][2]["Content-Type"], "application/sdp")
        self.assertEqual(seen[0][2]["OpenAI-Beta"], "realtime=v1")
        self.assertEqual(json.loads(resp_body.decode("utf-8"))["sdp"], "v=0\r\ns=ans\r\n")

        # 4. Raw SDP client receives raw SDP unchanged (not wrapped in JSON)
        st_raw, _, resp_raw, ct_raw, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd?extra=1",
            {"content-type": "application/sdp"},
            b"v=0\ns=raw\n",
            env={"SKYDIVING_REALTIME_API_KEY": "sk-rt-live-key"},
            realtime_opener=fake_opener,
        )
        self.assertEqual(st_raw, 201)
        self.assertEqual(ct_raw, "application/sdp")
        self.assertEqual(resp_raw, b"v=0\r\ns=ans\r\n")

        # 5. Non-POST method (OPTIONS / DELETE) preserves method and omits request body
        captured_reqs: list[object] = []

        class _FakeResp:
            status = 204
            reason = "No Content"
            headers = {"Content-Type": "text/plain"}

            def read(self) -> bytes:
                return b""

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def _fake_urlopen(req, timeout=20):
            captured_reqs.append(req)
            return _FakeResp()

        with patch("skydiving.split_proxy.urllib.request.urlopen", side_effect=_fake_urlopen):
            st_opt, _, _, _, _ = _handle_skydive_request_full(
                cfg,
                "OPTIONS",
                "/realtime/sd",
                {},
                b"should-be-omitted",
                env={"SKYDIVING_REALTIME_API_KEY": "sk-rt-live-key"},
            )
            st_del, _, _, _, _ = _handle_skydive_request_full(
                cfg,
                "DELETE",
                "/realtime/sd",
                {},
                b"",
                env={"SKYDIVING_REALTIME_API_KEY": "sk-rt-live-key"},
            )
        self.assertEqual(st_opt, 204)
        self.assertEqual(st_del, 204)
        self.assertEqual(captured_reqs[0].get_method(), "OPTIONS")  # type: ignore[attr-defined]
        self.assertIsNone(captured_reqs[0].data)  # type: ignore[attr-defined]
        self.assertEqual(captured_reqs[1].get_method(), "DELETE")  # type: ignore[attr-defined]
        self.assertIsNone(captured_reqs[1].data)  # type: ignore[attr-defined]

        # 6. Upstream HTTPError 400 logs redacted diagnostics without leaking API key
        logs: list[str] = []

        def _raise_400(req, timeout=20):
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {"Content-Type": "application/json"},
                io.BytesIO(b'{"error":"bad offer with sk-secret-token-xyz"}'),
            )

        with patch("skydiving.split_proxy.urllib.request.urlopen", side_effect=_raise_400):
            st_err, _, err_body, _, _ = _handle_skydive_request_full(
                cfg,
                "POST",
                "/realtime/sd",
                {"content-type": "application/json"},
                offer_json,
                env={"SKYDIVING_REALTIME_API_KEY": "sk-secret-token-xyz"},
                log_fn=logs.append,
            )
        self.assertEqual(st_err, 400)
        self.assertNotIn(b"sk-secret-token-xyz", err_body)
        self.assertTrue(any("REALTIME POST /realtime/sd -> 400" in ln for ln in logs), logs)
        self.assertTrue(any("https://api.openai.com/v1/realtime?model=gpt-realtime" in ln for ln in logs), logs)
        self.assertTrue(any("fwd_ct=application/sdp" in ln for ln in logs), logs)
        self.assertFalse(any("sk-secret-token-xyz" in ln for ln in logs), logs)

    def test_realtime_dialect_toml_and_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cp = Path(td) / "skydiving.toml"
            cp.write_text(
                '[realtime]\nvoice_mode = "auto"\ndialect = "openai_webrtc"\nupstream_url = "http://127.0.0.1:19999"\n',
                encoding="utf-8",
            )
            cfg = load_config(cp, env={})
            self.assertEqual(cfg.realtime.dialect, "openai_webrtc")
            cfg_env = load_config(cp, env={"SKYDIVING_REALTIME_DIALECT": "passthrough"})
            self.assertEqual(cfg_env.realtime.dialect, "passthrough")

    def test_markdown_corrupted_url_sanitization(self) -> None:
        from skydiving.config import clean_url_input, parse_realtime_url
        from skydiving.providers import normalize_base_url, resolve_realtime_endpoint

        clean_bailian = (
            "https://llm-737nrdf00zwo97g9.cn-beijing.maas.aliyuncs.com"
            "/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        )
        corrupted_variants = [
            f"[{clean_bailian}]({clean_bailian})",
            f"[Bailian Realtime]({clean_bailian})",
            f"{clean_bailian}]({clean_bailian})",
            f"{clean_bailian}]({clean_bailian}",
            (
                "https://llm-737nrdf00zwo97g9.cn-beijing.maas.aliyuncs.com"
                "/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
                "%5D%28https%3A%2F%2Fllm-737nrdf00zwo97g9.cn-beijing.maas.aliyuncs.com"
                "%2Fapi%2Fv1%2Fwebrtc%2Frealtime%3Fmodel%3Dqwen3.8-omni-flash-realtime"
            ),
            f"<{clean_bailian}>",
            f'"{clean_bailian}"',
            f"`[{clean_bailian}]({clean_bailian})`",
        ]
        for bad in corrupted_variants:
            self.assertEqual(clean_url_input(bad), clean_bailian, f"failed to clean: {bad}")
            parsed = parse_realtime_url(bad)
            self.assertEqual(parsed["preset"], "bailian_cn")
            self.assertEqual(parsed["model"], "qwen3.8-omni-flash-realtime")
            ep = resolve_realtime_endpoint(bad, "/realtime/sd", "dcid=0")
            self.assertEqual(ep, clean_bailian)
            self.assertNotIn("%5D%28", ep)

        # Provider base_url normalization also unwraps Markdown links
        self.assertEqual(
            normalize_base_url("[https://api.openai.com/v1](https://api.openai.com/v1)", "openai_compatible"),
            "https://api.openai.com/v1",
        )
        self.assertEqual(
            normalize_base_url("https://api.openai.com/v1](https://api.openai.com/v1)", "openai_compatible"),
            "https://api.openai.com/v1",
        )

        # TOML, env, and UI config save all sanitize Markdown-corrupted URLs
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep_file = root / ".env"
            cp.parent.mkdir(parents=True)
            cp.write_text(
                '[dual_model.primary]\nprovider = "custom"\n'
                f'base_url_override = "[https://api.example.com/v1](https://api.example.com/v1)"\n\n'
                '[realtime]\nvoice_mode = "auto"\n'
                f'upstream_url = "{clean_bailian}]({clean_bailian}"\n',
                encoding="utf-8",
            )
            loaded = load_config(cp, env={})
            self.assertEqual(loaded.dual_model.primary.base_url_override, "https://api.example.com/v1")
            self.assertEqual(loaded.realtime.upstream_url, clean_bailian)

            loaded_env = load_config(cp, env={"SKYDIVING_REALTIME_URL": f"[{clean_bailian}]({clean_bailian})"})
            self.assertEqual(loaded_env.realtime.upstream_url, clean_bailian)

            cfg_ui = SkydivingConfig()
            apply_ui_config_update(
                cfg_ui,
                {
                    "provider": "custom",
                    "primary_model": "my-model",
                    "base_url": "<https://relay.example.com/v1>",
                    "voice_mode": "auto",
                    "realtime_upstream_url": f"[{clean_bailian}]({clean_bailian})",
                },
                config_path=cp,
                env_path=ep_file,
            )
            self.assertEqual(cfg_ui.providers["custom"].base_url, "https://relay.example.com/v1")
            self.assertEqual(cfg_ui.realtime.upstream_url, clean_bailian)

    def test_skydive_bootstrap_envelope_bailian_and_openai(self) -> None:
        from skydiving.split_proxy import _handle_skydive_request_full

        skydive_offer_sdp = (
            "v=0\no=- 12345 2 IN IP4 127.0.0.1\ns=-\nt=0 0\n"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\na=rtpmap:111 opus/48000/2\n"
        )
        # Exact Skydive BootstrapOfferEnvelope shape (matching OpenGCUA/SkyBridge)
        skydive_envelope = json.dumps({
            "session": {
                "model": "skydive-internal",
                "reasoning_effort": "medium",
                "confirm": True,
                "canvas": True,
                "ink": True,
                "inspect": True,
            },
            "transport": {
                "type": "webrtc",
                "dcid": 0,
                "sdp": skydive_offer_sdp,
                "instant_connect": True,
            },
        }).encode("utf-8")

        answer_sdp = (
            "v=0\no=- 999 2 IN IP4 203.0.113.10\ns=answer\nt=0 0\n"
            "a=candidate:1 1 UDP 2122252543 203.0.113.10 50000 typ host\n"
        )

        # 1. Bailian /api/v1/webrtc/realtime (even with Markdown-corrupted upstream_url)
        cfg = SkydivingConfig()
        clean_bailian = (
            "https://llm-737nrdf00zwo97g9.cn-beijing.maas.aliyuncs.com"
            "/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        )
        cfg.realtime.upstream_url = f"{clean_bailian}]({clean_bailian})"
        seen_bailian: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_bailian(ep: str, body: bytes, hdrs: dict[str, str]):
            seen_bailian.append((ep, body, dict(hdrs)))
            return 200, "application/sdp", answer_sdp.encode("utf-8")

        st, reason, resp_body, ct, _ = _handle_skydive_request_full(
            cfg,
            "POST",
            "/realtime/sd?dcid=0",
            {"content-type": "application/json", "accept": "application/json"},
            skydive_envelope,
            env={"SKYDIVING_REALTIME_API_KEY": "sk-bailian-key"},
            realtime_opener=fake_bailian,
        )
        self.assertEqual(st, 201)
        self.assertEqual(reason, "Created")
        self.assertEqual(ct, "application/json")
        self.assertEqual(seen_bailian[0][0], clean_bailian)
        self.assertEqual(seen_bailian[0][2]["Content-Type"], "application/sdp")
        self.assertEqual(seen_bailian[0][2]["Authorization"], "Bearer sk-bailian-key")
        self.assertNotIn("OpenAI-Beta", seen_bailian[0][2])
        self.assertTrue(seen_bailian[0][1].startswith(b"v=0\r\n"))
        self.assertNotIn(b'"transport"', seen_bailian[0][1])

        ans_env = json.loads(resp_body.decode("utf-8"))
        self.assertTrue(ans_env["session"]["id"])
        self.assertEqual(ans_env["transport"]["type"], "webrtc")
        self.assertIn("\r\na=candidate:", ans_env["transport"]["sdp"])

        # 2. OpenAI /v1/realtime with Skydive BootstrapOfferEnvelope
        cfg_oai = SkydivingConfig()
        cfg_oai.realtime.upstream_url = "https://api.openai.com/v1/realtime?model=gpt-realtime"
        seen_oai: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_oai(ep: str, body: bytes, hdrs: dict[str, str]):
            seen_oai.append((ep, body, dict(hdrs)))
            return 201, "application/sdp", answer_sdp.encode("utf-8")

        st_oai, reason_oai, resp_oai, ct_oai, _ = _handle_skydive_request_full(
            cfg_oai,
            "POST",
            "/realtime/sd?dcid=0",
            {"content-type": "application/json"},
            skydive_envelope,
            env={"SKYDIVING_REALTIME_API_KEY": "sk-oai-key"},
            realtime_opener=fake_oai,
        )
        self.assertEqual(st_oai, 201)
        self.assertEqual(reason_oai, "Created")
        self.assertEqual(ct_oai, "application/json")
        self.assertEqual(seen_oai[0][0], "https://api.openai.com/v1/realtime?model=gpt-realtime")
        self.assertEqual(seen_oai[0][2]["Content-Type"], "application/sdp")
        self.assertEqual(seen_oai[0][2]["OpenAI-Beta"], "realtime=v1")
        self.assertTrue(seen_oai[0][1].startswith(b"v=0\r\n"))
        ans_oai = json.loads(resp_oai.decode("utf-8"))
        self.assertEqual(ans_oai["transport"]["type"], "webrtc")
        self.assertTrue(ans_oai["transport"]["sdp"].startswith("v=0\r\n"))

        # 3. Bailian non-default region (/api/v1/webrtc/realtime path fallback)
        cfg_other_region = SkydivingConfig()
        cfg_other_region.realtime.upstream_url = (
            "https://llm-xyz.cn-shanghai.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        )
        seen_other: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_other(ep: str, body: bytes, hdrs: dict[str, str]):
            seen_other.append((ep, body, dict(hdrs)))
            return 200, "application/sdp", answer_sdp.encode("utf-8")

        st_other, _, _, _, _ = _handle_skydive_request_full(
            cfg_other_region,
            "POST",
            "/realtime/sd?dcid=0",
            {"content-type": "application/json"},
            skydive_envelope,
            realtime_opener=fake_other,
        )
        self.assertEqual(st_other, 201)
        self.assertEqual(seen_other[0][2]["Content-Type"], "application/sdp")
        self.assertTrue(seen_other[0][1].startswith(b"v=0\r\n"))

        # 4. Local passthrough gateway (e.g. SkyBridge) keeps full Skydive envelope untouched
        cfg_local = SkydivingConfig()
        cfg_local.realtime.upstream_url = "http://127.0.0.1:19999"
        seen_local: list[tuple[str, bytes, dict[str, str]]] = []

        def fake_local(ep: str, body: bytes, hdrs: dict[str, str]):
            seen_local.append((ep, body, dict(hdrs)))
            return 201, "application/json", json.dumps({
                "session": {"id": "local-sess-1"},
                "transport": {"type": "webrtc", "sdp": answer_sdp},
            }).encode("utf-8")

        st_loc, _, resp_loc, _, _ = _handle_skydive_request_full(
            cfg_local,
            "POST",
            "/realtime/sd?dcid=0",
            {"content-type": "application/json"},
            skydive_envelope,
            realtime_opener=fake_local,
        )
        self.assertEqual(st_loc, 201)
        self.assertEqual(seen_local[0][0], "http://127.0.0.1:19999/realtime/sd?dcid=0")
        self.assertEqual(seen_local[0][1], skydive_envelope)
        self.assertEqual(json.loads(resp_loc.decode("utf-8"))["session"]["id"], "local-sess-1")


if __name__ == "__main__":
    unittest.main()
