"""Comprehensive automated tests for model connectivity, secret safety, model discovery, hot reload, and voice/Realtime."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import (
    ConfigError,
    ModelSlotConfig,
    ProviderConfig,
    SkydivingConfig,
    build_realtime_url,
    clean_secret_input,
    is_masked_secret,
    is_placeholder_secret,
    load_config,
    parse_realtime_url,
    resolve_default_env_path,
)
from skydiving.doctor import run_doctor
from skydiving.providers import (
    ProviderAdapterError,
    fetch_provider_models,
    normalize_base_url,
    resolve_realtime_endpoint,
    test_model_connection,
    test_realtime_connection,
)
from skydiving.server import create_server
from skydiving.split_proxy import _decode_chunked_body, handle_skydive_request
from skydiving.ui import apply_ui_config_update, build_ui_state, write_env_key


def _start_mock_http(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, int]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def _start_mock_ws_server(expected_token: str) -> tuple[socket.socket, int, list[dict[str, str]], threading.Event, threading.Thread]:
    """Minimal pure-stdlib RFC 6455 mock WebSocket server."""
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", 0))
    ls.listen(5)
    ls.settimeout(0.5)
    port = ls.getsockname()[1]
    seen_headers: list[dict[str, str]] = []
    stop_flag = threading.Event()

    def _serve() -> None:
        while not stop_flag.is_set():
            try:
                conn, _ = ls.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                lines = bytes(buf).split(b"\r\n\r\n", 1)[0].decode("iso-8859-1").split("\r\n")
                hdrs: dict[str, str] = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                seen_headers.append(hdrs)
                auth = hdrs.get("authorization", "")
                if auth != f"Bearer {expected_token}":
                    body = f'{{"error":"invalid token {auth}"}}'.encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                        + body
                    )
                    continue
                ws_key = hdrs.get("sec-websocket-key", "")
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                conn.sendall(
                    (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    ).encode("ascii")
                )
                try:
                    conn.recv(64)
                except OSError:
                    pass

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return ls, port, seen_headers, stop_flag, t


class TestBaseUrlAndAdapters(unittest.TestCase):
    def test_normalize_base_url_cases(self) -> None:
        self.assertEqual(normalize_base_url("http://173.254.234.92:3425", "openai_compatible"), "http://173.254.234.92:3425/v1")
        self.assertEqual(normalize_base_url("http://173.254.234.92:3425/", "openai_compatible"), "http://173.254.234.92:3425/v1")
        self.assertEqual(
            normalize_base_url("https://api.openai.com/v1/chat/completions", "openai_compatible"),
            "https://api.openai.com/v1",
        )
        self.assertEqual(
            normalize_base_url("https://relay.example.com/v1/models", "openai_compatible"),
            "https://relay.example.com/v1",
        )
        self.assertEqual(
            normalize_base_url("https://ark.cn-beijing.volces.com/api/v3", "openai_compatible"),
            "https://ark.cn-beijing.volces.com/api/v3",
        )
        self.assertEqual(
            normalize_base_url("https://dashscope.aliyuncs.com/compatible-mode/v1", "openai_compatible"),
            "https://dashscope.aliyuncs.com/compatible-mode/v1",
        )
        self.assertEqual(normalize_base_url("https://api.anthropic.com", "anthropic"), "https://api.anthropic.com/v1")
        self.assertEqual(normalize_base_url("https://api.anthropic.com/v1/messages", "anthropic"), "https://api.anthropic.com/v1")
        self.assertEqual(
            normalize_base_url("https://generativelanguage.googleapis.com", "gemini_interactions"),
            "https://generativelanguage.googleapis.com/v1beta",
        )
        self.assertEqual(
            normalize_base_url("https://generativelanguage.googleapis.com/v1beta/interactions", "gemini_interactions"),
            "https://generativelanguage.googleapis.com/v1beta",
        )
        self.assertEqual(normalize_base_url("http://127.0.0.1:11434/api/chat", "ollama"), "http://127.0.0.1:11434")
        self.assertEqual(normalize_base_url("http://127.0.0.1:11434/v1", "ollama"), "http://127.0.0.1:11434")
        with self.assertRaises(ProviderAdapterError):
            normalize_base_url("ftp://bad.example", "openai_compatible")

    def test_mock_openai_gemini_anthropic_ollama_models_and_text_probes(self) -> None:
        seen: dict[str, list[dict[str, object]]] = {"req": []}

        class MockUpstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                return

            def _send(self, code: int, payload: object, ct: str = "application/json") -> None:
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                seen["req"].append({"method": "GET", "path": self.path, "headers": dict(self.headers.items())})
                if self.path == "/v1/models":
                    auth = self.headers.get("Authorization", "")
                    xkey = self.headers.get("x-api-key", "")
                    if xkey == "sk-ant-ok" and self.headers.get("anthropic-version"):
                        self._send(200, {"data": [{"id": "claude-sonnet-4", "display_name": "Claude Sonnet 4"}]})
                        return
                    if auth == "Bearer sk-oa-ok":
                        self._send(200, {"data": [{"id": "gpt-4.1-mini"}, {"id": "gpt-realtime"}]})
                        return
                    self._send(401, {"error": f"bad key {auth} {xkey}"})
                    return
                if self.path.startswith("/v1beta/models"):
                    if self.headers.get("x-goog-api-key") != "AIzaGoodKey12345678901234":
                        self._send(401, {"error": "bad gemini key"})
                        return
                    if "pageToken=p2" in self.path:
                        self._send(200, {
                            "models": [{
                                "name": "models/gemini-2.5-flash-native-audio-preview",
                                "displayName": "Gemini Live Audio",
                                "supportedGenerationMethods": ["bidiGenerateContent"],
                            }]
                        })
                        return
                    self._send(200, {
                        "models": [{"name": "models/gemini-2.5-pro", "displayName": "Gemini Pro"}],
                        "nextPageToken": "p2",
                    })
                    return
                if self.path == "/api/tags":
                    self._send(200, {"models": [{"name": "qwen2.5:7b"}]})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                seen["req"].append({"method": "POST", "path": self.path, "headers": dict(self.headers.items()), "body": body})
                if self.path == "/v1/chat/completions":
                    if body.get("stream"):
                        sse = b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\ndata: [DONE]\n\n'
                        self._send(200, sse, ct="text/event-stream")
                        return
                    if body.get("model") == "reasoning-x" and "max_tokens" in body:
                        self._send(400, {"error": {"message": "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'."}})
                        return
                    if self.headers.get("Authorization") == "Bearer sk-html":
                        self._send(200, b"<html>Login page</html>", ct="text/html")
                        return
                    self._send(200, {"choices": [{"message": {"content": "OK"}}]})
                    return
                if self.path == "/v1/messages":
                    if self.headers.get("x-api-key") != "sk-ant-ok":
                        self._send(401, {"error": "unauthorized"})
                        return
                    self._send(200, {"id": "msg_1", "content": [{"type": "text", "text": "ANTHROPIC_OK"}]})
                    return
                if self.path == "/v1beta/interactions":
                    self._send(404, {"error": "interactions not enabled"})
                    return
                if self.path.startswith("/v1beta/models/") and self.path.endswith(":generateContent"):
                    self._send(200, {"candidates": [{"content": {"parts": [{"text": "GEMINI_GC_OK"}]}}]})
                    return
                self._send(404, {"error": "not found"})

        srv, port = _start_mock_http(MockUpstream)
        try:
            # 1. OpenAI models fetch + bare host:port normalization
            oa_prov = ProviderConfig("custom", "openai_compatible", f"http://127.0.0.1:{port}", "SKYDIVING_API_KEY")
            res_oa = fetch_provider_models(oa_prov, api_key="sk-oa-ok")
            self.assertEqual(res_oa["count"], 2)
            self.assertEqual(res_oa["models"][0]["id"], "gpt-realtime")
            self.assertEqual(res_oa["models"][0]["category"], "voice")

            # 2. 401 error redacts leaked Bearer token
            with self.assertRaises(ProviderAdapterError) as ctx401:
                fetch_provider_models(oa_prov, api_key="sk-super-secret-leak-9999")
            self.assertEqual(ctx401.exception.status_code, 401)
            self.assertNotIn("sk-super-secret-leak-9999", ctx401.exception.raw_detail)

            # 3. Gemini multi-page fetch & voice tagging + :generateContent 404 fallback probe
            gm_prov = ProviderConfig("gemini", "gemini_interactions", f"http://127.0.0.1:{port}", "GEMINI_API_KEY")
            res_gm = fetch_provider_models(gm_prov, api_key="AIzaGoodKey12345678901234")
            self.assertEqual(res_gm["count"], 2)
            self.assertEqual(res_gm["voice_count"], 1)
            self.assertEqual(res_gm["models"][0]["id"], "gemini-2.5-flash-native-audio-preview")
            gm_slot = ModelSlotConfig("primary", "gemini", "gemini-2.5-pro")
            probe_gm = test_model_connection(gm_prov, gm_slot, api_key="AIzaGoodKey12345678901234")
            self.assertTrue(probe_gm["ok"])
            self.assertEqual(probe_gm["reply_preview"], "GEMINI_GC_OK")
            self.assertIn(":generateContent", probe_gm["endpoint"])

            # 4. Anthropic models fetch & messages probe with x-api-key
            an_prov = ProviderConfig("anthropic", "anthropic", f"http://127.0.0.1:{port}", "ANTHROPIC_API_KEY")
            res_an = fetch_provider_models(an_prov, api_key="sk-ant-ok")
            self.assertEqual(res_an["models"][0]["id"], "claude-sonnet-4")
            probe_an = test_model_connection(an_prov, ModelSlotConfig("primary", "anthropic", "claude-sonnet-4"), api_key="sk-ant-ok")
            self.assertTrue(probe_an["ok"])
            self.assertEqual(probe_an["reply_preview"], "ANTHROPIC_OK")
            self.assertEqual(probe_an["auth_header"], "x-api-key")

            # 5. Ollama /api/tags fetch
            ol_prov = ProviderConfig("ollama", "ollama", f"http://127.0.0.1:{port}/api/chat", "")
            res_ol = fetch_provider_models(ol_prov)
            self.assertEqual(res_ol["models"][0]["id"], "qwen2.5:7b")

            # 6. OpenAI max_completion_tokens auto retry & HTML 200 safe failure
            probe_r = test_model_connection(oa_prov, ModelSlotConfig("primary", "custom", "reasoning-x"), api_key="sk-oa-ok")
            self.assertTrue(probe_r["ok"])
            probe_html = test_model_connection(oa_prov, ModelSlotConfig("primary", "custom", "gpt-4.1-mini"), api_key="sk-html")
            self.assertFalse(probe_html["ok"])
            self.assertEqual(probe_html["error_code"], "non_json_response")
        finally:
            srv.shutdown()
            srv.server_close()


class TestSecretSafetyAndHotReload(unittest.TestCase):
    def test_masked_secret_never_overwrites_and_placeholders_ignored(self) -> None:
        self.assertTrue(is_masked_secret("****3210"))
        self.assertTrue(is_masked_secret("sk-...****"))
        self.assertTrue(is_masked_secret("••••••••"))
        self.assertTrue(is_masked_secret("[REDACTED]"))
        self.assertTrue(is_placeholder_secret("your_openai_api_key_here"))
        self.assertFalse(is_placeholder_secret("sk-realkey1234567890"))
        self.assertEqual(clean_secret_input('  "Bearer sk-real1234"  '), "sk-real1234")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            self.assertEqual(resolve_default_env_path(cp), ep)

            cfg = SkydivingConfig()
            with patch.dict(os.environ, {}, clear=True):
                apply_ui_config_update(
                    cfg,
                    {
                        "provider": "openai",
                        "base_url": "https://api.openai.com/v1",
                        "primary_model": "gpt-4.1",
                        "api_key": "sk-original-real-key-9999",
                        "realtime_key_source": "custom",
                        "realtime_api_key": "rt-original-real-key-8888",
                    },
                    config_path=cp,
                    env_path=ep,
                )
                # Send masked values back -> MUST NOT overwrite real secrets
                warns = apply_ui_config_update(
                    cfg,
                    {
                        "provider": "openai",
                        "primary_model": "gpt-4.1-mini",
                        "api_key": "sk-...****",
                        "realtime_api_key": "****8888",
                    },
                    config_path=cp,
                    env_path=ep,
                )
                self.assertEqual(len(warns), 2)
                env_txt = ep.read_text(encoding="utf-8")
                self.assertIn("OPENAI_API_KEY=sk-original-real-key-9999", env_txt)
                self.assertIn("SKYDIVING_REALTIME_API_KEY=rt-original-real-key-8888", env_txt)

                # Failed update (invalid realtime URL) MUST NOT corrupt in-memory cfg
                with self.assertRaises(ConfigError):
                    apply_ui_config_update(
                        cfg,
                        {"primary_model": "should-not-stick", "realtime_upstream_url": "not-a-url"},
                        config_path=cp,
                        env_path=ep,
                    )
                self.assertEqual(cfg.dual_model.primary.model, "gpt-4.1-mini")

                # Explicit clear deletes the key from .env and os.environ
                apply_ui_config_update(cfg, {"provider": "openai", "clear_api_key": True}, config_path=cp, env_path=ep)
                self.assertNotIn("OPENAI_API_KEY=", ep.read_text(encoding="utf-8"))
                self.assertNotIn("OPENAI_API_KEY", os.environ)

    def test_placeholder_env_reported_unconfigured_and_override_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            ep.write_text("OPENAI_API_KEY=your_openai_api_key_here\nMY_CUSTOM_KEY=sk-override-5678\n", encoding="utf-8")
            cfg = SkydivingConfig()
            with patch.dict(os.environ, {}, clear=True):
                st_ph = build_ui_state(cfg, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
                openai_meta = next(p for p in st_ph["providers"] if p["name"] == "openai")
                self.assertFalse(openai_meta["api_key_set"])
                self.assertTrue(openai_meta["api_key_is_placeholder"])

                apply_ui_config_update(
                    cfg,
                    {
                        "provider": "custom",
                        "primary_model": "my-model",
                        "primary_api_key_env": "MY_CUSTOM_KEY",
                    },
                    config_path=cp,
                    env_path=ep,
                )
                loaded = load_config(cp)
                self.assertEqual(loaded.dual_model.primary.api_key_env_override, "MY_CUSTOM_KEY")
                doc = run_doctor(loaded, config_path=cp)
                self.assertTrue(doc["dual_model"]["primary"]["api_key_configured"])
                self.assertEqual(doc["dual_model"]["primary"]["api_key_env"], "MY_CUSTOM_KEY")

    def test_server_live_chat_stream_and_external_hot_reload(self) -> None:
        class MockOA(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(n).decode("utf-8"))
                if body.get("stream"):
                    raw = b'data: {"choices":[{"delta":{"content":"hi"}}]}\n\ndata: [DONE]\n\n'
                    ct = "text/event-stream"
                else:
                    raw = json.dumps({
                        "id": "cmpl_1",
                        "object": "chat.completion",
                        "model": body.get("model"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"echo:{body['model']}"}}],
                    }).encode("utf-8")
                    ct = "application/json"
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        up_srv, up_port = _start_mock_http(MockOA)
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {}, clear=True):
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            cp.parent.mkdir(parents=True)
            cfg = SkydivingConfig()
            cfg.trace.dir = str(root / "traces")
            cfg.routing.state_dir = str(root / "state")
            cfg.routing.hosts_file = str(root / "hosts")
            cfg.dual_model.primary.provider = "custom"
            cfg.dual_model.primary.model = "model-a"
            cfg.providers["custom"].base_url = f"http://127.0.0.1:{up_port}"
            apply_ui_config_update(cfg, {"api_key": "sk-live-key-1111"}, config_path=cp, env_path=ep)
            cfg.server.port = 0

            srv = create_server(cfg, config_path=cp)  # omits env_path -> MUST resolve root/.env!
            self.assertEqual(srv.env_path, ep)  # type: ignore[attr-defined]
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                # Non-stream chat completions forwards & normalizes bare base_url
                req_b = json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode("utf-8")
                conn.request("POST", "/skydiving/v1/chat/completions", body=req_b, headers={"Content-Type": "application/json"})
                r1 = conn.getresponse()
                d1 = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(r1.status, 200)
                self.assertEqual(d1["choices"][0]["message"]["content"], "echo:model-a")

                # Streaming SSE passthrough
                req_s = json.dumps({"messages": [{"role": "user", "content": "hi"}], "stream": True}).encode("utf-8")
                conn.request("POST", "/v1/chat/completions", body=req_s, headers={"Content-Type": "application/json"})
                r_s = conn.getresponse()
                s_body = r_s.read().decode("utf-8")
                self.assertEqual(r_s.status, 200)
                self.assertIn("text/event-stream", r_s.getheader("Content-Type", ""))
                self.assertIn("data: [DONE]", s_body)

                # External disk edit to skydiving.toml + .env hot-reloads immediately
                cp.write_text(cp.read_text(encoding="utf-8").replace('model = "model-a"', 'model = "model-b"'), encoding="utf-8")
                write_env_key(ep, "SKYDIVING_API_KEY", "sk-hot-reloaded-2222")
                conn.close()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/skydiving/ui/api/state")
                r_st = conn.getresponse()
                st = json.loads(r_st.read().decode("utf-8"))
                self.assertEqual(st["primary_model"], "model-b")
                self.assertEqual(st["api_key_hint"], "****2222")

                conn.request("POST", "/skydiving/v1/chat/completions", body=req_b, headers={"Content-Type": "application/json"})
                r2 = conn.getresponse()
                d2 = json.loads(r2.read().decode("utf-8"))
                self.assertEqual(d2["choices"][0]["message"]["content"], "echo:model-b")

                # Cross-origin blocked on new UI endpoints
                for ep_path in ("/skydiving/ui/api/models", "/skydiving/ui/api/voice-models", "/skydiving/ui/api/test-model", "/skydiving/ui/api/test-voice"):
                    c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c2.request("POST", ep_path, body=b"{}", headers={"Content-Type": "application/json", "Origin": "https://evil.example"})
                    resp_bad = c2.getresponse()
                    resp_bad.read()
                    c2.close()
                    self.assertEqual(resp_bad.status, 403, f"expected 403 for {ep_path}")
            finally:
                conn.close()
                srv.shutdown()
                srv.server_close()
                up_srv.shutdown()
                up_srv.server_close()


class TestRealtimeVoiceFixes(unittest.TestCase):
    def test_realtime_endpoint_resolution_never_corrupts_query(self) -> None:
        bailian = "https://llm-abc123.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime"
        self.assertEqual(
            resolve_realtime_endpoint(bailian, "/realtime/sd"),
            bailian,
        )
        self.assertEqual(
            resolve_realtime_endpoint(bailian, "/realtime/sd", "voice=alloy"),
            "https://llm-abc123.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime&voice=alloy",
        )
        # Bare origin still appends incoming path for legacy behavior
        self.assertEqual(
            resolve_realtime_endpoint("http://127.0.0.1:19999", "/realtime/sd", "voice=default"),
            "http://127.0.0.1:19999/realtime/sd?voice=default",
        )

    def test_voice_presets_and_key_source_isolation(self) -> None:
        oa_webrtc = build_realtime_url("openai_realtime", "", "gpt-realtime", transport="webrtc")
        self.assertEqual(oa_webrtc, "https://api.openai.com/v1/realtime?model=gpt-realtime")
        self.assertEqual(parse_realtime_url(oa_webrtc)["preset"], "openai_realtime")

        oa_ws = build_realtime_url("openai_realtime", "", "gpt-realtime", transport="websocket")
        self.assertEqual(oa_ws, "wss://api.openai.com/v1/realtime?model=gpt-realtime")

        compat = build_realtime_url("openai_compat", "https://relay.example.com/v1/chat/completions", "gpt-realtime", transport="webrtc")
        self.assertEqual(compat, "https://relay.example.com/v1/realtime?model=gpt-realtime")
        self.assertEqual(parse_realtime_url(compat)["preset"], "openai_compat")

        gem = build_realtime_url("gemini_live", "", "gemini-2.5-flash-native-audio-preview-09-2025")
        self.assertTrue(gem.startswith("wss://generativelanguage.googleapis.com/ws/"))
        self.assertNotIn("key=", gem)
        self.assertEqual(parse_realtime_url(gem)["preset"], "gemini_live")

        cfg = SkydivingConfig()
        cfg.dual_model.primary.provider = "openai"
        env = {"OPENAI_API_KEY": "sk-primary-1111", "SKYDIVING_REALTIME_API_KEY": "sk-rt-2222"}
        cfg.realtime.key_source = "primary"
        self.assertEqual(cfg.realtime.resolve_api_key("OPENAI_API_KEY", env=env), "sk-primary-1111")
        cfg.realtime.key_source = "custom"
        self.assertEqual(cfg.realtime.resolve_api_key("OPENAI_API_KEY", env=env), "sk-rt-2222")
        self.assertEqual(cfg.realtime.resolve_api_key("OPENAI_API_KEY", env={"OPENAI_API_KEY": "sk-primary-1111"}), "")

        # WebSocket upstream on HTTP /realtime/sd returns clear 501 instead of 502 unknown url type
        cfg.realtime.upstream_url = oa_ws
        st, _, raw, _ = handle_skydive_request(cfg, "POST", "/realtime/sd", {}, b"v=0", env=env)
        self.assertEqual(st, 501)
        self.assertEqual(json.loads(raw)["error"]["code"], "realtime_websocket_upstream_configured")

    def test_realtime_http_webrtc_and_websocket_probes(self) -> None:
        class MockRTC(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                auth = self.headers.get("Authorization", "")
                if self.path.startswith("/ok"):
                    raw = b"v=0\r\n"
                    code = 200
                elif self.path.startswith("/sdp400"):
                    if auth != "Bearer rt-good":
                        raw = json.dumps({"error": f"bad auth {auth}"}).encode("utf-8")
                        code = 401
                    else:
                        raw = b'{"error":"Invalid SDP offer"}'
                        code = 400
                elif self.path.startswith("/missing"):
                    raw = b'{"error":"not found"}'
                    code = 404
                else:
                    raw = b'{"error":"method not allowed"}'
                    code = 405
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        rtc_srv, rtc_port = _start_mock_http(MockRTC)
        ws_sock, ws_port, ws_hdrs, ws_stop, ws_thread = _start_mock_ws_server("ws-good-secret")
        try:
            cfg = SkydivingConfig()
            r_ok = test_realtime_connection(cfg, override_url=f"http://127.0.0.1:{rtc_port}/ok", override_key="rt-good")
            self.assertTrue(r_ok["ok"])
            self.assertEqual(r_ok["reachability"], "connected")

            r_sdp = test_realtime_connection(cfg, override_url=f"http://127.0.0.1:{rtc_port}/sdp400", override_key="rt-good")
            self.assertTrue(r_sdp["ok"])
            self.assertEqual(r_sdp["reachability"], "reachable_auth_ok")

            r_401 = test_realtime_connection(cfg, override_url=f"http://127.0.0.1:{rtc_port}/sdp400", override_key="rt-secret-bad-9999")
            self.assertFalse(r_401["ok"])
            self.assertEqual(r_401["error_code"], "auth_failed")
            self.assertNotIn("rt-secret-bad-9999", json.dumps(r_401))

            r_404 = test_realtime_connection(cfg, override_url=f"http://127.0.0.1:{rtc_port}/missing", override_key="rt-good")
            self.assertFalse(r_404["ok"])
            self.assertEqual(r_404["error_code"], "endpoint_not_found")

            r_405 = test_realtime_connection(cfg, override_url=f"http://127.0.0.1:{rtc_port}/badmethod", override_key="rt-good")
            self.assertFalse(r_405["ok"])
            self.assertEqual(r_405["error_code"], "method_not_allowed")

            # Real WebSocket RFC 6455 handshake test
            ws_ok = test_realtime_connection(cfg, override_url=f"ws://127.0.0.1:{ws_port}/v1/realtime?model=gpt-realtime", override_key="ws-good-secret")
            self.assertTrue(ws_ok["ok"])
            self.assertEqual(ws_ok["status_code"], 101)
            self.assertEqual(ws_ok["protocol"], "WebSocket")

            ws_bad = test_realtime_connection(cfg, override_url=f"ws://127.0.0.1:{ws_port}/v1/realtime?model=gpt-realtime", override_key="ws-wrong-secret")
            self.assertFalse(ws_bad["ok"])
            self.assertEqual(ws_bad["error_code"], "auth_failed")
            self.assertNotIn("ws-wrong-secret", json.dumps(ws_bad))
            self.assertEqual(ws_hdrs[0].get("authorization"), "Bearer ws-good-secret")
        finally:
            ws_stop.set()
            ws_sock.close()
            ws_thread.join(timeout=2.0)
            rtc_srv.shutdown()
            rtc_srv.server_close()

    def test_chunked_body_decoder(self) -> None:
        raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        self.assertEqual(_decode_chunked_body(raw), b"hello world")

    def test_custom_voice_preset_does_not_get_overwritten_by_stale_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            cfg = SkydivingConfig()
            apply_ui_config_update(
                cfg,
                {
                    "voice_mode": "auto",
                    "realtime_preset": "custom",
                    "realtime_host": "llm-stale-workspace",
                    "realtime_model": "gpt-realtime",
                    "realtime_upstream_url": "http://127.0.0.1:19999/v1/realtime?model=gpt-realtime",
                },
                config_path=cp,
                env_path=ep,
            )
            st = build_ui_state(cfg, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
            self.assertEqual(st["realtime_preset"], "custom")
            self.assertEqual(st["realtime_host"], "")
            self.assertEqual(st["realtime_upstream_url"], "http://127.0.0.1:19999/v1/realtime?model=gpt-realtime")


if __name__ == "__main__":
    unittest.main()
