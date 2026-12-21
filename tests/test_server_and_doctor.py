import http.client
import json
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ProviderConfig, SkydivingConfig
from skydiving.doctor import run_doctor
from skydiving.server import create_server
from skydiving.trace import TrajectoryRecorder


class TestTraceServerDoctor(unittest.TestCase):
    def test_trace_redaction_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = TrajectoryRecorder(tmp, max_sessions=2, redact=True)
            try:
                rec.start_session("s1", {"model": "your-primary-model"})
                rec.record_event("s1", {"api_key": "sk-1234567890abcdef", "msg": "ok"})
                rec.start_session("s2")
                rec.start_session("s3")
                sessions = rec.list_sessions()
                self.assertEqual(len(sessions), 2)
                rec.record_event("s3", {"headers": {"Authorization": "Bearer supersecret999"}})
                events = rec.read_events("s3")
                self.assertEqual(events[0]["headers"]["Authorization"], "[REDACTED]")
            finally:
                rec.close()

    def test_http_server_and_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SkydivingConfig()
            cfg.server.host = "127.0.0.1"
            cfg.server.port = 8765
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")

            doc = run_doctor(cfg)
            self.assertEqual(doc["dual_model"]["primary"]["provider"], "custom")
            self.assertEqual(doc["dual_model"]["primary"]["model"], "your-primary-model")
            self.assertFalse(doc["dual_model"]["enabled"])

            # Use ephemeral port for binding in CI/test runs
            cfg.server.port = 0
            srv = create_server(cfg)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(health["status"], "ok")
                    self.assertEqual(health["primary_model"], "your-primary-model")

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/skydiving/v1/route-task",
                    data=json.dumps({"task_kind": "code_edit"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    decision = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(decision["role"], "primary")
                    self.assertEqual(decision["provider"], "custom")
                    self.assertEqual(decision["model"], "your-primary-model")
                    self.assertIsNone(decision["thinking_level"])
            finally:
                srv.shutdown()
                srv.server_close()


    def test_doctor_reports_api_key_from_dotenv_without_leaking_value(self) -> None:
        from skydiving.config import load_config
        from skydiving.doctor import run_doctor

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "skydiving.toml"
            cfg_path.write_text('[dual_model.primary]\nprovider = "custom"\n', encoding="utf-8")
            (root / ".env").write_text("SKYDIVING_API_KEY=sk-test-secret-do-not-print\n", encoding="utf-8")
            cfg = load_config(cfg_path, env={})
            doc = run_doctor(cfg, config_path=cfg_path)
            self.assertTrue(doc["dual_model"]["primary"]["api_key_configured"])
            self.assertNotIn("sk-test-secret-do-not-print", str(doc))
            self.assertTrue(doc["environment"]["loaded_env_files"])

    def test_doctor_fails_on_placeholders_and_missing_credentials(self) -> None:
        from skydiving.config import load_config

        example = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"
        cfg_example = load_config(example, env={})
        doc_example = run_doctor(cfg_example, env={})
        self.assertEqual(doc_example["status"], "fail")
        joined = " ".join(doc_example["warnings"])
        self.assertIn("api.example.com", joined)
        self.assertIn("your-primary-model", joined)
        self.assertIn("SKYDIVING_API_KEY", joined)

        # Placeholder API key like sk-replace-me must also fail doctor
        cfg_oai = SkydivingConfig()
        cfg_oai.dual_model.primary.provider = "openai"
        cfg_oai.dual_model.primary.model = "gpt-5.4"
        doc_ph = run_doctor(cfg_oai, env={"OPENAI_API_KEY": "sk-replace-me"})
        self.assertEqual(doc_ph["status"], "fail")
        self.assertTrue(doc_ph["dual_model"]["primary"]["api_key_is_placeholder"])

        # Real key passes doctor with status ok
        doc_ok = run_doctor(cfg_oai, env={"OPENAI_API_KEY": "sk-real-key-9876543210"})
        self.assertEqual(doc_ok["status"], "ok")
        self.assertEqual(doc_ok["warnings"], [])

    def test_chat_completions_protocol_adapters_sse_fallbacks_and_secondary_routing(self) -> None:
        long_reply = "LINE_" + ("X" * 320) + "_TAIL_MARKER"
        recorded: list[dict[str, object]] = []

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

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
                recorded.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})

                # Anthropic mock
                if self.path == "/anth/v1/messages":
                    if body.get("model") == "err-401":
                        self._send(401, {"error": f"bad key {self.headers.get('x-api-key', '')}"})
                        return
                    if body.get("model") == "err-429":
                        self._send(429, {"error": "rate limited"})
                        return
                    if body.get("model") == "err-500":
                        self._send(500, {"error": "server exploded"})
                        return
                    if body.get("stream"):
                        sse = (
                            'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1"}}\n\n'
                            'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Hello "}}\n\n'
                            'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Anthropic!"}}\n\n'
                            'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}\n\n'
                            'event: message_stop\ndata: {"type":"message_stop"}\n\n'
                        ).encode("utf-8")
                        self._send(200, sse, ct="text/event-stream")
                        return
                    self._send(200, {"id": "msg_long", "content": [{"type": "text", "text": long_reply}]})
                    return

                # Ollama mock
                if self.path == "/ollama/api/chat":
                    if body.get("stream"):
                        ndjson = (
                            json.dumps({"message": {"role": "assistant", "content": "Hello "}, "done": False}) + "\n"
                            + json.dumps({"message": {"role": "assistant", "content": "Ollama!"}, "done": False}) + "\n"
                            + json.dumps({"message": {"role": "assistant", "content": ""}, "done": True}) + "\n"
                        ).encode("utf-8")
                        self._send(200, ndjson, ct="application/x-ndjson")
                        return
                    self._send(200, {"message": {"role": "assistant", "content": long_reply}, "done": True})
                    return

                # Gemini Interactions mock (supports Interactions SSE, JSON fallback, or 404 -> generateContent fallback)
                if self.path == "/gem/v1beta/interactions":
                    model = str(body.get("model") or "")
                    if model == "gem-fallback":
                        self._send(404, {"error": "interactions not supported"})
                        return
                    if model == "gem-json-fallback":
                        self._send(200, {"outputs": [{"text": "Gemini JSON fallback reply"}]})
                        return
                    if body.get("stream"):
                        sse = (
                            'data: {"event_type":"content.delta","delta":{"type":"text","text":"Hello "}}\n\n'
                            'data: {"event_type":"content.delta","delta":{"type":"text","text":"Gemini!"}}\n\n'
                            'data: {"event_type":"interaction.complete"}\n\n'
                        ).encode("utf-8")
                        self._send(200, sse, ct="text/event-stream")
                        return
                    self._send(200, {"id": "int_1", "outputs": [{"text": long_reply}]})
                    return

                if self.path == "/gem/v1beta/models/gem-fallback:generateContent":
                    self._send(200, {"candidates": [{"content": {"parts": [{"text": long_reply}]}}]})
                    return

                if self.path == "/gem/v1beta/models/gem-fallback:streamGenerateContent?alt=sse":
                    sse = (
                        'data: {"candidates":[{"content":{"parts":[{"text":"Streamed "}]}}]}\n\n'
                        'data: {"candidates":[{"content":{"parts":[{"text":"Fallback!"}]},"finishReason":"STOP"}]}\n\n'
                    ).encode("utf-8")
                    self._send(200, sse, ct="text/event-stream")
                    return

                # OpenAI reasoning 400 max_completion_tokens retry + dual-model routing mock
                if self.path == "/oa/v1/chat/completions":
                    if body.get("model") == "o3-reasoning" and "max_tokens" in body:
                        self._send(400, {"error": {"message": "Use 'max_completion_tokens' instead of 'max_tokens'."}})
                        return
                    if body.get("stream"):
                        sse = (
                            f'data: {{"id":"cmpl_1","object":"chat.completion.chunk","model":"{body.get("model")}","choices":[{{"index":0,"delta":{{"content":"OA_STREAM_OK"}},"finish_reason":null}}]}}\n\n'
                            'data: [DONE]\n\n'
                        ).encode("utf-8")
                        self._send(200, sse, ct="text/event-stream")
                        return
                    self._send(200, {
                        "id": "cmpl_oa",
                        "object": "chat.completion",
                        "model": body.get("model"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"MODEL={body.get('model')}"}, "finish_reason": "stop"}],
                    })
                    return

                self._send(404, {"error": f"unknown path {self.path}"})

        up_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
        up_port = int(up_srv.server_address[1])
        threading.Thread(target=up_srv.serve_forever, daemon=True).start()

        # Allocate a closed port for connection-refused test
        closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_sock.bind(("127.0.0.1", 0))
        closed_port = int(closed_sock.getsockname()[1])
        closed_sock.close()

        def _post_chat(srv_port: int, payload: dict[str, object]) -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", srv_port, timeout=5)
            try:
                raw = json.dumps(payload).encode("utf-8")
                conn.request("POST", "/v1/chat/completions", body=raw, headers={"Content-Type": "application/json"})
                resp = conn.getresponse()
                data = resp.read()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, hdrs, data
            finally:
                conn.close()

        def _parse_openai_sse(raw: bytes) -> tuple[str, bool, list[dict[str, object]]]:
            text_chunks: list[str] = []
            frames: list[dict[str, object]] = []
            saw_done = False
            for block in raw.decode("utf-8").split("\n\n"):
                for line in block.splitlines():
                    if not line.startswith("data:"):
                        continue
                    val = line[5:].strip()
                    if val == "[DONE]":
                        saw_done = True
                        continue
                    obj = json.loads(val)
                    self.assertEqual(obj["object"], "chat.completion.chunk")
                    frames.append(obj)
                    delta = obj["choices"][0].get("delta") or {}
                    if "content" in delta:
                        text_chunks.append(delta["content"])
            return "".join(text_chunks), saw_done, frames

        with tempfile.TemporaryDirectory() as tmp:
            cfg = SkydivingConfig()
            cfg.server.host = "127.0.0.1"
            cfg.server.port = 0
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")
            cfg.providers["anthropic"] = ProviderConfig("anthropic", "anthropic", f"http://127.0.0.1:{up_port}/anth/v1", "ANTHROPIC_API_KEY")
            cfg.providers["ollama"] = ProviderConfig("ollama", "ollama", f"http://127.0.0.1:{up_port}/ollama", "")
            cfg.providers["gemini"] = ProviderConfig("gemini", "gemini_interactions", f"http://127.0.0.1:{up_port}/gem/v1beta", "GEMINI_API_KEY")
            cfg.providers["openai"] = ProviderConfig("openai", "openai_compatible", f"http://127.0.0.1:{up_port}/oa/v1", "OPENAI_API_KEY")
            cfg.providers["dead"] = ProviderConfig("dead", "openai_compatible", f"http://127.0.0.1:{closed_port}/v1", "")

            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "ANTHROPIC_API_KEY=sk-ant-secret-9999\n"
                "GEMINI_API_KEY=AIzaGeminiSecret9999\n"
                "OPENAI_API_KEY=sk-openai-secret-9999\n",
                encoding="utf-8",
            )
            srv = create_server(cfg, env_path=env_path)
            srv_port = int(srv.server_address[1])
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                multiturn = [
                    {"role": "system", "content": "Be exact."},
                    {"role": "user", "content": "First"},
                    {"role": "assistant", "content": "Ack"},
                    {"role": "user", "content": "Second"},
                ]

                # 1. Untruncated (>200 chars) non-streaming replies for Anthropic, Ollama, Gemini (direct + 404 fallback)
                for prov_name, model_name in (
                    ("anthropic", "claude-sonnet-4"),
                    ("ollama", "qwen2.5:7b"),
                    ("gemini", "gemini-2.5-pro"),
                    ("gemini", "gem-fallback"),
                ):
                    cfg.dual_model.enabled = False
                    cfg.dual_model.primary.provider = prov_name
                    cfg.dual_model.primary.model = model_name
                    cfg.dual_model.primary.thinking_level = None
                    status, _, raw = _post_chat(srv_port, {"model": model_name, "messages": multiturn, "stream": False})
                    self.assertEqual(status, 200, f"failed for {prov_name}/{model_name}: {raw!r}")
                    obj = json.loads(raw.decode("utf-8"))
                    self.assertEqual(obj["choices"][0]["message"]["content"], long_reply)
                    self.assertGreater(len(obj["choices"][0]["message"]["content"]), 300)

                # Verify Anthropic & Gemini received structured multi-turn history
                anth_calls = [r for r in recorded if r["path"] == "/anth/v1/messages"]
                self.assertEqual(anth_calls[0]["body"]["system"], "Be exact.")
                self.assertEqual(len(anth_calls[0]["body"]["messages"]), 3)
                gem_calls = [r for r in recorded if r["path"] == "/gem/v1beta/interactions" and r["body"].get("model") == "gemini-2.5-pro"]
                self.assertEqual(gem_calls[0]["body"]["system_instruction"], "Be exact.")
                self.assertEqual(len(gem_calls[0]["body"]["input"]), 3)
                self.assertEqual(gem_calls[0]["body"]["input"][1]["role"], "model")

                # 2. Streaming OpenAI SSE translation for Anthropic, Ollama, Gemini Interactions SSE, Gemini 404->streamGenerateContent, Gemini JSON fallback
                for prov_name, model_name, expected_text in (
                    ("anthropic", "claude-sonnet-4", "Hello Anthropic!"),
                    ("ollama", "qwen2.5:7b", "Hello Ollama!"),
                    ("gemini", "gemini-2.5-pro", "Hello Gemini!"),
                    ("gemini", "gem-fallback", "Streamed Fallback!"),
                    ("gemini", "gem-json-fallback", "Gemini JSON fallback reply"),
                ):
                    cfg.dual_model.enabled = False
                    cfg.dual_model.primary.provider = prov_name
                    cfg.dual_model.primary.model = model_name
                    status, hdrs, raw = _post_chat(srv_port, {"model": model_name, "messages": multiturn, "stream": True})
                    self.assertEqual(status, 200, f"stream failed for {prov_name}/{model_name}: {raw!r}")
                    self.assertIn("text/event-stream", hdrs.get("content-type", ""))
                    full_text, saw_done, frames = _parse_openai_sse(raw)
                    self.assertEqual(full_text, expected_text)
                    self.assertTrue(saw_done)
                    self.assertTrue(any(f["choices"][0].get("finish_reason") == "stop" for f in frames))

                # 3. Pre-stream errors (401, 429, 500, connection refused) return clean HTTP error JSON with no 200 OK
                cfg.dual_model.enabled = False
                cfg.dual_model.primary.provider = "anthropic"
                for err_model, expected_code in (("err-401", 401), ("err-429", 429), ("err-500", 500)):
                    cfg.dual_model.primary.model = err_model
                    status, hdrs, raw = _post_chat(srv_port, {"model": err_model, "messages": [{"role": "user", "content": "hi"}], "stream": True})
                    self.assertEqual(status, expected_code)
                    self.assertIn("application/json", hdrs.get("content-type", ""))
                    self.assertNotIn(b"sk-ant-secret-9999", raw)
                    err_obj = json.loads(raw.decode("utf-8"))
                    self.assertIn("error", err_obj)

                cfg.dual_model.primary.provider = "dead"
                cfg.dual_model.primary.model = "any-model"
                status, hdrs, raw = _post_chat(srv_port, {"model": "any-model", "messages": [{"role": "user", "content": "hi"}], "stream": True})
                self.assertEqual(status, 502)
                self.assertIn("application/json", hdrs.get("content-type", ""))
                self.assertIn("error", json.loads(raw.decode("utf-8")))

                # 4. Runtime OpenAI 400 max_completion_tokens fallback (non-streaming and streaming)
                cfg.dual_model.primary.provider = "openai"
                cfg.dual_model.primary.model = "o3-reasoning"
                status, _, raw = _post_chat(srv_port, {"model": "o3-reasoning", "messages": [{"role": "user", "content": "hi"}], "stream": False})
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw.decode("utf-8"))["choices"][0]["message"]["content"], "MODEL=o3-reasoning")

                status, _, raw = _post_chat(srv_port, {"model": "o3-reasoning", "messages": [{"role": "user", "content": "hi"}], "stream": True})
                self.assertEqual(status, 200)
                full_text, saw_done, _ = _parse_openai_sse(raw)
                self.assertEqual(full_text, "OA_STREAM_OK")
                self.assertTrue(saw_done)

                # 5. Dual-model secondary routing preserves secondary model ID when req_model == primary.model
                cfg.dual_model.enabled = True
                cfg.dual_model.primary.provider = "openai"
                cfg.dual_model.primary.model = "primary-pro-model"
                cfg.dual_model.secondary.provider = "openai"
                cfg.dual_model.secondary.model = "secondary-fast-model"

                status, _, raw = _post_chat(
                    srv_port,
                    {
                        "model": "primary-pro-model",
                        "task_kind": "code_edit",
                        "messages": [{"role": "user", "content": "quick edit"}],
                    },
                )
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw.decode("utf-8"))["choices"][0]["message"]["content"], "MODEL=secondary-fast-model")

                # Explicit non-primary model override still works
                status, _, raw = _post_chat(
                    srv_port,
                    {
                        "model": "explicit-override-model",
                        "task_kind": "code_edit",
                        "messages": [{"role": "user", "content": "override"}],
                    },
                )
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(raw.decode("utf-8"))["choices"][0]["message"]["content"], "MODEL=explicit-override-model")
            finally:
                srv.shutdown()
                srv.server_close()
                up_srv.shutdown()
                up_srv.server_close()

    def test_e2e_check_platform_remediation_and_plain_presenter(self) -> None:
        from skydiving.doctor import (
            format_doctor_text,
            format_e2e_check_text,
            present_doctor,
            present_e2e_check,
            run_skydive_e2e_check,
        )

        with tempfile.TemporaryDirectory() as tmp:
            cfg = SkydivingConfig()
            cfg.server.host = "127.0.0.1"
            cfg.server.port = 18765
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.dual_model.primary.provider = "openai"
            cfg.dual_model.primary.model = "gpt-4o"

            macos_only_terms = ("菜单栏", "钥匙串", "~/Library/Logs", "lsof")
            for plat in ("win32", "linux"):
                res = run_skydive_e2e_check(cfg, env={}, platform_name=plat)
                self.assertEqual(len(res["checks"]), 9)
                for chk in res["checks"]:
                    combined = " ".join(str(chk.get(k, "")) for k in ("title", "summary", "hint"))
                    for term in macos_only_terms:
                        self.assertNotIn(
                            term,
                            combined,
                            f"macOS-only term {term!r} leaked on {plat} check {chk.get('id')}: {combined}",
                        )
                presented = present_e2e_check(res)
                self.assertIn("headline", presented)
                self.assertEqual(len(presented["checks"]), 9)
                text = format_e2e_check_text(res)
                self.assertIn("Skydiving 全链路健康检查", text)
                for term in macos_only_terms:
                    self.assertNotIn(term, text)

            # Secret redaction in plain-language formatters
            fake_doc = run_doctor(cfg, env={})
            fake_doc["warnings"] = ["bad key sk-secretvalue9876543210abcdef"]
            doc_pres = present_doctor(fake_doc)
            self.assertNotIn("sk-secretvalue9876543210abcdef", json.dumps(doc_pres))
            doc_text = format_doctor_text(fake_doc)
            self.assertNotIn("sk-secretvalue9876543210abcdef", doc_text)
            self.assertIn("Skydiving", doc_text)

    def test_cli_help_plain_output_and_json_flag(self) -> None:
        import contextlib
        import io
        from skydiving.cli import build_parser, main as cli_main

        help_text = build_parser().format_help()
        expected_cmds = (
            "up", "down", "doctor", "e2e-check", "config", "ca-commands",
            "ca-init", "ca-trust", "forwarder", "route-task", "routes",
            "trace", "serve", "update", "bridge-setup", "ui",
        )
        for cmd in expected_cmds:
            self.assertIn(cmd, help_text)
            # Each subcommand line in help should have a description after its name
            matching = [ln for ln in help_text.splitlines() if ln.strip().startswith(cmd + " ")]
            self.assertTrue(matching, f"subcommand {cmd!r} missing help description in CLI help")

        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "skydiving.toml"
            cfg_path.write_text(
                '[server]\nhost = "127.0.0.1"\nport = 18766\n'
                '[dual_model.primary]\nprovider = "openai"\nmodel = "gpt-4o"\n',
                encoding="utf-8",
            )

            # doctor default -> plain text (not JSON)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli_main(["--config", str(cfg_path), "doctor"])
            out_plain = buf.getvalue()
            self.assertIn("Skydiving", out_plain)
            with self.assertRaises(json.JSONDecodeError):
                json.loads(out_plain)

            # --json works both before and after subcommand
            for argv in (
                ["--config", str(cfg_path), "--json", "doctor"],
                ["--config", str(cfg_path), "doctor", "--json"],
            ):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli_main(argv)
                parsed = json.loads(buf.getvalue())
                self.assertIn("status", parsed)
                self.assertIn("dual_model", parsed)

            # e2e-check plain vs --json
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli_main(["--config", str(cfg_path), "e2e-check"])
            self.assertIn("Skydiving 全链路健康检查", buf.getvalue())

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                cli_main(["--config", str(cfg_path), "e2e-check", "--json"])
            parsed_e2e = json.loads(buf.getvalue())
            self.assertEqual(len(parsed_e2e["checks"]), 9)

            # up / down dry-run notice without --apply
            for sub in ("up", "down"):
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli_main(["--config", str(cfg_path), sub])
                dry_text = buf.getvalue()
                self.assertIn("Dry-Run", dry_text)
                self.assertIn("--apply", dry_text)

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    cli_main(["--config", str(cfg_path), sub, "--json"])
                dry_json = json.loads(buf.getvalue())
                self.assertEqual(dry_json["mode"], "dry_run")


if __name__ == "__main__":
    unittest.main()
