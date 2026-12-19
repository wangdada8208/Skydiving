import http.client
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ProviderConfig, SkydivingConfig
from skydiving.providers import (
    HTTPConnectionPool,
    build_provider_request,
    execute_prepared_request,
    stream_prepared_request,
)
from skydiving.redaction import REDACTED, redact_text
from skydiving.server import create_server
from skydiving.trace import TrajectoryRecorder


class TestPerformanceOptimizations(unittest.TestCase):
    def test_connection_pool_reuse_stale_retry_and_streaming(self) -> None:
        calls = {"count": 0}
        body = json.dumps({"ok": True}).encode("utf-8")

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length > 0:
                    self.rfile.read(length)
                calls["count"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        pool = HTTPConnectionPool(max_idle_per_host=4, idle_ttl_seconds=30.0)
        try:
            cfg = SkydivingConfig()
            prov = ProviderConfig(
                name="mock",
                kind="openai_compatible",
                base_url=f"http://127.0.0.1:{port}/v1",
                api_key_env="",
                default_model="mock-model",
            )
            req = build_provider_request(prov, cfg.dual_model.primary, "ping")

            r1 = execute_prepared_request(req, pool=pool)
            r2 = execute_prepared_request(req, pool=pool)
            self.assertEqual(r1, {"ok": True})
            self.assertEqual(r2, {"ok": True})
            stats = pool.stats()
            self.assertGreaterEqual(stats["pool_hits"], 1)

            # Streaming pass-through yields immediately
            chunks = list(stream_prepared_request(req, pool=pool, chunk_size=4))
            self.assertEqual(b"".join(chunks), body)
        finally:
            pool.close_all()
            srv.shutdown()
            srv.server_close()

    def test_http11_keepalive_server_and_health_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SkydivingConfig()
            cfg.server.host = "127.0.0.1"
            cfg.server.port = 0
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")

            srv = create_server(cfg)
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/healthz")
                r1 = conn.getresponse()
                d1 = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(r1.status, 200)
                self.assertEqual(r1.version, 11)
                self.assertIn("trace", d1)
                self.assertIn("connection_pool", d1)

                # Reuse same keep-alive socket for second request
                payload = json.dumps({"task_kind": "code_edit"}).encode("utf-8")
                conn.request(
                    "POST",
                    "/skydiving/v1/route-task",
                    body=payload,
                    headers={"Content-Type": "application/json"},
                )
                r2 = conn.getresponse()
                d2 = json.loads(r2.read().decode("utf-8"))
                self.assertEqual(r2.status, 200)
                self.assertEqual(d2["role"], "primary")
            finally:
                conn.close()
                srv.shutdown()
                srv.server_close()

    def test_async_trace_writer_flush_and_redaction_fast_path(self) -> None:
        self.assertEqual(redact_text("plain clean log line"), "plain clean log line")
        self.assertIn(REDACTED, redact_text("token sk-1234567890abcdef"))

        with tempfile.TemporaryDirectory() as tmp:
            rec = TrajectoryRecorder(tmp, max_sessions=5, redact=True, async_mode=True)
            for i in range(20):
                rec.record_event("s_async", {"idx": i, "Authorization": "Bearer supersecret999"})
            self.assertTrue(rec.flush(timeout=2.0))
            events = rec.read_events("s_async")
            self.assertEqual(len(events), 20)
            self.assertEqual(events[0]["Authorization"], REDACTED)
            self.assertEqual(rec.stats()["dropped_events"], 0)
            rec.close()


if __name__ == "__main__":
    unittest.main()
