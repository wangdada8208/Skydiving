"""Low-latency stdlib HTTP/1.1 bridge server for Skydiving."""

from __future__ import annotations

import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__
from .config import SkydivingConfig
from .doctor import run_doctor
from .providers import DEFAULT_CONNECTION_POOL
from .router import DualModelRouter
from .trace import TrajectoryRecorder


class LowLatencyHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer tuned with daemon threads, TCP_NODELAY, and larger backlog."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def get_request(self) -> tuple[socket.socket, Any]:
        conn, addr = super().get_request()
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        return conn, addr


def create_server(config: SkydivingConfig) -> LowLatencyHTTPServer:
    """Create a low-latency HTTP/1.1 keep-alive server bound to config.server.host:port."""
    router = DualModelRouter(config)
    recorder = TrajectoryRecorder(
        config.trace.dir,
        max_sessions=config.trace.max_sessions,
        redact=config.trace.redact_secrets,
        async_mode=True,
    )
    public_config_bytes = json.dumps(config.to_public_dict(), ensure_ascii=False).encode("utf-8")
    health_base = {
        "status": "ok",
        "service": "skydiving",
        "version": __version__,
        "dual_model_enabled": config.dual_model.enabled,
        "primary_model": config.dual_model.primary.model,
        "secondary_model": config.dual_model.secondary.model,
    }

    class SkydivingHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send_bytes(self, code: int, body: bytes, content_type: str = "application/json; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            self._send_bytes(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

        def log_message(self, format: str, *args: Any) -> None:
            if config.server.json_logs:
                print(json.dumps({"http": format % args}))

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/healthz", "/livez"):
                payload = {
                    **health_base,
                    "trace": recorder.stats(),
                    "connection_pool": DEFAULT_CONNECTION_POOL.stats(),
                }
                self._send_json(200, payload)
                return
            if path == "/readyz":
                doc = run_doctor(config)
                self._send_json(200, {"status": "ready", "warnings": doc["warnings"]})
                return
            if path == "/skydiving/v1/config":
                self._send_bytes(200, public_config_bytes)
                return
            if path == "/skydiving/v1/diagnostics":
                self._send_json(200, run_doctor(config))
                return
            if path == "/skydiving/v1/trajectories":
                sessions = [s.to_dict() for s in recorder.list_sessions()]
                self._send_json(200, {"sessions": sessions})
                return
            self._send_json(404, {"error": "not_found", "path": path})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/skydiving/v1/route-task":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    raw = self.rfile.read(length) if length > 0 else b"{}"
                    body = json.loads(raw.decode("utf-8"))
                    decision = router.route(
                        body.get("task_kind", "planning"),
                        previous_error=body.get("previous_error"),
                        confidence=body.get("confidence"),
                        retry_count=int(body.get("retry_count", 0)),
                        force_role=body.get("force_role"),
                        provider_override=body.get("provider_override"),
                        model_override=body.get("model_override"),
                        thinking_level_override=body.get("thinking_level_override"),
                    )
                    self._send_json(200, decision.to_dict())
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            self._send_json(404, {"error": "not_found", "path": path})

    srv = LowLatencyHTTPServer((config.server.host, config.server.port), SkydivingHandler)
    orig_close = srv.server_close

    def _close_with_flush() -> None:
        recorder.close()
        orig_close()

    srv.server_close = _close_with_flush  # type: ignore[method-assign]
    return srv
