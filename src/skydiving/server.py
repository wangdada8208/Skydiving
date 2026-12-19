"""Low-latency stdlib HTTP/1.1 keep-alive bridge server for Skydiving."""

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

_JSON_CT = "application/json; charset=utf-8"
_NOT_FOUND = lambda p: json.dumps({"error": "not_found", "path": p}, separators=(",", ":")).encode("utf-8")


class LowLatencyHTTPServer(ThreadingHTTPServer):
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
    router = DualModelRouter(config)
    recorder = TrajectoryRecorder(config.trace.dir, max_sessions=config.trace.max_sessions, redact=config.trace.redact_secrets, async_mode=True)
    pub_cfg = json.dumps(config.to_public_dict(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    health_base = {
        "status": "ok", "service": "skydiving", "version": __version__,
        "dual_model_enabled": config.dual_model.enabled,
        "primary_model": config.dual_model.primary.model,
        "secondary_model": config.dual_model.secondary.model,
    }

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code: int, body: bytes, *, close: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", _JSON_CT)
            self.send_header("Content-Length", str(len(body)))
            if close:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, payload: dict[str, Any], *, close: bool = False) -> None:
            self._send(code, json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), close=close)

        def log_message(self, format: str, *args: Any) -> None:
            if config.server.json_logs:
                print(json.dumps({"http": format % args}))

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/healthz", "/livez"):
                self._send_json(200, {**health_base, "trace": recorder.stats(), "connection_pool": DEFAULT_CONNECTION_POOL.stats()})
            elif path == "/readyz":
                self._send_json(200, {"status": "ready", "warnings": run_doctor(config)["warnings"]})
            elif path == "/skydiving/v1/config":
                self._send(200, pub_cfg)
            elif path == "/skydiving/v1/diagnostics":
                self._send_json(200, run_doctor(config))
            elif path == "/skydiving/v1/trajectories":
                self._send_json(200, {"sessions": [s.to_dict() for s in recorder.list_sessions()]})
            else:
                self._send(404, _NOT_FOUND(path))

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path != "/skydiving/v1/route-task":
                self._send(404, _NOT_FOUND(path))
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length < 0:
                    raise ValueError("negative Content-Length")
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                d = router.route(
                    body.get("task_kind", "planning"), previous_error=body.get("previous_error"),
                    confidence=body.get("confidence"), retry_count=int(body.get("retry_count", 0)),
                    force_role=body.get("force_role"), provider_override=body.get("provider_override"),
                    model_override=body.get("model_override"), thinking_level_override=body.get("thinking_level_override"),
                )
                self._send_json(200, d.to_dict())
            except Exception as exc:
                self._send_json(400, {"error": str(exc)}, close=True)

    srv = LowLatencyHTTPServer((config.server.host, config.server.port), Handler)
    orig_close = srv.server_close
    srv.server_close = lambda: (recorder.close(), orig_close())[1]  # type: ignore[method-assign]
    return srv
