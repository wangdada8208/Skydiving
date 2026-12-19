"""Lightweight stdlib HTTP server for Skydiving health, routing, and trajectory APIs."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import __version__
from .config import SkydivingConfig
from .doctor import run_doctor
from .router import DualModelRouter
from .trace import TrajectoryRecorder


def create_server(config: SkydivingConfig) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to config.server.host:port."""
    router = DualModelRouter(config)
    recorder = TrajectoryRecorder(
        config.trace.dir,
        max_sessions=config.trace.max_sessions,
        redact=config.trace.redact_secrets,
    )

    class SkydivingHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            if config.server.json_logs:
                print(json.dumps({"http": format % args}))

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/healthz", "/livez"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "skydiving",
                        "version": __version__,
                        "dual_model_enabled": config.dual_model.enabled,
                        "primary_model": config.dual_model.primary.model,
                        "secondary_model": config.dual_model.secondary.model,
                    },
                )
                return
            if path == "/readyz":
                doc = run_doctor(config)
                self._send_json(200, {"status": "ready", "warnings": doc["warnings"]})
                return
            if path == "/skydiving/v1/config":
                self._send_json(200, config.to_public_dict())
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

    return ThreadingHTTPServer((config.server.host, config.server.port), SkydivingHandler)
