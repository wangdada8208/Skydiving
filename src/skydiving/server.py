"""Low-latency stdlib HTTP/1.1 keep-alive bridge server & local Control Panel."""

from __future__ import annotations

import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .config import SkydivingConfig
from .doctor import run_doctor
from .providers import DEFAULT_CONNECTION_POOL
from .router import DualModelRouter
from .routes import TransactionalRouteManager
from .trace import TrajectoryRecorder
from .ui import UI_HTML, apply_ui_config_update, build_ui_state, is_loopback_origin
from .updater import apply_update, check_update

_JSON_CT = "application/json; charset=utf-8"
_HTML_CT = "text/html; charset=utf-8"
_UI_BYTES = UI_HTML.encode("utf-8")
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


def create_server(
    config: SkydivingConfig,
    *,
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
) -> LowLatencyHTTPServer:
    router = DualModelRouter(config)
    recorder = TrajectoryRecorder(config.trace.dir, max_sessions=config.trace.max_sessions, redact=config.trace.redact_secrets, async_mode=True)
    cfg_file = Path(config_path) if config_path else Path("config/skydiving.toml")
    env_file = Path(env_path) if env_path else Path(".env")
    route_mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir, hosts_file=config.routing.hosts_file,
        pf_anchor=config.routing.pf_anchor, pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts, split_tls_port=config.server.split_tls_port,
        socks5_port=config.server.socks5_port, ca_cert_path=config.routing.ca_cert_path,
    )
    pub_cfg = json.dumps(config.to_public_dict(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    def _ui_state() -> dict[str, Any]:
        return build_ui_state(
            config, env_path=env_file, trace_stats=recorder.stats(),
            pool_stats=DEFAULT_CONNECTION_POOL.stats(), route_status=route_mgr.status(),
        )

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, code: int, body: bytes, *, ct: str = _JSON_CT, close: bool = False) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ct)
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
            if path in ("/", "/ui"):
                self._send(200, _UI_BYTES, ct=_HTML_CT)
            elif path == "/skydiving/ui/api/state":
                self._send_json(200, _ui_state())
            elif path == "/skydiving/ui/api/update":
                self._send_json(200, check_update())
            elif path in ("/healthz", "/livez"):
                self._send_json(200, {
                    "status": "ok", "service": "skydiving", "version": __version__,
                    "dual_model_enabled": config.dual_model.enabled,
                    "primary_model": config.dual_model.primary.model,
                    "secondary_model": config.dual_model.secondary.model,
                    "trace": recorder.stats(), "connection_pool": DEFAULT_CONNECTION_POOL.stats(),
                })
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
            nonlocal pub_cfg
            path = self.path.split("?", 1)[0]
            if path.startswith("/skydiving/ui/api/"):
                if not is_loopback_origin(self.headers.get("Origin")):
                    self._send_json(403, {"error": "forbidden_origin"}, close=True)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length < 0:
                        raise ValueError("negative Content-Length")
                    body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
                    if path == "/skydiving/ui/api/config":
                        apply_ui_config_update(config, body, config_path=cfg_file, env_path=env_file)
                        pub_cfg = json.dumps(config.to_public_dict(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                        self._send_json(200, _ui_state())
                    elif path == "/skydiving/ui/api/doctor":
                        self._send_json(200, run_doctor(config))
                    elif path == "/skydiving/ui/api/rollback":
                        self._send_json(200, route_mgr.rollback(dry_run=False))
                    elif path == "/skydiving/ui/api/update":
                        self._send_json(200, apply_update(dry_run=bool(body.get("dry_run", False))))
                    else:
                        self._send(404, _NOT_FOUND(path))
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)}, close=True)
                return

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
