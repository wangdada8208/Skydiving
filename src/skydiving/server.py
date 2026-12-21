"""Low-latency stdlib HTTP/1.1 keep-alive bridge server, live proxy & local Control Panel."""

from __future__ import annotations

import hmac
import http.client
import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import __version__
from .config import (
    REALTIME_PRESET_SPECS,
    ModelSlotConfig,
    ProviderConfig,
    SkydivingConfig,
    clean_secret_input,
    is_masked_secret,
    is_placeholder_secret,
    load_config,
    read_env_file,
    resolve_default_env_path,
    slot_api_key_env,
    slot_base_url,
)
from .doctor import run_doctor, run_skydive_e2e_check
from .i18n import resolve_request_lang, save_language, t as i18n_t
from .skydive_bridge import probe_bridge_capabilities, setup_bridge_venv
from .providers import (
    DEFAULT_CONNECTION_POOL,
    ProviderAdapterError,
    build_provider_request,
    execute_prepared_request_with_fallback,
    extract_reply_text,
    fetch_provider_models,
    iter_openai_sse_chunks,
    normalize_base_url,
    open_stream_with_fallback,
    test_model_connection,
    test_realtime_connection,
)
from .redaction import redact_text
from .router import DualModelRouter
from .routes import TransactionalRouteManager
from .trace import TrajectoryRecorder
from .ui import (
    UI_HTML,
    _copy_cfg_in_place,
    apply_ui_config_update,
    build_ui_state,
    is_loopback_origin,
    render_ui_html,
)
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


def _file_sig(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


def _preset_spec(preset_id: str) -> dict[str, Any]:
    pid = (preset_id or "custom").strip().lower()
    for spec in REALTIME_PRESET_SPECS:
        if spec["id"] == pid:
            return spec
    return REALTIME_PRESET_SPECS[-1]


def _extract_messages_parts(messages: list[dict[str, Any]]) -> tuple[str | None, str]:
    sys_parts: list[str] = []
    conv_parts: list[str] = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role = str(m.get("role", "user")).strip().lower()
        content = m.get("content", "")
        if isinstance(content, list):
            texts = [str(part.get("text", "")) for part in content if isinstance(part, dict) and part.get("type") == "text"]
            text = "\n".join(t for t in texts if t)
        else:
            text = str(content)
        if role == "system":
            if text:
                sys_parts.append(text)
        else:
            conv_parts.append(f"{role}: {text}" if len(messages) > 1 else text)
    sys_inst = "\n\n".join(sys_parts) if sys_parts else None
    prompt = "\n".join(conv_parts) if conv_parts else ""
    return sys_inst, prompt


def create_server(
    config: SkydivingConfig,
    *,
    config_path: str | Path | None = None,
    env_path: str | Path | None = None,
    shutdown_token: str | None = None,
) -> LowLatencyHTTPServer:
    router = DualModelRouter(config)
    recorder = TrajectoryRecorder(config.trace.dir, max_sessions=config.trace.max_sessions, redact=config.trace.redact_secrets, async_mode=True)
    cfg_file = Path(config_path).expanduser() if config_path else Path("config/skydiving.toml")
    if env_path is not None:
        env_file = Path(env_path).expanduser()
    elif config_path is not None:
        env_file = resolve_default_env_path(cfg_file)
    else:
        env_file = Path(".env")
    route_mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir, hosts_file=config.routing.hosts_file,
        pf_anchor=config.routing.pf_anchor, pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts, split_tls_port=config.server.split_tls_port,
        socks5_port=config.server.socks5_port, ca_cert_path=config.routing.ca_cert_path,
    )

    state_lock = threading.Lock()
    tracked_sigs: dict[str, tuple[int, int] | None] = {
        "cfg": _file_sig(cfg_file) if config_path is not None else None,
        "env": _file_sig(env_file),
    }
    file_env_cache: dict[str, str] = read_env_file(env_file)

    def _refresh_env_locked() -> dict[str, str]:
        nonlocal file_env_cache
        new_sig = _file_sig(env_file)
        if new_sig != tracked_sigs["env"]:
            old_file_env = file_env_cache
            new_file_env = read_env_file(env_file)
            # Sync keys managed by .env into os.environ when file changed externally
            for k in set(old_file_env) | set(new_file_env):
                old_v = old_file_env.get(k)
                new_v = new_file_env.get(k)
                cur_os = os.environ.get(k)
                if new_v is not None:
                    if cur_os is None or cur_os == "" or cur_os == old_v:
                        os.environ[k] = new_v
                elif old_v is not None and cur_os == old_v:
                    os.environ.pop(k, None)
            file_env_cache = new_file_env
            tracked_sigs["env"] = new_sig
        merged = dict(file_env_cache)
        for k, v in os.environ.items():
            merged[k] = v
        return merged

    def _sync_after_save_locked() -> None:
        nonlocal file_env_cache
        file_env_cache = read_env_file(env_file)
        tracked_sigs["env"] = _file_sig(env_file)
        if config_path is not None:
            tracked_sigs["cfg"] = _file_sig(cfg_file)

    def reload_config() -> None:
        with state_lock:
            live_env = _refresh_env_locked()
            if config_path is not None and cfg_file.is_file():
                cur_cfg_sig = _file_sig(cfg_file)
                if cur_cfg_sig != tracked_sigs["cfg"]:
                    try:
                        fresh = load_config(cfg_file, env=live_env)
                        _copy_cfg_in_place(config, fresh)
                        tracked_sigs["cfg"] = cur_cfg_sig
                    except Exception:
                        # Keep previous valid in-memory config on transient partial write
                        pass

    def effective_env() -> dict[str, str]:
        with state_lock:
            return _refresh_env_locked()

    def _ui_state(extra: dict[str, Any] | None = None, *, lang: str = "zh") -> dict[str, Any]:
        reload_config()
        live_env = effective_env()
        st = build_ui_state(
            config,
            env_path=env_file,
            trace_stats=recorder.stats(),
            pool_stats=DEFAULT_CONNECTION_POOL.stats(),
            route_status=route_mgr.status(),
            env_override=live_env,
            config_path=cfg_file,
            lang=lang,
        )
        if extra:
            st.update(extra)
        return st

    def _resolve_api_key_for_probe(raw_input: str, prov: ProviderConfig, override_env: str, live_env: dict[str, str]) -> str:
        val = (raw_input or "").strip()
        if val and not is_masked_secret(val):
            return clean_secret_input(val)
        return prov.resolve_api_key(env=live_env, override_env=override_env)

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

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length < 0:
                raise ValueError("negative Content-Length")
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("request body must be a JSON object")
            return parsed

        def log_message(self, format: str, *args: Any) -> None:
            if config.server.json_logs:
                print(json.dumps({"http": format % args}))

        def _request_lang(self, body: dict[str, Any] | None = None) -> str:
            q_lang: str | None = None
            if "?" in self.path:
                qs = parse_qs(self.path.split("?", 1)[1], keep_blank_values=False)
                vals = qs.get("lang")
                if vals:
                    q_lang = vals[0]
            b_lang = str(body.get("lang") or body.get("language") or "").strip() if isinstance(body, dict) else None
            return resolve_request_lang(
                query_lang=q_lang,
                body_lang=b_lang,
                accept_language=self.headers.get("Accept-Language"),
            )

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/ui"):
                lang = self._request_lang()
                self._send(200, render_ui_html(lang).encode("utf-8"), ct=_HTML_CT)
            elif path == "/favicon.ico":
                self._send(204, b"", ct="image/x-icon")
            elif path == "/skydiving/ui/api/state":
                self._send_json(200, _ui_state(lang=self._request_lang()))
            elif path == "/skydiving/ui/api/update":
                self._send_json(200, check_update())
            elif path in ("/healthz", "/livez"):
                reload_config()
                live_env = effective_env()
                p_slot = config.dual_model.primary
                p_prov = config.providers[p_slot.provider]
                self._send_json(200, {
                    "status": "ok",
                    "service": "skydiving",
                    "version": __version__,
                    "dual_model_enabled": config.dual_model.enabled,
                    "primary_provider": p_slot.provider,
                    "primary_model": p_slot.model,
                    "secondary_model": config.dual_model.secondary.model,
                    "api_key_configured": p_prov.has_api_key(env=live_env, override_env=p_slot.api_key_env_override),
                    "voice_mode": config.realtime.voice_mode,
                    "realtime_upstream_configured": bool(config.realtime.upstream_url.strip()),
                    "bridge_available": bool(probe_bridge_capabilities(cfg_file if config_path else None, env=live_env).get("available")),
                    "trace": recorder.stats(),
                    "connection_pool": DEFAULT_CONNECTION_POOL.stats(),
                })
            elif path == "/readyz":
                reload_config()
                live_env = effective_env()
                doc = run_doctor(config, env=live_env, config_path=cfg_file if config_path else None)
                self._send_json(200, {"status": "ready", "warnings": doc["warnings"]})
            elif path == "/skydiving/v1/config":
                reload_config()
                live_env = effective_env()
                self._send_json(200, config.to_public_dict(env=live_env))
            elif path == "/skydiving/v1/diagnostics":
                reload_config()
                live_env = effective_env()
                self._send_json(200, run_doctor(config, env=live_env, config_path=cfg_file if config_path else None))
            elif path in ("/skydiving/v1/models", "/v1/models"):
                reload_config()
                data = [
                    {
                        "id": config.dual_model.primary.model,
                        "object": "model",
                        "owned_by": config.dual_model.primary.provider,
                        "role": "primary",
                    }
                ]
                if config.dual_model.enabled and config.dual_model.secondary.model:
                    data.append({
                        "id": config.dual_model.secondary.model,
                        "object": "model",
                        "owned_by": config.dual_model.secondary.provider,
                        "role": "secondary",
                    })
                self._send_json(200, {"object": "list", "data": data})
            elif path == "/skydiving/v1/trajectories":
                self._send_json(200, {"sessions": [s.to_dict() for s in recorder.list_sessions()]})
            else:
                self._send(404, _NOT_FOUND(path))

        def _handle_ui_post(self, path: str) -> None:
            if not is_loopback_origin(self.headers.get("Origin")):
                self._send_json(403, {"error": "forbidden_origin"}, close=True)
                return
            try:
                body = self._read_json_body()
                req_lang = self._request_lang(body)
                if path == "/skydiving/ui/api/prefs":
                    raw_lang = str(body.get("language") or body.get("lang") or "").strip().lower()
                    saved = save_language(raw_lang)
                    self._send_json(200, {"ok": True, "language": saved})
                    return
                if path == "/skydiving/ui/api/config":
                    with state_lock:
                        _refresh_env_locked()
                        warnings = apply_ui_config_update(
                            config, body, config_path=cfg_file, env_path=env_file, lang=req_lang
                        )
                        _sync_after_save_locked()
                    self._send_json(200, _ui_state({"save_warnings": warnings}, lang=req_lang))
                elif path == "/skydiving/ui/api/models":
                    reload_config()
                    live_env = effective_env()
                    role = str(body.get("role", "primary")).strip().lower()
                    slot = config.dual_model.secondary if role == "secondary" else config.dual_model.primary
                    prov_name = str(body.get("provider", slot.provider)).strip()
                    if prov_name not in config.providers:
                        raise ValueError(i18n_t("backend.unknown_provider", req_lang, provider=prov_name))
                    prov = config.providers[prov_name]
                    base_url_ov = str(body.get("base_url") or "").strip()
                    if not base_url_ov and prov_name == slot.provider:
                        base_url_ov = slot.base_url_override
                    api_key = _resolve_api_key_for_probe(
                        str(body.get("api_key", "")),
                        prov,
                        slot.api_key_env_override if prov_name == slot.provider else "",
                        live_env,
                    )
                    if prov.api_key_env and not api_key and prov.kind != "ollama":
                        target_env = (slot.api_key_env_override if prov_name == slot.provider else "") or prov.api_key_env
                        self._send_json(400, {
                            "error": i18n_t("backend.missing_api_key_for_models", req_lang, env=target_env),
                            "hint": i18n_t("backend.missing_api_key_for_models_hint", req_lang),
                        })
                        return
                    try:
                        res = fetch_provider_models(prov, base_url_override=base_url_ov, api_key=api_key)
                        self._send_json(200, res)
                    except ProviderAdapterError as exc:
                        self._send_json(502, {
                            "error": str(exc),
                            "error_code": exc.error_code,
                            "status_code": exc.status_code,
                            "source_url": exc.source_url,
                            "hint": exc.hint,
                            "raw_detail": exc.raw_detail,
                        })
                elif path == "/skydiving/ui/api/voice-models":
                    reload_config()
                    live_env = effective_env()
                    preset_id = str(body.get("preset", config.realtime.preset or "custom")).strip().lower()
                    host_raw = str(body.get("host") or "").strip()
                    rt_url = str(body.get("upstream_url") or config.realtime.upstream_url).strip()
                    probe_host = (urlsplit(rt_url).hostname or "").strip().lower()
                    if not probe_host and host_raw:
                        probe_host = (
                            urlsplit(host_raw if "://" in host_raw else f"https://{host_raw}").hostname or ""
                        ).strip().lower()
                    detected_bailian_base = ""
                    if probe_host.endswith(".cn-beijing.maas.aliyuncs.com"):
                        detected_bailian_base = "https://dashscope.aliyuncs.com/compatible-mode/v1"
                        if not preset_id or preset_id == "custom":
                            preset_id = "bailian_cn"
                    elif probe_host.endswith(".ap-southeast-1.maas.aliyuncs.com"):
                        detected_bailian_base = "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
                        if not preset_id or preset_id == "custom":
                            preset_id = "bailian_intl"
                    spec = _preset_spec(preset_id or "custom")
                    preset_models = [
                        {"id": mid, "label": mid, "owned_by": "preset", "category": "voice"}
                        for mid in (spec.get("models") or [])
                    ]
                    fetch_kind = str(spec.get("models_fetch_kind") or "openai_compatible")
                    fetch_base = detected_bailian_base or str(spec.get("models_fetch_base") or "").strip()
                    if preset_id == "openai_compat" and host_raw:
                        fetch_base = host_raw.replace("wss://", "https://").replace("ws://", "http://")
                    elif preset_id == "gemini_live" and host_raw:
                        clean_h = host_raw.replace("wss://", "").replace("ws://", "").replace("https://", "").replace("http://", "").split("/", 1)[0]
                        fetch_base = f"https://{clean_h}/v1beta"
                    elif preset_id == "openai_realtime" and host_raw:
                        clean_h = host_raw.replace("wss://", "").replace("ws://", "").replace("https://", "").replace("http://", "").split("/", 1)[0]
                        fetch_base = f"https://{clean_h}/v1"
                    elif (not preset_id or preset_id == "custom") and not fetch_base and rt_url:
                        sp = urlsplit(rt_url)
                        if sp.scheme.lower() in ("http", "https", "ws", "wss") and sp.hostname:
                            http_scheme = "http" if sp.scheme.lower() in ("http", "ws") else "https"
                            fetch_base = f"{http_scheme}://{sp.netloc}/v1"

                    # Determine key for voice model fetch
                    key_source = str(body.get("key_source") or config.realtime.key_source or "auto").strip().lower()
                    primary_env = slot_api_key_env(config, config.dual_model.primary)
                    tmp_rt = type(config.realtime)(
                        api_key_env=config.realtime.api_key_env,
                        key_source=key_source,
                    )
                    _, _, env_rt_key = tmp_rt.active_key_info(primary_key_env=primary_env, env=live_env)
                    raw_rt_key = str(body.get("api_key") or "").strip()
                    api_key = clean_secret_input(raw_rt_key) if (raw_rt_key and not is_masked_secret(raw_rt_key)) else env_rt_key

                    is_local_fetch = bool(fetch_base and urlsplit(fetch_base).hostname in ("127.0.0.1", "localhost", "::1"))
                    if not fetch_base or (not api_key and not is_local_fetch):
                        note = (
                            i18n_t("backend.voice_models_preset_note_no_key", req_lang)
                            if not api_key
                            else i18n_t("backend.voice_models_preset_note", req_lang)
                        )
                        self._send_json(200, {
                            "ok": True,
                            "source": "preset",
                            "count": len(preset_models),
                            "models": preset_models,
                            "note": note,
                        })
                        return
                    try:
                        # Handle Bailian workspace host URL if user pasted a maas host
                        if preset_id in ("bailian_cn", "bailian_intl"):
                            region_base = str(spec.get("models_fetch_base") or "")
                            fetch_base = region_base
                        tmp_prov = ProviderConfig(name=f"voice:{preset_id}", kind=fetch_kind, base_url=fetch_base, api_key_env="")
                        online = fetch_provider_models(tmp_prov, api_key=api_key)
                        merged = list(online["models"])
                        seen = {m["id"] for m in merged}
                        for pm in preset_models:
                            if pm["id"] not in seen:
                                merged.insert(0, pm)
                        merged.sort(key=lambda x: (0 if x["category"] == "voice" else 1, x["id"].lower()))
                        self._send_json(200, {
                            "ok": True,
                            "source": "online",
                            "source_url": online["source_url"],
                            "count": len(merged),
                            "latency_ms": online["latency_ms"],
                            "models": merged,
                        })
                    except ProviderAdapterError as exc:
                        # If preset has models, still fail honestly when user clicked online fetch
                        self._send_json(502, {
                            "error": str(exc),
                            "error_code": exc.error_code,
                            "status_code": exc.status_code,
                            "source_url": exc.source_url,
                            "hint": exc.hint + (i18n_t("backend.voice_models_manual_hint", req_lang) if preset_models else ""),
                            "raw_detail": exc.raw_detail,
                        })
                elif path == "/skydiving/ui/api/test-model":
                    reload_config()
                    live_env = effective_env()
                    prov_name = str(body.get("provider", config.dual_model.primary.provider)).strip()
                    if prov_name not in config.providers:
                        raise ValueError(i18n_t("backend.unknown_provider", req_lang, provider=prov_name))
                    prov = config.providers[prov_name]
                    base_url_ov = str(body.get("base_url") or "").strip()
                    if not base_url_ov and prov_name == config.dual_model.primary.provider:
                        base_url_ov = config.dual_model.primary.base_url_override
                    model_id = str(body.get("model", config.dual_model.primary.model)).strip()
                    tl_raw = str(body.get("thinking_level", "")).strip().lower()
                    override_env = config.dual_model.primary.api_key_env_override if prov_name == config.dual_model.primary.provider else ""
                    slot = ModelSlotConfig(
                        role="primary",
                        provider=prov_name,
                        model=model_id,
                        thinking_level=tl_raw or None,
                        max_output_tokens=64,
                        timeout_seconds=min(config.dual_model.primary.timeout_seconds, 20),
                        base_url_override=base_url_ov,
                        api_key_env_override=override_env,
                    )
                    api_key = _resolve_api_key_for_probe(str(body.get("api_key", "")), prov, override_env, live_env)
                    res = test_model_connection(prov, slot, api_key=api_key)
                    self._send_json(200, res)
                elif path == "/skydiving/ui/api/test-voice":
                    reload_config()
                    live_env = effective_env()
                    raw_key = str(body.get("api_key", "")).strip()
                    ov_key = clean_secret_input(raw_key) if (raw_key and not is_masked_secret(raw_key)) else None
                    res = test_realtime_connection(
                        config,
                        env=live_env,
                        override_url=str(body["upstream_url"]).strip() if "upstream_url" in body else None,
                        override_key=ov_key,
                        override_model=str(body["model"]).strip() if "model" in body else None,
                        override_key_source=str(body["key_source"]).strip().lower() if "key_source" in body else None,
                        override_voice_mode=str(body["voice_mode"]).strip().lower() if "voice_mode" in body else None,
                    )
                    self._send_json(200, res)
                elif path == "/skydiving/ui/api/doctor":
                    reload_config()
                    live_env = effective_env()
                    self._send_json(200, run_doctor(config, env=live_env, config_path=cfg_file if config_path else None))
                elif path == "/skydiving/ui/api/e2e-check":
                    reload_config()
                    live_env = effective_env()
                    fwd_port = int(body.get("forward_port", 443) or 443)
                    target_host = str(body.get("target_host") or "").strip() or None
                    self._send_json(200, run_skydive_e2e_check(
                        config,
                        target_host=target_host,
                        forward_port=fwd_port,
                        env=live_env,
                        config_path=cfg_file if config_path else None,
                        lang=req_lang,
                    ))
                elif path == "/skydiving/ui/api/bridge-setup":
                    reload_config()
                    live_env = effective_env()
                    res = setup_bridge_venv(cfg_file if config_path else None, env=live_env, upgrade=bool(body.get("upgrade", False)))
                    self._send_json(200 if res.get("ok") else 500, res)
                elif path == "/skydiving/ui/api/setup-init":
                    from .lifecycle import initialize_local_workspace

                    reload_config()
                    res = initialize_local_workspace(config, config_path=cfg_file if config_path else None)
                    self._send_json(200, res)
                elif path == "/skydiving/ui/api/ca-trust":
                    from .lifecycle import setup_ca_for_ui

                    reload_config()
                    scope = str(body.get("scope") or "user").strip().lower()
                    if scope not in ("user", "machine"):
                        scope = "user"
                    res = setup_ca_for_ui(config, scope=scope)
                    self._send_json(200 if res.get("ok") else 500, res)
                elif path == "/skydiving/ui/api/routing/start":
                    from .lifecycle import start_routing_for_ui

                    reload_config()
                    res = start_routing_for_ui(
                        config,
                        config_path=cfg_file if config_path else None,
                        elevate=bool(body.get("elevate", True)),
                    )
                    self._send_json(200 if res.get("ok") else 500, res)
                elif path == "/skydiving/ui/api/routing/stop":
                    from .lifecycle import stop_routing_for_ui

                    reload_config()
                    res = stop_routing_for_ui(
                        config,
                        config_path=cfg_file if config_path else None,
                        elevate=bool(body.get("elevate", True)),
                    )
                    self._send_json(200 if res.get("ok") else 500, res)
                elif path == "/skydiving/ui/api/rollback":
                    self._send_json(200, route_mgr.rollback(dry_run=False))
                elif path == "/skydiving/ui/api/update":
                    self._send_json(200, apply_update(dry_run=bool(body.get("dry_run", False))))
                else:
                    self._send(404, _NOT_FOUND(path))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)}, close=True)

        def _handle_chat_completions(self) -> None:
            reload_config()
            live_env = effective_env()
            try:
                body = self._read_json_body()
            except Exception as exc:
                self._send_json(400, {"error": {"message": str(exc), "type": "invalid_request_error"}}, close=True)
                return

            messages = body.get("messages")
            if not isinstance(messages, list) or not messages:
                self._send_json(400, {"error": {"message": "'messages' must be a non-empty list", "type": "invalid_request_error"}}, close=True)
                return

            task_kind = str(body.get("task_kind", "planning"))
            req_model = str(body.get("model") or "").strip() or None
            decision = router.route(task_kind, model_override=req_model if (req_model and req_model != config.dual_model.primary.model) else None)
            slot = config.dual_model.secondary if decision.role == "secondary" else config.dual_model.primary
            prov = config.providers[decision.provider]
            eff_slot = ModelSlotConfig(
                role=slot.role,
                provider=decision.provider,
                model=decision.model,
                thinking_level=slot.thinking_level,
                max_output_tokens=int(body.get("max_tokens") or body.get("max_completion_tokens") or slot.max_output_tokens),
                timeout_seconds=slot.timeout_seconds,
                base_url_override=slot.base_url_override,
                api_key_env_override=slot.api_key_env_override,
            )
            api_key = prov.resolve_api_key(env=live_env, override_env=slot.api_key_env_override)
            if prov.api_key_env and not api_key and prov.kind != "ollama":
                env_name = slot_api_key_env(config, slot)
                self._send_json(401, {
                    "error": {
                        "message": f"API key env '{env_name}' is not configured for provider '{prov.name}'.",
                        "type": "authentication_error",
                        "code": "missing_api_key",
                    }
                })
                return

            stream = bool(body.get("stream", False))
            _, prompt = _extract_messages_parts(messages)
            secrets = (api_key,) if api_key else ()
            try:
                req = build_provider_request(
                    prov,
                    eff_slot,
                    prompt,
                    messages=messages,
                    tools=body.get("tools"),
                    api_key=api_key,
                    temperature=body.get("temperature"),
                    top_p=body.get("top_p"),
                    stream=stream,
                )
                if prov.kind == "openai_compatible" and "max_completion_tokens" in body:
                    req.payload.pop("max_tokens", None)
                    req.payload["max_completion_tokens"] = int(body["max_completion_tokens"])
            except ProviderAdapterError as exc:
                self._send_json(400, {"error": {"message": str(exc), "code": exc.error_code, "hint": exc.hint}})
                return

            if stream:
                try:
                    opened_stream, _, _ = open_stream_with_fallback(req, pool=DEFAULT_CONNECTION_POOL)
                except ProviderAdapterError as exc:
                    status = exc.status_code or 502
                    self._send_json(status, {
                        "error": {
                            "message": redact_text(str(exc), secrets),
                            "type": "upstream_error",
                            "code": exc.error_code,
                            "hint": exc.hint,
                            "source_url": exc.source_url,
                        }
                    }, close=True)
                    return

                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.close_connection = True
                    self.end_headers()
                    for chunk in iter_openai_sse_chunks(opened_stream, model=eff_slot.model):
                        self.wfile.write(chunk)
                        self.wfile.flush()
                except (OSError, ProviderAdapterError, http.client.HTTPException):
                    self.close_connection = True
                finally:
                    opened_stream.close()
                return

            try:
                data, _, _ = execute_prepared_request_with_fallback(req, pool=DEFAULT_CONNECTION_POOL)
            except ProviderAdapterError as exc:
                status = exc.status_code or 502
                self._send_json(status, {
                    "error": {
                        "message": redact_text(str(exc), secrets),
                        "type": "upstream_error",
                        "code": exc.error_code,
                        "hint": exc.hint,
                        "source_url": exc.source_url,
                    }
                })
                return

            if prov.kind == "openai_compatible":
                self._send_json(200, data)
                return

            text = extract_reply_text(prov.kind, data)
            self._send_json(200, {
                "id": str(data.get("id") or f"chatcmpl-skydiving-{int(time.time() * 1000)}"),
                "object": "chat.completion",
                "created": int(time.time()),
                "model": eff_slot.model,
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }],
            })

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/skydiving/internal/shutdown" and shutdown_token:
                provided = (self.headers.get("X-Skydiving-Shutdown-Token") or "").strip()
                if not provided or not hmac.compare_digest(provided, shutdown_token):
                    self._send_json(403, {"error": "forbidden"}, close=True)
                    return
                self._send_json(200, {"status": "shutting_down"}, close=True)
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if path.startswith("/skydiving/ui/api/"):
                self._handle_ui_post(path)
                return
            if path in ("/skydiving/v1/chat/completions", "/v1/chat/completions"):
                self._handle_chat_completions()
                return
            if path != "/skydiving/v1/route-task":
                self._send(404, _NOT_FOUND(path))
                return
            try:
                reload_config()
                body = self._read_json_body()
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
    srv.reload_config = reload_config  # type: ignore[attr-defined]
    srv.effective_env = effective_env  # type: ignore[attr-defined]
    srv.config_path = cfg_file  # type: ignore[attr-defined]
    srv.env_path = env_file  # type: ignore[attr-defined]
    orig_close = srv.server_close
    srv.server_close = lambda: (recorder.close(), orig_close())[1]  # type: ignore[method-assign]
    return srv
