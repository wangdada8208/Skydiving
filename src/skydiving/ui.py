"""Zero-dependency local Control Panel & Settings Web UI (loopback-only)."""

from __future__ import annotations

import copy
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import (
    ALL_THINKING_LEVELS,
    PROVIDER_MODEL_SUGGESTIONS,
    REALTIME_PRESET_SPECS,
    SkydivingConfig,
    build_realtime_url,
    clean_model_input,
    clean_secret_input,
    clean_url_input,
    is_masked_secret,
    is_placeholder_model,
    is_placeholder_secret,
    is_placeholder_url,
    parse_realtime_url,
    read_env_file as _read_env_file,
    slot_api_key_env,
    slot_base_url,
)
from .skydive_bridge import probe_bridge_capabilities

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_origin(origin: str | None) -> bool:
    """Reject cross-origin browser requests from non-loopback sites (CSRF protection)."""
    if not origin:
        return True
    parsed = urlparse(origin.strip())
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def mask_secret(value: str) -> str:
    val = (value or "").strip()
    if not val or is_placeholder_secret(val):
        return ""
    return f"****{val[-4:]}" if len(val) >= 8 else "****"


def read_env_file(path: Path) -> dict[str, str]:
    return _read_env_file(path)


def _safe_path_is_file(raw_path: str | Path | None) -> bool:
    if not raw_path:
        return False
    try:
        return Path(raw_path).expanduser().is_file()
    except (RuntimeError, OSError):
        return False


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None, prefix: str = ".skydiving.") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            try:
                os.chmod(tmp, mode)
            except OSError:
                pass
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _env_line_matches_key(line: str, key: str) -> bool:
    stripped = line.strip()
    if stripped.startswith("export "):
        stripped = stripped[7:].strip()
    return stripped.startswith(f"{key}=")


def _validate_env_key_name(key: str) -> None:
    if not key or not key.replace("_", "").isalnum() or key[0].isdigit():
        raise ValueError(f"invalid env key: {key!r}")


def write_env_key(path: Path, key: str, value: str) -> None:
    """Atomically upsert one key in a local .env file with mode 0600 on POSIX."""
    _validate_env_key_name(key)
    if "\n" in value or "\r" in value:
        raise ValueError("env value must not contain newlines")
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
    replaced = False
    new_lines: list[str] = []
    for ln in lines:
        if _env_line_matches_key(ln, key):
            new_lines.append(f"{key}={value}")
            replaced = True
        else:
            new_lines.append(ln)
    if not replaced:
        new_lines.append(f"{key}={value}")
    data = ("\n".join(new_lines) + "\n").encode("utf-8")
    _atomic_write_bytes(path, data, mode=0o600, prefix=".env.skydiving.")


def delete_env_key(path: Path, key: str) -> None:
    """Atomically delete one key from a local .env file if present."""
    _validate_env_key_name(key)
    if not path.is_file():
        return
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    new_lines = [ln for ln in lines if not _env_line_matches_key(ln, key)]
    if len(new_lines) == len(lines):
        return
    data = (("\n".join(new_lines) + "\n") if new_lines else "").encode("utf-8")
    _atomic_write_bytes(path, data, mode=0o600, prefix=".env.skydiving.")


def _q(val: str) -> str:
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def write_toml_config(path: Path, cfg: SkydivingConfig) -> None:
    """Persist SkydivingConfig to TOML using pure stdlib (no third-party tomli-w)."""
    hosts = ", ".join(_q(h) for h in cfg.server.target_hosts)
    lines = [
        "# Skydiving configuration (updated via local Control Panel)",
        "[server]",
        f"host = {_q(cfg.server.host)}",
        f"port = {cfg.server.port}",
        f"split_tls_port = {cfg.server.split_tls_port}",
        f"socks5_port = {cfg.server.socks5_port}",
        f"intercept_process = {_q(cfg.server.intercept_process)}",
        f"per_process_passthrough = {'true' if cfg.server.per_process_passthrough else 'false'}",
        f"target_hosts = [{hosts}]",
        f"request_timeout_seconds = {cfg.server.request_timeout_seconds}",
        f"json_logs = {'true' if cfg.server.json_logs else 'false'}",
        "",
        "[dual_model]",
        f"enabled = {'true' if cfg.dual_model.enabled else 'false'}",
        f"escalate_on_error = {'true' if cfg.dual_model.escalate_on_error else 'false'}",
        f"escalate_on_low_confidence = {cfg.dual_model.escalate_on_low_confidence}",
        f"max_secondary_retries = {cfg.dual_model.max_secondary_retries}",
        "",
        "[dual_model.primary]",
        f"provider = {_q(cfg.dual_model.primary.provider)}",
        f"model = {_q(cfg.dual_model.primary.model)}",
        f"max_output_tokens = {cfg.dual_model.primary.max_output_tokens}",
        f"timeout_seconds = {cfg.dual_model.primary.timeout_seconds}",
    ]
    if cfg.dual_model.primary.thinking_level:
        lines.append(f"thinking_level = {_q(cfg.dual_model.primary.thinking_level)}")
    if cfg.dual_model.primary.base_url_override:
        lines.append(f"base_url_override = {_q(cfg.dual_model.primary.base_url_override)}")
    if cfg.dual_model.primary.api_key_env_override:
        lines.append(f"api_key_env_override = {_q(cfg.dual_model.primary.api_key_env_override)}")
    lines += [
        "",
        "[dual_model.secondary]",
        f"provider = {_q(cfg.dual_model.secondary.provider)}",
        f"model = {_q(cfg.dual_model.secondary.model)}",
        f"max_output_tokens = {cfg.dual_model.secondary.max_output_tokens}",
        f"timeout_seconds = {cfg.dual_model.secondary.timeout_seconds}",
    ]
    if cfg.dual_model.secondary.thinking_level:
        lines.append(f"thinking_level = {_q(cfg.dual_model.secondary.thinking_level)}")
    if cfg.dual_model.secondary.base_url_override:
        lines.append(f"base_url_override = {_q(cfg.dual_model.secondary.base_url_override)}")
    if cfg.dual_model.secondary.api_key_env_override:
        lines.append(f"api_key_env_override = {_q(cfg.dual_model.secondary.api_key_env_override)}")
    lines += [
        "",
        "[routing]",
        f"state_dir = {_q(cfg.routing.state_dir)}",
        f"hosts_file = {_q(cfg.routing.hosts_file)}",
        f"pf_anchor = {_q(cfg.routing.pf_anchor)}",
        f"pf_anchor_file = {_q(cfg.routing.pf_anchor_file)}",
        f"ca_cert_path = {_q(cfg.routing.ca_cert_path)}",
        f"dry_run_default = {'true' if cfg.routing.dry_run_default else 'false'}",
        "",
        "[trace]",
        f"enabled = {'true' if cfg.trace.enabled else 'false'}",
        f"dir = {_q(cfg.trace.dir)}",
        f"max_sessions = {cfg.trace.max_sessions}",
        f"redact_secrets = {'true' if cfg.trace.redact_secrets else 'false'}",
        "",
        "[realtime]",
        f"voice_mode = {_q(cfg.realtime.voice_mode)}",
        f"upstream_url = {_q(cfg.realtime.upstream_url)}",
        f"api_key_env = {_q(cfg.realtime.api_key_env)}",
        f"model = {_q(cfg.realtime.model)}",
        f"preset = {_q(cfg.realtime.preset)}",
        f"transport = {_q(cfg.realtime.transport)}",
        f"key_source = {_q(cfg.realtime.key_source)}",
        f"host = {_q(cfg.realtime.host)}",
        f"dialect = {_q(cfg.realtime.dialect)}",
    ]
    for pname, p in cfg.providers.items():
        lines += [
            "",
            f"[providers.{pname}]",
            f"kind = {_q(p.kind)}",
            f"base_url = {_q(p.base_url)}",
            f"api_key_env = {_q(p.api_key_env)}",
            f"default_model = {_q(p.default_model)}",
            f"supports_thought_signatures = {'true' if p.supports_thought_signatures else 'false'}",
        ]
    _atomic_write_bytes(path, ("\n".join(lines) + "\n").encode("utf-8"), prefix=".skydiving.toml.")


def _key_status(env_vals: Mapping[str, str], env_name: str) -> tuple[bool, str, bool]:
    if not env_name:
        return True, "", False
    raw = env_vals.get(env_name, "").strip()
    if not raw:
        return False, "", False
    if is_placeholder_secret(raw):
        return False, "", True
    return True, mask_secret(raw), False


def build_ui_state(
    cfg: SkydivingConfig,
    *,
    env_path: Path,
    trace_stats: dict[str, Any],
    pool_stats: dict[str, int],
    route_status: dict[str, Any],
    env_override: Mapping[str, str] | None = None,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Build secret-free Control Panel state (returns masked hints, NEVER raw keys)."""
    env_vals = dict(env_override) if env_override is not None else {**read_env_file(env_path), **os.environ}
    primary = cfg.dual_model.primary
    secondary = cfg.dual_model.secondary
    key_name = slot_api_key_env(cfg, primary)
    key_set, key_hint, key_placeholder = _key_status(env_vals, key_name)

    sec_key_name = slot_api_key_env(cfg, secondary)
    sec_key_set, sec_key_hint, sec_key_placeholder = _key_status(env_vals, sec_key_name)

    parsed_rt = parse_realtime_url(cfg.realtime.upstream_url)
    eff_preset = cfg.realtime.preset if cfg.realtime.preset else (parsed_rt["preset"] or "custom")
    eff_host = "" if eff_preset == "custom" else (cfg.realtime.host or parsed_rt["host"])
    eff_model = cfg.realtime.model or parsed_rt["model"]
    eff_transport = cfg.realtime.transport or "auto"
    if eff_transport == "auto" and cfg.realtime.upstream_url:
        sc = urlparse(cfg.realtime.upstream_url).scheme.lower()
        eff_transport = "websocket" if sc in ("ws", "wss") else "webrtc"

    rt_env_name = cfg.realtime.api_key_env or "SKYDIVING_REALTIME_API_KEY"
    rt_set, rt_hint, rt_placeholder = _key_status(env_vals, rt_env_name)
    rt_eff_source, rt_eff_env, rt_eff_val = cfg.realtime.active_key_info(primary_key_env=key_name, env=env_vals)

    providers_list: list[dict[str, Any]] = []
    for n, p in cfg.providers.items():
        pset, phint, pph = _key_status(env_vals, p.api_key_env)
        providers_list.append({
            "name": n,
            "kind": p.kind,
            "base_url": p.base_url,
            "api_key_env": p.api_key_env,
            "api_key_set": pset,
            "api_key_hint": phint,
            "api_key_is_placeholder": pph,
            "default_model": p.default_model,
            "recommended_models": list(PROVIDER_MODEL_SUGGESTIONS.get(n, ())),
        })

    return {
        "provider": primary.provider,
        "base_url": slot_base_url(cfg, primary),
        "api_key_env": key_name,
        "api_key_set": key_set,
        "api_key_hint": key_hint,
        "api_key_is_placeholder": key_placeholder,
        "primary_model": primary.model,
        "primary_thinking_level": primary.thinking_level or "",
        "dual_model_enabled": cfg.dual_model.enabled,
        "secondary_provider": secondary.provider,
        "secondary_base_url": secondary.base_url_override,
        "secondary_model": secondary.model,
        "secondary_thinking_level": secondary.thinking_level or "",
        "secondary_api_key_env": sec_key_name,
        "secondary_api_key_set": sec_key_set,
        "secondary_api_key_hint": sec_key_hint,
        "secondary_api_key_is_placeholder": sec_key_placeholder,
        "voice_mode": cfg.realtime.voice_mode,
        "realtime_preset": eff_preset,
        "realtime_transport": eff_transport,
        "realtime_host": eff_host,
        "realtime_upstream_url": cfg.realtime.upstream_url,
        "realtime_model": eff_model,
        "realtime_parsed": parsed_rt,
        "realtime_key_source": cfg.realtime.key_source or "auto",
        "realtime_api_key_env": rt_env_name,
        "realtime_api_key_set": rt_set,
        "realtime_api_key_hint": rt_hint,
        "realtime_api_key_is_placeholder": rt_placeholder,
        "realtime_effective_key_source": rt_eff_source,
        "realtime_effective_key_env": rt_eff_env,
        "realtime_effective_key_set": bool(rt_eff_val),
        "realtime_effective_key_hint": mask_secret(rt_eff_val),
        "realtime_presets": list(REALTIME_PRESET_SPECS),
        "bridge_status": probe_bridge_capabilities(config_path, env=env_vals),
        "thinking_levels": list(ALL_THINKING_LEVELS),
        "providers": providers_list,
        "config_path": str(config_path) if config_path else "",
        "env_path": str(env_path),
        "ca_exists": _safe_path_is_file(cfg.routing.ca_cert_path),
        "trace": trace_stats,
        "connection_pool": pool_stats,
        "routing": route_status,
    }


def _copy_cfg_in_place(dst: SkydivingConfig, src: SkydivingConfig) -> None:
    dst.server = src.server
    dst.dual_model = src.dual_model
    dst.routing = src.routing
    dst.trace = src.trace
    dst.realtime = src.realtime
    dst.providers = src.providers


def apply_ui_config_update(
    cfg: SkydivingConfig,
    body: dict[str, Any],
    *,
    config_path: Path,
    env_path: Path,
) -> list[str]:
    """Validate on a copy, persist TOML + .env atomically, then commit to live cfg.

    Returns a list of non-fatal warning messages (e.g. skipped masked secret strings).
    """
    cand = copy.deepcopy(cfg)
    warnings: list[str] = []

    provider = str(body.get("provider", cand.dual_model.primary.provider)).strip()
    if provider not in cand.providers:
        raise ValueError(f"未知提供商: '{provider}'")
    cand.dual_model.primary.provider = provider

    if "primary_model" in body:
        m = str(body["primary_model"]).strip()
        if not m:
            raise ValueError("主模型 ID 不能为空")
        cand.dual_model.primary.model = m
    if "primary_thinking_level" in body:
        tl = str(body["primary_thinking_level"] or "").strip().lower()
        cand.dual_model.primary.thinking_level = tl or None
    if "base_url" in body:
        u = clean_url_input(str(body["base_url"] or ""))
        if u:
            cand.providers[provider].base_url = u
            cand.dual_model.primary.base_url_override = ""
    if "primary_api_key_env" in body:
        env_ov = str(body["primary_api_key_env"] or "").strip()
        if env_ov:
            _validate_env_key_name(env_ov)
            cand.dual_model.primary.api_key_env_override = "" if env_ov == cand.providers[provider].api_key_env else env_ov
        else:
            cand.dual_model.primary.api_key_env_override = ""

    if "dual_model_enabled" in body:
        cand.dual_model.enabled = bool(body["dual_model_enabled"])
    if "secondary_provider" in body:
        sp = str(body["secondary_provider"]).strip()
        if sp:
            if sp not in cand.providers:
                raise ValueError(f"未知副提供商: '{sp}'")
            cand.dual_model.secondary.provider = sp
    if "secondary_base_url" in body:
        cand.dual_model.secondary.base_url_override = clean_url_input(str(body["secondary_base_url"] or ""))
    if "secondary_model" in body:
        sm = str(body["secondary_model"]).strip()
        if sm:
            cand.dual_model.secondary.model = sm
    if "secondary_thinking_level" in body:
        stl = str(body["secondary_thinking_level"] or "").strip().lower()
        cand.dual_model.secondary.thinking_level = stl or None

    if "voice_mode" in body:
        vm = str(body["voice_mode"]).strip().lower()
        if vm not in ("off", "auto", "webrtc_upstream"):
            raise ValueError(f"无效语音模式: '{vm}'")
        cand.realtime.voice_mode = vm
    if "realtime_preset" in body:
        rp = str(body["realtime_preset"] or "").strip().lower()
        cand.realtime.preset = rp
        if rp == "custom":
            cand.realtime.host = ""
    if "realtime_transport" in body:
        rt = str(body["realtime_transport"] or "auto").strip().lower()
        if rt not in ("auto", "webrtc", "websocket", "http"):
            raise ValueError(f"无效语音传输协议: '{rt}'")
        cand.realtime.transport = rt
    if "realtime_host" in body and cand.realtime.preset != "custom":
        cand.realtime.host = clean_url_input(str(body["realtime_host"] or ""))
    if "realtime_model" in body:
        cand.realtime.model = clean_model_input(str(body["realtime_model"] or ""))
    if "realtime_key_source" in body:
        ks = str(body["realtime_key_source"] or "auto").strip().lower()
        if ks not in ("auto", "primary", "custom"):
            raise ValueError(f"无效语音密钥来源: '{ks}'")
        cand.realtime.key_source = ks
    if "realtime_upstream_url" in body:
        cand.realtime.upstream_url = clean_url_input(str(body["realtime_upstream_url"] or ""))
    elif "realtime_preset" in body and cand.realtime.preset != "custom":
        built = build_realtime_url(
            cand.realtime.preset,
            cand.realtime.host,
            cand.realtime.model,
            transport=cand.realtime.transport,
        )
        if built:
            cand.realtime.upstream_url = built
    if "realtime_api_key_env" in body:
        rke = str(body["realtime_api_key_env"]).strip()
        if rke:
            _validate_env_key_name(rke)
            cand.realtime.api_key_env = rke

    # Validate everything BEFORE writing to disk or mutating live cfg
    cand.validate()

    # Collect secret operations (never overwrite real keys with masked strings!)
    secret_ops: list[tuple[str, str, str]] = []  # ("set"|"del", env_name, val)

    def _plan_secret(field_key: str, clear_flag: str, env_name: str, label: str) -> None:
        if not env_name:
            return
        if body.get(clear_flag):
            secret_ops.append(("del", env_name, ""))
            return
        if field_key not in body:
            return
        raw_val = str(body.get(field_key) or "").strip()
        if not raw_val:
            return
        if is_masked_secret(raw_val):
            warnings.append(f"已忽略 {label} 的脱敏/占位符值，原有真实密钥保持不变。")
            return
        cleaned = clean_secret_input(raw_val)
        if is_masked_secret(cleaned):
            warnings.append(f"已忽略 {label} 的脱敏/占位符值，原有真实密钥保持不变。")
            return
        if cleaned != raw_val and raw_val.lower().startswith("bearer "):
            warnings.append(f"已自动去除 {label} 前缀 'Bearer '。")
        secret_ops.append(("set", env_name, cleaned))

    primary_key_env = slot_api_key_env(cand, cand.dual_model.primary)
    secondary_key_env = slot_api_key_env(cand, cand.dual_model.secondary)
    rt_key_env = cand.realtime.api_key_env or "SKYDIVING_REALTIME_API_KEY"

    _plan_secret("api_key", "clear_api_key", primary_key_env, f"主服务商密钥 ({primary_key_env})")
    _plan_secret("secondary_api_key", "clear_secondary_api_key", secondary_key_env, f"副服务商密钥 ({secondary_key_env})")
    _plan_secret("realtime_api_key", "clear_realtime_api_key", rt_key_env, f"独立语音密钥 ({rt_key_env})")

    # Persist config + .env first; only mutate live cfg/os.environ after writes succeed
    write_toml_config(config_path, cand)
    for op, env_name, val in secret_ops:
        if op == "set":
            write_env_key(env_path, env_name, val)
            os.environ[env_name] = val
        else:
            delete_env_key(env_path, env_name)
            os.environ.pop(env_name, None)

    _copy_cfg_in_place(cfg, cand)
    return warnings


UI_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Skydiving 控制面板</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%232563eb'/%3E%3Cpath d='M16 6L6 12l10 5 10-5-10-6zm-10 13l10 5 10-5' fill='none' stroke='%23fff' stroke-width='2.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<style>
  :root {
    --bg: #f4f6fa;
    --surface: #ffffff;
    --surface-2: #f8fafc;
    --surface-hover: #f1f5f9;
    --border: #e2e8f0;
    --border-strong: #cbd5e1;
    --text: #0f172a;
    --muted: #64748b;
    --primary: #2563eb;
    --primary-hover: #1d4ed8;
    --primary-fg: #ffffff;
    --primary-soft: #eff6ff;
    --active-border: #2563eb;
    --ok: #047857;
    --ok-bg: #ecfdf5;
    --ok-border: #a7f3d0;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --warn-border: #fde68a;
    --danger: #b91c1c;
    --danger-bg: #fef2f2;
    --danger-border: #fecaca;
    --info: #0369a1;
    --info-bg: #f0f9ff;
    --info-border: #bae6fd;
    --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
    --shadow-md: 0 10px 28px rgba(15, 23, 42, 0.12);
    --radius: 12px;
    --radius-sm: 8px;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0b1120;
      --surface: #111827;
      --surface-2: #172033;
      --surface-hover: #1e293b;
      --border: #243044;
      --border-strong: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --primary: #3b82f6;
      --primary-hover: #2563eb;
      --primary-fg: #ffffff;
      --primary-soft: rgba(59, 130, 246, 0.14);
      --active-border: #60a5fa;
      --ok: #34d399;
      --ok-bg: rgba(16, 185, 129, 0.12);
      --ok-border: rgba(16, 185, 129, 0.35);
      --warn: #fbbf24;
      --warn-bg: rgba(245, 158, 11, 0.12);
      --warn-border: rgba(245, 158, 11, 0.35);
      --danger: #f87171;
      --danger-bg: rgba(239, 68, 68, 0.12);
      --danger-border: rgba(239, 68, 68, 0.35);
      --info: #38bdf8;
      --info-bg: rgba(14, 165, 233, 0.12);
      --info-border: rgba(14, 165, 233, 0.32);
      --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.3);
      --shadow-md: 0 14px 36px rgba(0, 0, 0, 0.45);
    }
  }
  * { box-sizing: border-box; }
  [hidden] { display: none !important; }
  html { scrollbar-gutter: stable; }
  body {
    margin: 0;
    min-height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", system-ui, sans-serif;
    font-size: 14px;
    line-height: 1.5;
    -webkit-font-smoothing: antialiased;
  }
  .shell {
    max-width: 900px;
    margin: 0 auto;
    padding: 24px 16px 48px;
    display: grid;
    gap: 16px;
  }

  /* Header */
  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .logo {
    width: 38px;
    height: 38px;
    border-radius: 10px;
    background: linear-gradient(135deg, #2563eb 0%, #0ea5e9 100%);
    color: #fff;
    display: grid;
    place-items: center;
    flex-shrink: 0;
    box-shadow: 0 4px 14px rgba(37, 99, 235, 0.28);
  }
  .brand h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 700;
    letter-spacing: -0.01em;
    line-height: 1.25;
  }
  .brand p {
    margin: 2px 0 0;
    font-size: 12px;
    color: var(--muted);
  }
  .status-cluster {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--muted);
    white-space: nowrap;
  }
  .pill .dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: currentColor;
  }
  .pill.ok { color: var(--ok); background: var(--ok-bg); border-color: var(--ok-border); }
  .pill.warn { color: var(--warn); background: var(--warn-bg); border-color: var(--warn-border); }
  .pill.danger { color: var(--danger); background: var(--danger-bg); border-color: var(--danger-border); }
  .pill.info { color: var(--info); background: var(--info-bg); border-color: var(--info-border); }

  /* Tabs */
  .tabs {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 6px;
    padding: 5px;
    border-radius: var(--radius);
    background: var(--surface);
    border: 1px solid var(--border);
    box-shadow: var(--shadow-sm);
  }
  .tab-btn {
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    font-family: inherit;
    font-size: 14px;
    font-weight: 600;
    padding: 9px 12px;
    border-radius: var(--radius-sm);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 7px;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
    white-space: nowrap;
  }
  .tab-btn:hover { color: var(--text); background: var(--surface-hover); }
  .tab-btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
  .tab-btn[aria-selected="true"] {
    background: var(--primary-soft);
    color: var(--primary);
    border-color: color-mix(in srgb, var(--primary) 30%, transparent);
  }
  .tab-panel[hidden] { display: none !important; }
  .tab-panel { display: grid; gap: 14px; }

  /* Cards & Layout */
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px;
    box-shadow: var(--shadow-sm);
    display: grid;
    gap: 16px;
  }
  .card-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-bottom: 12px;
    border-bottom: 1px solid var(--border);
  }
  .card-head h2 { margin: 0; font-size: 15px; font-weight: 700; }
  .card-head p { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
  .grid-2 {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    gap: 14px;
  }
  .field {
    display: grid;
    gap: 6px;
    min-width: 0;
  }
  .field-label {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 2px 8px;
    font-size: 13px;
    font-weight: 600;
    color: var(--text);
  }
  .field-sub {
    font-size: 12px;
    font-weight: 400;
    color: var(--muted);
  }
  input[type="text"], input[type="password"], input[type="url"], select {
    width: 100%;
    height: 38px;
    padding: 0 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    color: var(--text);
    font-family: inherit;
    font-size: 13.5px;
    transition: border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease;
  }
  input.mono { font-family: var(--mono); font-size: 12.5px; }
  input:hover, select:hover { border-color: var(--muted); }
  input:focus, select:focus {
    outline: none;
    border-color: var(--primary);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--primary) 18%, transparent);
    background: var(--surface);
  }
  input[readonly] {
    color: var(--muted);
    background: var(--surface-2);
    border-style: dashed;
  }
  .input-row {
    display: flex;
    gap: 8px;
    align-items: stretch;
    min-width: 0;
  }
  .input-row > :first-child { flex: 1; min-width: 0; }
  .hint-line {
    font-size: 12px;
    color: var(--muted);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    word-break: break-all;
  }
  .hint-line code {
    font-family: var(--mono);
    font-size: 11.5px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    padding: 1px 6px;
    border-radius: 5px;
    color: var(--text);
  }
  .hint-line.ok { color: var(--ok); }
  .hint-line.warn { color: var(--warn); }
  .hint-line.danger { color: var(--danger); }

  /* Buttons */
  .btn {
    height: 38px;
    padding: 0 14px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-strong);
    background: var(--surface);
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    white-space: nowrap;
    flex-shrink: 0;
    transition: background-color 0.15s ease, border-color 0.15s ease, transform 0.05s ease;
  }
  .btn:hover:not(:disabled) { background: var(--surface-hover); border-color: var(--muted); }
  .btn:active:not(:disabled) { transform: translateY(1px); }
  .btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  .btn.primary {
    background: var(--primary);
    color: var(--primary-fg);
    border-color: var(--primary);
  }
  .btn.primary:hover:not(:disabled) { background: var(--primary-hover); border-color: var(--primary-hover); }
  .btn.danger { color: var(--danger); border-color: var(--danger-border); background: var(--danger-bg); }
  .btn.danger:hover:not(:disabled) { border-color: var(--danger); }
  .btn.sm { height: 28px; padding: 0 10px; font-size: 12px; }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 10px;
    padding-top: 6px;
    border-top: 1px solid var(--border);
  }
  .actions .spacer { flex: 1; }

  /* Searchable Combobox */
  .combo { position: relative; min-width: 0; }
  .combo-list {
    position: absolute;
    left: 0;
    right: 0;
    top: calc(100% + 4px);
    z-index: 40;
    background: var(--surface);
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    box-shadow: var(--shadow-md);
    max-height: 250px;
    overflow-y: auto;
    padding: 4px;
    display: none;
  }
  .combo-list.open { display: block; }
  .combo-meta {
    padding: 5px 8px;
    font-size: 11.5px;
    color: var(--muted);
    border-bottom: 1px solid var(--border);
    margin-bottom: 3px;
  }
  .combo-opt {
    padding: 7px 9px;
    border-radius: 6px;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 13px;
  }
  .combo-opt:hover, .combo-opt.active { background: var(--primary-soft); color: var(--primary); }
  .combo-opt .mid { font-family: var(--mono); font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .combo-opt .tag {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--muted);
    flex-shrink: 0;
  }
  .combo-opt .tag.voice { color: var(--info); background: var(--info-bg); border-color: var(--info-border); }
  .combo-empty { padding: 10px; font-size: 12px; color: var(--muted); text-align: center; }

  /* Segmented Control */
  .seg {
    display: inline-grid;
    grid-auto-flow: column;
    grid-auto-columns: 1fr;
    gap: 4px;
    padding: 3px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    width: 100%;
  }
  .seg button {
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    font-family: inherit;
    font-size: 12.5px;
    font-weight: 600;
    padding: 6px 10px;
    border-radius: 6px;
    cursor: pointer;
    transition: background-color 0.15s ease, color 0.15s ease, border-color 0.15s ease;
    white-space: nowrap;
  }
  .seg button:hover { color: var(--text); }
  .seg button[aria-pressed="true"] {
    background: var(--surface);
    color: var(--primary);
    border-color: color-mix(in srgb, var(--primary) 35%, transparent);
    box-shadow: var(--shadow-sm);
  }

  /* Stepper */
  .steps {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }
  .step {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 10px 12px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-size: 12.5px;
  }
  .step-num {
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: var(--primary-soft);
    color: var(--primary);
    font-weight: 700;
    font-size: 12px;
    display: grid;
    place-items: center;
    flex-shrink: 0;
  }
  .step b { display: block; font-size: 12.5px; color: var(--text); }
  .step span { font-size: 11.5px; color: var(--muted); }

  /* Preset Cards */
  .preset-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }
  .preset-card {
    text-align: left;
    padding: 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    font-family: inherit;
    cursor: pointer;
    display: grid;
    gap: 3px;
    transition: border-color 0.15s ease, background-color 0.15s ease, box-shadow 0.15s ease;
  }
  .preset-card:hover { border-color: var(--border-strong); background: var(--surface-hover); }
  .preset-card:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
  .preset-card[aria-pressed="true"] {
    background: var(--primary-soft);
    border-color: var(--active-border);
    box-shadow: 0 0 0 1px var(--active-border);
  }
  .preset-card b { font-size: 13px; }
  .preset-card span { font-size: 11.5px; color: var(--muted); line-height: 1.35; }

  /* Radio Choice Cards (Key Source) */
  .choice-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }
  .choice-card {
    text-align: left;
    padding: 11px 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text);
    font-family: inherit;
    cursor: pointer;
    display: grid;
    gap: 2px;
    transition: border-color 0.15s ease, background-color 0.15s ease;
  }
  .choice-card:hover { border-color: var(--border-strong); }
  .choice-card[aria-pressed="true"] {
    background: var(--primary-soft);
    border-color: var(--active-border);
  }
  .choice-card b { font-size: 13px; }
  .choice-card span { font-size: 11.5px; color: var(--muted); }

  /* Notice / Steps Box */
  .callout {
    padding: 12px 14px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--info-border);
    background: var(--info-bg);
    font-size: 12.5px;
    color: var(--text);
    display: grid;
    gap: 6px;
  }
  .callout.warn { border-color: var(--warn-border); background: var(--warn-bg); }
  .callout b { color: var(--info); font-size: 12.5px; }
  .callout.warn b { color: var(--warn); }
  .callout ol { margin: 0; padding-left: 18px; display: grid; gap: 3px; }

  /* Test Result Card */
  .result-box {
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    padding: 14px;
    display: grid;
    gap: 8px;
    font-size: 13px;
  }
  .result-box[hidden] { display: none !important; }
  .result-box.ok { border-color: var(--ok-border); background: var(--ok-bg); }
  .result-box.warn { border-color: var(--warn-border); background: var(--warn-bg); }
  .result-box.danger { border-color: var(--danger-border); background: var(--danger-bg); }
  .result-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-weight: 700;
  }
  .result-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 14px;
    font-size: 12px;
    color: var(--muted);
    word-break: break-all;
  }
  .result-hint {
    font-size: 12.5px;
    color: var(--text);
    padding-top: 4px;
    border-top: 1px dashed var(--border-strong);
  }
  .result-box details summary {
    cursor: pointer;
    font-size: 12px;
    color: var(--muted);
  }
  pre {
    margin: 0;
    padding: 12px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    font-family: var(--mono);
    font-size: 12px;
    overflow: auto;
    max-height: 280px;
    white-space: pre-wrap;
    word-break: break-word;
  }

  /* Toggle box */
  .toggle-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 14px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    cursor: pointer;
  }
  .toggle-row input { width: 17px; height: 17px; accent-color: var(--primary); cursor: pointer; }
  .toggle-row b { font-size: 13.5px; display: block; }
  .toggle-row span { font-size: 12px; color: var(--muted); }
  .sub-panel {
    padding: 14px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    display: grid;
    gap: 12px;
  }
  .sub-panel[hidden] { display: none !important; }

  /* Stats */
  .stats-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
  }
  .stat {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 12px;
    min-width: 0;
  }
  .stat span { font-size: 11.5px; color: var(--muted); display: block; }
  .stat b { font-size: 14px; display: block; margin-top: 3px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  /* E2E Check List */
  .e2e-list {
    display: grid;
    gap: 8px;
  }
  .e2e-row {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    gap: 8px 12px;
    align-items: start;
    padding: 11px 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
  }
  .e2e-row.pass { border-color: var(--ok-border); background: var(--ok-bg); }
  .e2e-row.warn { border-color: var(--warn-border); background: var(--warn-bg); }
  .e2e-row.fail { border-color: var(--danger-border); background: var(--danger-bg); }
  .e2e-body { min-width: 0; display: grid; gap: 3px; }
  .e2e-title { font-size: 13px; font-weight: 700; color: var(--text); }
  .e2e-summary { font-size: 12.5px; color: var(--text); }
  .e2e-detail { font-size: 11.5px; color: var(--muted); font-family: var(--mono); word-break: break-all; }
  .e2e-hint { font-size: 12px; color: var(--text); padding-top: 3px; border-top: 1px dashed var(--border-strong); }

  /* Toast */
  .toast {
    position: fixed;
    left: 50%;
    bottom: 20px;
    transform: translateX(-50%) translateY(16px);
    opacity: 0;
    pointer-events: none;
    padding: 9px 16px;
    border-radius: 999px;
    background: #0f172a;
    color: #f8fafc;
    font-size: 13px;
    font-weight: 600;
    box-shadow: var(--shadow-md);
    transition: opacity 0.18s ease, transform 0.18s ease;
    z-index: 60;
    max-width: calc(100vw - 32px);
    text-align: center;
  }
  .toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }

  /* Provider Preset Grid (Tab 1) */
  .provider-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
  }
  .provider-tile {
    text-align: left;
    padding: 11px 12px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    transition: border-color 180ms cubic-bezier(0.2, 0, 0, 1), background-color 180ms cubic-bezier(0.2, 0, 0, 1), box-shadow 180ms cubic-bezier(0.2, 0, 0, 1), transform 120ms ease;
  }
  .provider-tile:hover { border-color: var(--border-strong); background: var(--surface-hover); }
  .provider-tile:active { transform: translateY(1px); }
  .provider-tile:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
  .provider-tile[aria-pressed="true"] {
    background: var(--primary-soft);
    border-color: var(--active-border);
    color: var(--primary);
    box-shadow: 0 0 0 1px var(--active-border);
  }
  .tile-badge {
    font-size: 10.5px;
    font-weight: 600;
    padding: 2px 6px;
    border-radius: 5px;
    line-height: 1.2;
    flex-shrink: 0;
  }
  .tile-badge.rec { background: color-mix(in srgb, var(--primary) 14%, transparent); color: var(--primary); }
  .tile-badge.local { background: var(--ok-bg); color: var(--ok); border: 1px solid var(--ok-border); }

  /* Compact Base URL Disclosure */
  .url-disclosure-btn {
    align-self: flex-start;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 2px 0;
    border: none;
    background: transparent;
    color: var(--muted);
    font-family: inherit;
    font-size: 12px;
    cursor: pointer;
    transition: color 160ms ease;
  }
  .url-disclosure-btn:hover { color: var(--primary); }
  .url-disclosure-btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; border-radius: 4px; }
  .url-disclosure-btn .chev {
    display: inline-block;
    font-size: 12px;
    transition: transform 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .url-disclosure-btn[aria-expanded="true"] .chev { transform: rotate(180deg); }

  .collapsible-box {
    display: grid;
    gap: 6px;
    padding: 12px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
    border: 1px solid var(--border);
    animation: panelReveal 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .collapsible-box[hidden] { display: none !important; }

  /* Model Suggestion Chips */
  .model-chips-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    margin-top: 2px;
  }
  .model-chips {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .model-chip {
    padding: 4px 10px;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--muted);
    font-family: var(--mono);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    transition: background-color 160ms ease, border-color 160ms ease, color 160ms ease, transform 120ms ease;
  }
  .model-chip:hover { background: var(--surface-hover); border-color: var(--border-strong); color: var(--text); }
  .model-chip:active { transform: translateY(1px); }
  .model-chip:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
  .model-chip.active {
    background: var(--primary-soft);
    border-color: var(--active-border);
    color: var(--primary);
    font-weight: 600;
  }
  .fetch-hint {
    font-size: 11.5px;
    color: var(--muted);
  }

  /* Voice Off Summary & Collapsible Container */
  .voice-fields {
    display: grid;
    gap: 16px;
    animation: panelReveal 200ms cubic-bezier(0.2, 0, 0, 1);
  }
  .voice-fields[hidden] { display: none !important; }
  .voice-off-summary {
    padding: 14px 16px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--info-border);
    background: var(--info-bg);
    display: grid;
    gap: 4px;
    animation: panelReveal 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .voice-off-summary[hidden] { display: none !important; }
  .voice-off-summary b { font-size: 13.5px; color: var(--info); }
  .voice-off-summary p { margin: 0; font-size: 12.5px; color: var(--text); line-height: 1.5; }

  /* Technical Details Drawer */
  .tech-drawer {
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    padding: 10px 12px;
    font-size: 12px;
  }
  .tech-drawer summary {
    cursor: pointer;
    font-weight: 600;
    color: var(--muted);
    list-style: none;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    transition: color 160ms ease;
  }
  .tech-drawer summary::-webkit-details-marker { display: none; }
  .tech-drawer summary::after {
    content: "⌄";
    font-size: 12px;
    transition: transform 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .tech-drawer[open] summary::after { transform: rotate(180deg); }
  .tech-drawer summary:hover { color: var(--text); }
  .tech-drawer-body {
    margin-top: 8px;
    padding-top: 8px;
    border-top: 1px dashed var(--border-strong);
    color: var(--muted);
    font-family: var(--mono);
    font-size: 11.5px;
    line-height: 1.55;
    word-break: break-word;
    animation: panelReveal 180ms cubic-bezier(0.2, 0, 0, 1);
  }

  /* Tab dirty indicator badge */
  .tab-dirty-badge {
    display: inline-flex;
    align-items: center;
    padding: 1px 6px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
    line-height: 1.3;
    color: var(--warn);
    background: var(--warn-bg);
    border: 1px solid var(--warn-border);
    animation: badgePop 160ms cubic-bezier(0.2, 0, 0, 1);
  }
  .tab-dirty-badge[hidden] { display: none !important; }

  /* Button loading state & solid danger button */
  .btn.danger-solid {
    background: var(--danger);
    color: #ffffff;
    border-color: var(--danger);
  }
  .btn.danger-solid:hover:not(:disabled) {
    filter: brightness(0.92);
    background: var(--danger);
    border-color: var(--danger);
  }
  .btn.ghost-discard {
    color: var(--muted);
    background: var(--surface-2);
    border-color: var(--border);
  }
  .btn.ghost-discard:hover:not(:disabled) {
    color: var(--text);
    background: var(--surface-hover);
    border-color: var(--border-strong);
  }
  .btn.is-loading::before {
    content: "";
    width: 12px;
    height: 12px;
    border-radius: 50%;
    border: 2px solid currentColor;
    border-top-color: transparent;
    display: inline-block;
    animation: btnSpin 0.65s linear infinite;
    flex-shrink: 0;
  }

  /* Confirmation Modal */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 80;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 16px;
    background: rgba(15, 23, 42, 0.45);
    backdrop-filter: blur(2px);
    animation: modalBackdropIn 150ms ease-out;
  }
  .modal-backdrop[hidden] { display: none !important; }
  .modal-card {
    width: 100%;
    max-width: 440px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 22px 24px;
    box-shadow: var(--shadow-md);
    display: grid;
    gap: 12px;
    animation: modalCardIn 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .modal-card h3 {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--text);
    line-height: 1.35;
  }
  .modal-card p {
    margin: 0;
    font-size: 13.5px;
    color: var(--muted);
    line-height: 1.6;
  }
  .modal-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 8px;
  }

  /* Unified Ops tab status strip & banners */
  .ops-status-strip {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 10px;
  }
  .ops-banner {
    padding: 12px 14px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    display: grid;
    gap: 3px;
    font-size: 13px;
    animation: panelReveal 180ms cubic-bezier(0.2, 0, 0, 1);
  }
  .ops-banner[hidden] { display: none !important; }
  .ops-banner.ok { border-color: var(--ok-border); background: var(--ok-bg); color: var(--ok); }
  .ops-banner.warn { border-color: var(--warn-border); background: var(--warn-bg); color: var(--warn); }
  .ops-banner.danger { border-color: var(--danger-border); background: var(--danger-bg); color: var(--danger); }
  .ops-banner.info { border-color: var(--info-border); background: var(--info-bg); color: var(--info); }
  .ops-banner b { font-size: 13.5px; }
  .ops-banner span { font-size: 12.5px; color: var(--text); }
  .ops-tech-meta {
    display: grid;
    gap: 8px;
    margin-bottom: 10px;
    font-family: inherit;
    color: var(--text);
  }
  .ops-tech-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 12px;
    color: var(--muted);
  }
  .ops-tech-row b { color: var(--text); font-family: var(--mono); }

  @keyframes panelReveal {
    from { opacity: 0; transform: translateY(-4px); }
    to { opacity: 1; transform: translateY(0); }
  }
  @keyframes badgePop {
    from { opacity: 0; transform: scale(0.85); }
    to { opacity: 1; transform: scale(1); }
  }
  @keyframes modalBackdropIn {
    from { opacity: 0; }
    to { opacity: 1; }
  }
  @keyframes modalCardIn {
    from { opacity: 0; transform: translateY(6px) scale(0.97); }
    to { opacity: 1; transform: translateY(0) scale(1); }
  }
  @keyframes btnSpin {
    to { transform: rotate(360deg); }
  }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
      scroll-behavior: auto !important;
    }
  }

  @media (max-width: 720px) {
    .grid-2, .choice-grid, .steps, .ops-status-strip { grid-template-columns: 1fr; }
    .provider-grid { grid-template-columns: 1fr 1fr; }
    .preset-grid { grid-template-columns: 1fr 1fr; }
    .stats-grid { grid-template-columns: 1fr 1fr; }
  }
  @media (max-width: 480px) {
    .shell { padding: 14px 10px 36px; gap: 12px; }
    .card { padding: 14px; gap: 12px; }
    .preset-grid { grid-template-columns: 1fr; }
    .tab-btn { font-size: 13px; padding: 8px 6px; }
    .input-row { flex-direction: column; }
    .input-row > :first-child { flex: none; width: 100%; }
    .input-row .btn { width: 100%; }
    .seg { grid-auto-flow: row; grid-auto-columns: auto; }
    .seg button { white-space: normal; text-align: left; }
    .pill { white-space: normal; }
    .e2e-row { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand">
      <div class="logo" aria-hidden="true">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 2L4 9l8 4 8-4-8-7z"></path>
          <path d="M4 15l8 4 8-4"></path>
        </svg>
      </div>
      <div>
        <h1>Skydiving 控制面板</h1>
        <p>本地模型桥接 · 密钥安全存储 · 实时语音配置</p>
      </div>
    </div>
    <div class="status-cluster">
      <span class="pill" id="textStatusPill"><span class="dot"></span><span>文本：待读取</span></span>
      <span class="pill" id="voiceStatusPill"><span class="dot"></span><span>语音：待读取</span></span>
    </div>
  </header>

  <nav class="tabs" role="tablist" aria-label="功能导航">
    <button class="tab-btn" role="tab" id="tab-text" aria-controls="panel-text" aria-selected="true" type="button">
      <span>文本模型</span>
      <span class="tab-dirty-badge" id="dirtyBadgeText" hidden>未保存</span>
    </button>
    <button class="tab-btn" role="tab" id="tab-voice" aria-controls="panel-voice" aria-selected="false" type="button">
      <span>语音模型</span>
      <span class="tab-dirty-badge" id="dirtyBadgeVoice" hidden>未保存</span>
    </button>
    <button class="tab-btn" role="tab" id="tab-ops" aria-controls="panel-ops" aria-selected="false" type="button">
      <span>状态与运维</span>
    </button>
  </nav>

  <!-- TAB 1: TEXT MODELS -->
  <section class="tab-panel" id="panel-text" role="tabpanel" aria-labelledby="tab-text">
    <div class="card">
      <div class="card-head">
        <div>
          <h2>主文本模型接入</h2>
          <p>支持任意 OpenAI 兼容网关、Anthropic、Gemini 与本地 Ollama，保存后立即热生效。</p>
        </div>
        <span class="pill info" id="providerKindPill">OpenAI 兼容</span>
      </div>

      <div class="field">
        <label class="field-label" for="provider">服务商</label>
        <select id="provider" hidden></select>
        <div class="provider-grid" id="providerPresetGrid" role="group" aria-label="选择服务商"></div>
        <button class="url-disclosure-btn" id="toggleBaseUrlBtn" type="button" aria-expanded="false" aria-controls="baseUrlWrap">
          <span id="baseUrlToggleLabel">自定义接口地址</span>
          <span class="chev" aria-hidden="true">⌄</span>
        </button>
        <div class="collapsible-box" id="baseUrlWrap" hidden>
          <label class="field-label" for="baseUrl">
            <span>API Base URL</span>
            <span class="field-sub">支持自动补全版本路径</span>
          </label>
          <input id="baseUrl" class="mono" type="url" placeholder="https://api.openai.com/v1">
          <div class="hint-line">
            <span id="baseUrlPreview">实际请求：-</span>
          </div>
        </div>
      </div>

      <div class="field" id="apiKeyField">
        <label class="field-label" for="apiKey">
          <span>API Key</span>
          <span class="field-sub">仅写入本地 .env（0600），绝不回显明文</span>
        </label>
        <div class="input-row" id="apiKeyRow">
          <input id="apiKey" type="password" autocomplete="new-password" placeholder="粘贴 API Key 后即可拉取或保存">
          <button class="btn" id="toggleKeyBtn" type="button">显示</button>
          <button class="btn danger" id="clearKeyBtn" type="button">清除</button>
        </div>
        <div class="hint-line" id="keyHint">未检测到密钥</div>
      </div>

      <div class="field">
        <label class="field-label" for="primaryModel">
          <span>具体主模型</span>
          <span class="field-sub" id="primaryModelsCount">可搜索拉取结果，或手填任意模型 ID</span>
        </label>
        <div class="input-row">
          <div class="combo" id="primaryCombo">
            <input id="primaryModel" class="mono" type="text" autocomplete="off" placeholder="点击选择或输入模型 ID" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="primaryModelList">
            <div class="combo-list" id="primaryModelList" role="listbox"></div>
          </div>
          <button class="btn" id="fetchPrimaryBtn" type="button">拉取模型</button>
        </div>
        <div class="model-chips-bar">
          <div class="model-chips" id="primaryModelChips" aria-label="推荐模型"></div>
          <span class="fetch-hint" id="fetchPrimaryHint"></span>
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="primaryThinking">
          <span>思考档位</span>
          <span class="field-sub">可选</span>
        </label>
        <select id="primaryThinking">
          <option value="">自动（不指定）</option>
          <option value="none">关闭思考 (none)</option>
          <option value="minimal">minimal</option>
          <option value="low">low</option>
          <option value="medium">medium</option>
          <option value="high">high</option>
          <option value="xhigh">xhigh</option>
        </select>
      </div>

      <label class="toggle-row" for="dualEnabled">
        <div>
          <b>启用双模型分工（主模型 + 副模型）</b>
          <span>常规动作走副模型加速，复杂规划或出错自动升级到主模型。</span>
        </div>
        <input type="checkbox" id="dualEnabled">
      </label>

      <div class="sub-panel" id="secondaryWrap" hidden>
        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="secondaryProvider">副服务商</label>
            <select id="secondaryProvider"></select>
          </div>
          <div class="field">
            <label class="field-label" for="secondaryThinking">副模型思考档位</label>
            <select id="secondaryThinking">
              <option value="">自动（不指定）</option>
              <option value="none">关闭思考 (none)</option>
              <option value="minimal">minimal</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="xhigh">xhigh</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label class="field-label" for="secondaryBaseUrl">
            <span>副服务商 Base URL</span>
            <span class="field-sub">留空使用该服务商默认地址</span>
          </label>
          <input id="secondaryBaseUrl" class="mono" type="url" placeholder="留空复用上方副服务商默认地址">
        </div>
        <div class="field">
          <label class="field-label" for="secondaryModel">
            <span>具体副模型</span>
            <span class="field-sub" id="secondaryModelsCount">支持在线拉取或手填</span>
          </label>
          <div class="input-row">
            <div class="combo" id="secondaryCombo">
              <input id="secondaryModel" class="mono" type="text" autocomplete="off" placeholder="输入或选择副模型 ID" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="secondaryModelList">
              <div class="combo-list" id="secondaryModelList" role="listbox"></div>
            </div>
            <button class="btn" id="fetchSecondaryBtn" type="button">拉取副模型</button>
          </div>
        </div>
        <div class="field" id="secondaryApiKeyWrap">
          <label class="field-label" for="secondaryApiKey">
            <span>副服务商密钥（可选）</span>
            <span class="field-sub" id="secondaryKeyHint">同服务商会自动复用密钥</span>
          </label>
          <input id="secondaryApiKey" type="password" autocomplete="new-password" placeholder="留空保持不变">
        </div>
      </div>

      <div class="actions">
        <button class="btn primary" id="saveBtn" type="button">保存并热生效</button>
        <button class="btn" id="testTextBtn" type="button">测试文本模型</button>
        <button class="btn ghost-discard" id="discardTextBtn" type="button" hidden>放弃修改</button>
        <span class="spacer"></span>
        <span class="field-sub">与「语音连通测试」相互独立</span>
      </div>

      <div class="result-box" id="textResult" hidden></div>
    </div>
  </section>

  <!-- TAB 2: VOICE MODELS -->
  <section class="tab-panel" id="panel-voice" role="tabpanel" aria-labelledby="tab-voice" hidden>
    <div class="card">
      <div class="card-head">
        <div>
          <h2>实时语音模型（可选）</h2>
          <p>纯文本模式下无需配置语音服务；如需实时语音对话，再切换模式并选择语音服务。</p>
        </div>
        <span class="pill" id="voiceProtoPill">仅文本模式</span>
      </div>

      <div class="field">
        <span class="field-label">语音模式</span>
        <div class="seg" role="group" aria-label="语音模式">
          <button type="button" data-voice-mode="auto" aria-pressed="false">自动 (auto)</button>
          <button type="button" data-voice-mode="webrtc_upstream" aria-pressed="false">强制直连 (WebRTC)</button>
          <button type="button" data-voice-mode="off" aria-pressed="true">关闭（仅文本）</button>
        </div>
      </div>

      <div class="voice-off-summary" id="voiceOffSummary" hidden>
        <b>当前为纯文本模式（推荐默认）</b>
        <p>Skydiving 将直接使用你在「文本模型」页配置的主模型和屏幕画面完成任务，无需填写语音服务商、语音端点或独立语音密钥。点击下方「保存语音设置」即可生效。</p>
      </div>

      <div class="voice-fields" id="voiceConfigFields">
        <div class="steps" aria-label="语音配置步骤">
          <div class="step"><span class="step-num">1</span><div><b>选语音服务</b><span>官方、兼容中转或自定义</span></div></div>
          <div class="step"><span class="step-num">2</span><div><b>选模型与密钥</b><span>可复用主密钥或独立填写</span></div></div>
          <div class="step"><span class="step-num">3</span><div><b>测语音连接</b><span>精准区分鉴权与端点问题</span></div></div>
        </div>

        <div class="field">
          <span class="field-label">选择语音服务预设</span>
          <div class="preset-grid" id="voicePresetGrid"></div>
        </div>

        <div class="callout" id="voiceGuideBox">
          <b id="voiceGuideTitle">配置步骤</b>
          <ol id="voiceGuideSteps"></ol>
          <div id="voiceCompatNote" class="field-sub"></div>
        </div>

        <div class="grid-2" id="voiceHostRow">
          <div class="field">
            <label class="field-label" for="voiceHost" id="voiceHostLabel">业务空间 / Host</label>
            <input id="voiceHost" class="mono" type="text" placeholder="api.openai.com">
          </div>
          <div class="field" id="voiceTransportField">
            <span class="field-label">传输协议</span>
            <div class="seg" id="voiceTransportSeg" role="group" aria-label="语音传输协议"></div>
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="voiceModel">
            <span>具体语音模型</span>
            <span class="field-sub" id="voiceModelsCount">可从预设/在线列表选择，或手填任意 ID</span>
          </label>
          <div class="input-row">
            <div class="combo" id="voiceCombo">
              <input id="voiceModel" class="mono" type="text" autocomplete="off" placeholder="选择或输入语音模型 ID" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="voiceModelList">
              <div class="combo-list" id="voiceModelList" role="listbox"></div>
            </div>
            <button class="btn" id="fetchVoiceBtn" type="button">拉取语音模型</button>
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="voiceUrl">
            <span>实时语音端点 URL</span>
            <span class="field-sub" id="voiceUrlModeHint">根据上方预设自动生成</span>
          </label>
          <div class="input-row">
            <input id="voiceUrl" class="mono" type="text" placeholder="https://api.openai.com/v1/realtime?model=gpt-realtime">
            <button class="btn" id="copyVoiceUrlBtn" type="button">复制地址</button>
          </div>
          <div class="hint-line" id="voiceUrlNote"></div>
        </div>

        <div class="field">
          <span class="field-label">语音密钥来源</span>
          <div class="choice-grid">
            <button class="choice-card" type="button" data-key-source="primary" aria-pressed="true">
              <b>复用主服务商密钥</b>
              <span id="reuseKeyDesc">与「文本模型」共用同一个 API Key</span>
            </button>
            <button class="choice-card" type="button" data-key-source="custom" aria-pressed="false">
              <b>独立配置语音密钥</b>
              <span id="customKeyDesc">单独填语音服务商 Key（不影响主模型）</span>
            </button>
          </div>
        </div>

        <div class="field" id="voiceCustomKeyWrap" hidden>
          <label class="field-label" for="voiceApiKey">
            <span>独立语音 API Key</span>
            <span class="field-sub" id="voiceKeyEnvLabel">SKYDIVING_REALTIME_API_KEY</span>
          </label>
          <div class="input-row">
            <input id="voiceApiKey" type="password" autocomplete="new-password" placeholder="留空保持当前独立密钥不变">
            <button class="btn" id="toggleVoiceKeyBtn" type="button">显示</button>
            <button class="btn danger" id="clearVoiceKeyBtn" type="button">清除</button>
          </div>
          <div class="hint-line" id="voiceKeyHint">未配置独立语音密钥</div>
        </div>

        <details class="tech-drawer" id="voiceTechDetails">
          <summary>高级诊断与协议详情</summary>
          <div class="tech-drawer-body" id="voiceTechBody"></div>
        </details>
      </div>

      <div class="actions">
        <button class="btn primary" id="saveVoiceBtn" type="button">保存语音设置</button>
        <button class="btn" id="testVoiceBtn" type="button">测试语音连接</button>
        <button class="btn" id="setupBridgeBtn" type="button" hidden>启用内置语音桥接</button>
        <button class="btn ghost-discard" id="discardVoiceBtn" type="button" hidden>放弃修改</button>
        <span class="spacer"></span>
        <span class="field-sub" id="voiceSaveHint">保存后自动热生效</span>
      </div>

      <div class="result-box" id="voiceResult" hidden></div>
    </div>
  </section>

  <!-- TAB 3: STATUS & OPS -->
  <section class="tab-panel" id="panel-ops" role="tabpanel" aria-labelledby="tab-ops" hidden>
    <div class="card">
      <div class="card-head">
        <div>
          <h2>连接健康检查</h2>
          <p>一键检查本地证书、流量接管、代理连通性与模型配置，并按当前系统给出修复建议。</p>
        </div>
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
          <span class="pill" id="e2eOverallPill"><span class="dot"></span><span>尚未检查</span></span>
          <button class="btn primary sm" id="e2eCheckBtn" type="button">一键健康检查</button>
        </div>
      </div>

      <div class="ops-status-strip">
        <div class="stat"><span>主文本模型</span><b id="statPrimary">-</b></div>
        <div class="stat"><span>语音模式状态</span><b id="statVoice">-</b></div>
        <div class="stat"><span>流量接管状态</span><b id="statRoute">-</b></div>
      </div>

      <div class="ops-banner" id="opsHealthBanner" hidden></div>

      <div class="e2e-list" id="e2eList">
        <div class="hint-line">点击右上角「一键健康检查」，系统将自动排查每一项配置并给出中文修复指引。</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h2>流量接管与首次引导</h2>
          <p>按需初始化本地目录与 Root CA 信任，并一键开启或停止流量接管（仅在接管或还原系统路由时请求管理员授权）。</p>
        </div>
        <span class="pill" id="routingControlPill"><span class="dot"></span><span>未接管</span></span>
      </div>

      <div class="actions" style="border-top:none;padding-top:0;">
        <button class="btn" id="caTrustBtn" type="button">准备并信任本地 CA</button>
        <button class="btn primary" id="startRoutingBtn" type="button">开启流量接管</button>
        <button class="btn danger" id="stopRoutingBtn" type="button">停止并恢复网络</button>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <div>
          <h2>维护与版本更新</h2>
          <p>刷新当前运行状态、安全还原 Hosts 接管，或检查并更新 Skydiving 版本。</p>
        </div>
        <button class="btn sm" id="refreshStateBtn" type="button">刷新状态</button>
      </div>

      <div class="actions" style="border-top:none;padding-top:0;">
        <button class="btn danger" id="rollbackBtn" type="button">回滚 Hosts</button>
        <button class="btn" id="checkUpdateBtn" type="button">检查更新</button>
        <button class="btn" id="updateBtn" type="button">一键更新</button>
        <span class="spacer"></span>
        <span class="field-sub" id="updateStatus">版本检查：未执行</span>
      </div>

      <div class="ops-banner" id="opsActionBanner" hidden></div>
    </div>

    <details class="tech-drawer" id="opsTechDetails">
      <summary>技术详情与原始诊断日志</summary>
      <div class="tech-drawer-body">
        <div class="ops-tech-meta">
          <div class="ops-tech-row">
            <span id="pathsHint">配置文件：-</span>
          </div>
          <div class="ops-tech-row">
            <span>连接池复用次数：<b id="statPoolHits">0</b></span>
            <button class="btn sm" id="copyLogBtn" type="button">复制诊断 JSON</button>
          </div>
        </div>
        <pre id="output">尚未执行诊断或维护操作。</pre>
      </div>
    </details>
  </section>
</div>

<div class="modal-backdrop" id="confirmModal" role="dialog" aria-modal="true" aria-labelledby="confirmModalTitle" aria-describedby="confirmModalDesc" hidden>
  <div class="modal-card">
    <h3 id="confirmModalTitle">确认操作</h3>
    <p id="confirmModalDesc"></p>
    <div class="modal-actions">
      <button class="btn" id="confirmModalCancel" type="button">取消</button>
      <button class="btn danger-solid" id="confirmModalOk" type="button">确认</button>
    </div>
  </div>
</div>

<div class="toast" id="toast" role="status" aria-live="polite"></div>

<script>
const $ = id => document.getElementById(id);
const KIND_LABELS = {
  openai_compatible: "OpenAI 兼容",
  anthropic: "Anthropic",
  gemini_interactions: "Gemini",
  ollama: "Ollama 本地",
};
const TRANSPORT_LABELS = {
  auto: "自动",
  webrtc: "WebRTC (HTTPS)",
  websocket: "WebSocket (WSS)",
  http: "HTTP",
};

const PROVIDER_DISPLAY = {
  openai: { label: "OpenAI", badge: "默认推荐", badgeClass: "rec" },
  anthropic: { label: "Anthropic" },
  gemini: { label: "Gemini" },
  deepseek: { label: "DeepSeek" },
  qwen: { label: "Qwen" },
  kimi: { label: "Kimi" },
  ollama: { label: "Ollama", badge: "本地免密钥", badgeClass: "local" },
  custom: { label: "自定义" },
};
const PROVIDER_ORDER = ["openai", "anthropic", "gemini", "deepseek", "qwen", "kimi", "ollama", "custom"];

let appState = null;
let providers = [];
let providerBaseDrafts = {};
let providerModelDrafts = {};
let secondaryModelDrafts = {};
let voicePresetDrafts = {};
let voicePresets = [];
let activeTextProvider = "";
let activeSecondaryProvider = "";
let baseUrlExpanded = false;
let activeVoiceMode = "off";
let activeVoicePreset = "custom";
let activeVoiceTransport = "auto";
let activeKeySource = "primary";
let lastFetchedModels = { primary: [], secondary: [], voice: [] };
let toastTimer = null;
let dirtyTabs = { text: false, voice: false };
let serverSnapshot = { text: null, voice: null };
let activeModalResolver = null;
let lastFocusedBeforeModal = null;

function withButtonLoading(btn, loadingLabel, asyncFn, onRestore) {
  if (!btn) return Promise.resolve();
  const origText = btn.textContent;
  btn.disabled = true;
  btn.classList.add("is-loading");
  if (loadingLabel) btn.textContent = loadingLabel;
  return Promise.resolve()
    .then(asyncFn)
    .finally(() => {
      btn.classList.remove("is-loading");
      btn.textContent = origText;
      if (typeof onRestore === "function") onRestore();
      else btn.disabled = false;
    });
}

function confirmAction({ title, message, confirmLabel = "确认", cancelLabel = "取消", danger = true }) {
  const modal = $("confirmModal");
  const titleEl = $("confirmModalTitle");
  const descEl = $("confirmModalDesc");
  const okBtn = $("confirmModalOk");
  const cancelBtn = $("confirmModalCancel");
  if (activeModalResolver) {
    activeModalResolver(false);
    activeModalResolver = null;
  }
  lastFocusedBeforeModal = document.activeElement;
  titleEl.textContent = title || "确认操作";
  descEl.textContent = message || "";
  okBtn.textContent = confirmLabel;
  cancelBtn.textContent = cancelLabel;
  okBtn.className = "btn " + (danger ? "danger-solid" : "primary");
  modal.hidden = false;
  requestAnimationFrame(() => {
    (danger ? cancelBtn : okBtn).focus();
  });
  return new Promise(resolve => {
    activeModalResolver = resolve;
  });
}

function closeConfirmModal(accepted) {
  const modal = $("confirmModal");
  if (modal.hidden) return;
  modal.hidden = true;
  const resolver = activeModalResolver;
  activeModalResolver = null;
  if (lastFocusedBeforeModal && typeof lastFocusedBeforeModal.focus === "function") {
    try { lastFocusedBeforeModal.focus(); } catch {}
  }
  lastFocusedBeforeModal = null;
  if (resolver) resolver(!!accepted);
}

$("confirmModalCancel").addEventListener("click", () => closeConfirmModal(false));
$("confirmModalOk").addEventListener("click", () => closeConfirmModal(true));
$("confirmModal").addEventListener("click", e => {
  if (e.target === $("confirmModal")) closeConfirmModal(false);
});
document.addEventListener("keydown", e => {
  const modal = $("confirmModal");
  if (!modal || modal.hidden) return;
  if (e.key === "Escape") {
    e.preventDefault();
    closeConfirmModal(false);
  } else if (e.key === "Enter") {
    if (document.activeElement === $("confirmModalCancel")) return;
    e.preventDefault();
    closeConfirmModal(true);
  } else if (e.key === "Tab") {
    const focusables = [$("confirmModalCancel"), $("confirmModalOk")];
    const idx = focusables.indexOf(document.activeElement);
    e.preventDefault();
    focusables[(idx === 0 ? 1 : 0)].focus();
  }
});

function getTextFormValues() {
  return {
    provider: $("provider").value || "",
    baseUrl: ($("baseUrl").value || "").trim(),
    primaryModel: ($("primaryModel").value || "").trim(),
    primaryThinking: $("primaryThinking").value || "",
    apiKey: ($("apiKey").value || "").trim(),
    dualEnabled: !!$("dualEnabled").checked,
    secondaryProvider: $("secondaryProvider").value || "",
    secondaryBaseUrl: ($("secondaryBaseUrl").value || "").trim(),
    secondaryModel: ($("secondaryModel").value || "").trim(),
    secondaryThinking: $("secondaryThinking").value || "",
    secondaryApiKey: ($("secondaryApiKey").value || "").trim(),
  };
}

function getVoiceFormValues() {
  return {
    voiceMode: activeVoiceMode || "off",
    preset: activeVoicePreset || "custom",
    transport: activeVoiceTransport || "auto",
    host: ($("voiceHost").value || "").trim(),
    model: ($("voiceModel").value || "").trim(),
    url: ($("voiceUrl").value || "").trim(),
    keySource: activeKeySource || "primary",
    apiKey: ($("voiceApiKey").value || "").trim(),
  };
}

function shallowEqualObj(a, b) {
  if (!a || !b) return true;
  const keys = Object.keys(a);
  for (const k of keys) {
    if (a[k] !== b[k]) return false;
  }
  return true;
}

function syncDirtyState() {
  const textDirty = serverSnapshot.text ? !shallowEqualObj(getTextFormValues(), serverSnapshot.text) : false;
  const voiceDirty = serverSnapshot.voice ? !shallowEqualObj(getVoiceFormValues(), serverSnapshot.voice) : false;
  dirtyTabs.text = textDirty;
  dirtyTabs.voice = voiceDirty;
  $("dirtyBadgeText").hidden = !textDirty;
  $("dirtyBadgeVoice").hidden = !voiceDirty;
  $("discardTextBtn").hidden = !textDirty;
  $("discardVoiceBtn").hidden = !voiceDirty;
}

window.addEventListener("beforeunload", e => {
  if (dirtyTabs.text || dirtyTabs.voice) {
    e.preventDefault();
    e.returnValue = "";
  }
});

function isPlaceholderModelVal(val) {
  const s = (val || "").trim().toLowerCase();
  return !s || /^(?:your[-_](?:primary|secondary)?[-_]?model(?:[-_]id)?|<[^>]+>|replace[-_]?me|placeholder|changeme)$/.test(s);
}

function isPlaceholderUrlVal(val) {
  const s = (val || "").trim();
  if (!s) return true;
  try {
    const h = (new URL(s).hostname || "").toLowerCase();
    return h === "api.example.com" || h === "example.com" || h === "example.org" || h === "example.net" || h.includes("replace-me") || h.startsWith("your-");
  } catch {
    return true;
  }
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
}

function isMaskedValue(val) {
  const s = (val || "").trim();
  if (!s) return false;
  return /\*{3,}|•{3,}|\.{3,}\*{2,}|^\[REDACTED\]$/i.test(s);
}

function normalizePreviewUrl(rawUrl, kind) {
  const s = (rawUrl || "").trim().replace(/\/+$/, "");
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    let path = u.pathname.replace(/\/+$/, "");
    const suffixes = {
      openai_compatible: ["/chat/completions", "/completions", "/responses", "/models"],
      anthropic: ["/messages", "/models"],
      gemini_interactions: ["/interactions", "/models"],
      ollama: ["/api/chat", "/api/generate", "/api/tags", "/v1/chat/completions", "/v1/models", "/v1"],
    }[kind] || [];
    for (const sfx of suffixes) {
      if (path.toLowerCase().endsWith(sfx)) {
        path = path.slice(0, -sfx.length).replace(/\/+$/, "");
        break;
      }
    }
    if (!path) {
      if (kind === "openai_compatible" || kind === "anthropic") path = "/v1";
      else if (kind === "gemini_interactions") path = "/v1beta";
    }
    const base = `${u.protocol}//${u.host}${path}`;
    if (kind === "anthropic") return `${base}/messages`;
    if (kind === "gemini_interactions") return `${base}/interactions`;
    if (kind === "ollama") return `${base}/api/chat`;
    return `${base}/chat/completions`;
  } catch {
    return "";
  }
}

function cleanPastedUrl(raw) {
  let val = (raw || "").trim();
  for (let i = 0; i < 4; i++) {
    const prev = val;
    val = val.trim();
    if (val.length >= 2 && val[0] === val[val.length - 1] && ['"', "'", "`"].includes(val[0])) {
      val = val.slice(1, -1).trim();
    }
    if (val.length >= 2 && val[0] === "<" && val[val.length - 1] === ">") {
      val = val.slice(1, -1).trim();
    }
    const md = val.match(/^\[([^\]]*)\]\(([^)\s]+)\)?$/);
    if (md) {
      val = /^(?:https?|wss?):\/\//i.test(md[2]) ? md[2].trim() : md[1].trim();
    } else {
      val = val.replace(/(?:\]\(|%5[dD]%28)(?:https?|wss?)(?::|%3[aA])(?:\/\/|%2[fF]%2[fF]).*$/, "").trim();
      if (val.startsWith("[") && /^(?:https?|wss?):\/\//i.test(val.slice(1))) {
        val = val.slice(1).replace(/\]+$/, "").trim();
      }
    }
    if (val === prev) break;
  }
  return val;
}

function cleanPastedModel(raw) {
  let val = (raw || "").trim();
  for (let i = 0; i < 4; i++) {
    const prev = val;
    val = val.trim();
    if (val.length >= 2 && val[0] === val[val.length - 1] && ['"', "'", "`"].includes(val[0])) {
      val = val.slice(1, -1).trim();
    }
    const md = val.match(/^\[([^\]]*)\]\(([^)\s]+)\)?$/);
    if (md) {
      val = (md[1] && !/^(?:https?|wss?):\/\//i.test(md[1])) ? md[1].trim() : md[2].trim();
    } else {
      val = val.replace(/(?:\]\(|%5[dD]%28)(?:https?|wss?)(?::|%3[aA])(?:\/\/|%2[fF]%2[fF]).*$/, "").trim();
    }
    if (val === prev) break;
  }
  return val;
}

function buildRealtimePreview(preset, hostRaw, modelRaw, customUrl, transport) {
  const p = (preset || "custom").toLowerCase();
  const m = cleanPastedModel(modelRaw);
  const tr = (transport || "auto").toLowerCase();
  if (p === "custom") return cleanPastedUrl(customUrl);
  if (p === "skybridge_agent") {
    let raw = cleanPastedUrl(hostRaw).replace(/\/+$/, "") || "http://127.0.0.1:8765";
    if (!raw.includes("://")) raw = "http://" + raw;
    return raw;
  }
  const stripHost = r => {
    let v = cleanPastedUrl(r);
    for (const pfx of ["https://", "http://", "wss://", "ws://"]) {
      if (v.toLowerCase().startsWith(pfx)) v = v.slice(pfx.length);
    }
    return v.split("/")[0].split("?")[0].trim().replace(/\.+$/, "");
  };
  if (p === "bailian_cn" || p === "bailian_intl") {
    const raw = stripHost(hostRaw);
    if (!raw) return "";
    const region = p === "bailian_cn" ? "cn-beijing" : "ap-southeast-1";
    const h = raw.toLowerCase().includes(".maas.aliyuncs.com") ? raw : `${raw}.${region}.maas.aliyuncs.com`;
    return m
      ? `https://${h}/api/v1/webrtc/realtime?model=${encodeURIComponent(m)}`
      : `https://${h}/api/v1/webrtc/realtime`;
  }
  if (p === "openai_realtime") {
    const h = stripHost(hostRaw) || "api.openai.com";
    const sc = tr === "websocket" ? "wss" : "https";
    return m ? `${sc}://${h}/v1/realtime?model=${encodeURIComponent(m)}` : `${sc}://${h}/v1/realtime`;
  }
  if (p === "gemini_live") {
    const h = stripHost(hostRaw) || "generativelanguage.googleapis.com";
    return `wss://${h}/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`;
  }
  if (p === "openai_compat") {
    let raw = (hostRaw || "").trim().replace(/\/+$/, "");
    if (!raw) return "";
    if (!raw.includes("://")) raw = (tr === "websocket" ? "wss://" : "https://") + raw;
    try {
      const u = new URL(raw);
      let sc = u.protocol.replace(":", "").toLowerCase();
      if (tr === "websocket") sc = (sc === "http" || sc === "ws") ? "ws" : "wss";
      else if (tr === "webrtc" || tr === "http") sc = (sc === "http" || sc === "ws") ? "http" : "https";
      let path = u.pathname.replace(/\/+$/, "");
      for (const sfx of ["/chat/completions", "/completions", "/responses", "/models", "/realtime/sd", "/realtime"]) {
        if (path.toLowerCase().endsWith(sfx)) { path = path.slice(0, -sfx.length).replace(/\/+$/, ""); break; }
      }
      if (!path) path = "/v1";
      const base = `${sc}://${u.host}${path}/realtime`;
      return m ? `${base}?model=${encodeURIComponent(m)}` : base;
    } catch { return ""; }
  }
  return (customUrl || "").trim();
}

function getProviderMeta(name) {
  return providers.find(x => x.name === name) || null;
}

function getPresetMeta(id) {
  return voicePresets.find(x => x.id === id) || voicePresets[voicePresets.length - 1] || { id: "custom", label: "自定义端点", transports: ["auto"], models: [], steps: [] };
}

function setPill(el, cls, text) {
  el.className = "pill" + (cls ? " " + cls : "");
  const span = el.querySelectorAll("span")[1] || el;
  span.textContent = text;
}

function setBaseUrlExpanded(expanded) {
  baseUrlExpanded = !!expanded;
  $("baseUrlWrap").hidden = !baseUrlExpanded;
  $("toggleBaseUrlBtn").setAttribute("aria-expanded", baseUrlExpanded ? "true" : "false");
}

function updateBaseUrlToggleLabel() {
  const cur = ($("baseUrl").value || "").trim();
  const p = getProviderMeta($("provider").value);
  const shown = cur || (p ? p.base_url : "");
  $("baseUrlToggleLabel").textContent = shown ? `自定义接口地址 (${shown})` : "自定义接口地址";
}

function renderProviderPresets() {
  const grid = $("providerPresetGrid");
  grid.textContent = "";
  const ordered = [
    ...PROVIDER_ORDER.map(n => providers.find(p => p.name === n)).filter(Boolean),
    ...providers.filter(p => !PROVIDER_ORDER.includes(p.name)),
  ];
  ordered.forEach(p => {
    const meta = PROVIDER_DISPLAY[p.name] || { label: p.name };
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "provider-tile";
    btn.dataset.provider = p.name;
    btn.setAttribute("aria-pressed", p.name === activeTextProvider ? "true" : "false");
    const nameSpan = document.createElement("span");
    nameSpan.textContent = meta.label;
    btn.appendChild(nameSpan);
    if (meta.badge) {
      const badge = document.createElement("span");
      badge.className = "tile-badge " + (meta.badgeClass || "");
      badge.textContent = meta.badge;
      btn.appendChild(badge);
    }
    btn.addEventListener("click", () => selectTextProvider(p.name, true));
    grid.appendChild(btn);
  });
}

function renderModelChips(name) {
  const wrap = $("primaryModelChips");
  wrap.textContent = "";
  const p = getProviderMeta(name);
  const models = (p && p.recommended_models) ? p.recommended_models : [];
  const curModel = ($("primaryModel").value || "").trim();
  models.forEach(mid => {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "model-chip" + (mid === curModel ? " active" : "");
    chip.dataset.model = mid;
    chip.textContent = mid;
    chip.addEventListener("click", () => {
      $("primaryModel").value = mid;
      if (!isPlaceholderModelVal(mid) || $("provider").value === "custom") {
        providerModelDrafts[$("provider").value] = mid;
      }
      renderModelChips($("provider").value);
      syncDirtyState();
    });
    wrap.appendChild(chip);
  });
}

function updateFetchPrimaryButtonState() {
  const p = getProviderMeta($("provider").value);
  const btn = $("fetchPrimaryBtn");
  const hint = $("fetchPrimaryHint");
  if (!p) return;
  const typed = ($("apiKey").value || "").trim();
  const hasTypedKey = !!typed && !isMaskedValue(typed);
  const needsKey = !!p.api_key_env && p.kind !== "ollama";
  const canFetch = !needsKey || !!p.api_key_set || hasTypedKey;
  btn.disabled = !canFetch;
  if (!canFetch) {
    btn.title = "填入密钥后可用";
    hint.textContent = "填入密钥后可用";
  } else {
    btn.title = "";
    hint.textContent = "";
  }
}

function selectTextProvider(name, userTriggered) {
  const prev = activeTextProvider;
  if (userTriggered && prev && prev !== name) {
    const prevModel = ($("primaryModel").value || "").trim();
    if (prevModel && (!isPlaceholderModelVal(prevModel) || prev === "custom")) {
      providerModelDrafts[prev] = prevModel;
    }
    const prevBase = ($("baseUrl").value || "").trim();
    if (prevBase && (!isPlaceholderUrlVal(prevBase) || prev === "custom")) {
      providerBaseDrafts[prev] = prevBase;
    }
  }
  activeTextProvider = name;
  $("provider").value = name;
  document.querySelectorAll("#providerPresetGrid .provider-tile").forEach(el => {
    el.setAttribute("aria-pressed", el.dataset.provider === name ? "true" : "false");
  });
  const p = getProviderMeta(name);
  if (p) {
    if (userTriggered) {
      $("baseUrl").value = providerBaseDrafts[name] || p.base_url || "";
      const draftModel = providerModelDrafts[name];
      if (draftModel && (!isPlaceholderModelVal(draftModel) || name === "custom")) {
        $("primaryModel").value = draftModel;
      } else {
        $("primaryModel").value = name === "custom" ? "" : (p.default_model || "");
      }
      lastFetchedModels.primary = [];
      $("primaryModelsCount").textContent = "可搜索拉取结果，或手填任意模型 ID";
    }
    const isCustom = name === "custom";
    const curUrl = ($("baseUrl").value || "").trim();
    const hasCustomOverride = !isCustom && curUrl && curUrl !== (p.base_url || "");
    setBaseUrlExpanded(isCustom || hasCustomOverride);
    $("toggleBaseUrlBtn").hidden = isCustom;
  }
  updateBaseUrlToggleLabel();
  updateBaseUrlPreview();
  updateKeyHintForProvider(name);
  renderModelChips(name);
  updateFetchPrimaryButtonState();
  updateVoiceKeySourceUI();
  if (userTriggered) syncDirtyState();
}

function updateKeyHintForProvider(name) {
  const p = getProviderMeta(name);
  const el = $("keyHint");
  const row = $("apiKeyRow");
  const keyInp = $("apiKey");
  const toggleBtn = $("toggleKeyBtn");
  const clearBtn = $("clearKeyBtn");
  el.className = "hint-line";
  if (!p) { el.textContent = "未检测到密钥"; return; }
  const isLocalNoKey = !p.api_key_env;
  row.hidden = isLocalNoKey;
  keyInp.disabled = isLocalNoKey;
  toggleBtn.disabled = isLocalNoKey;
  clearBtn.disabled = isLocalNoKey;
  if (isLocalNoKey) {
    keyInp.value = "";
    el.textContent = "当前服务商为本地模式，无需 API Key";
    el.classList.add("ok");
  } else if (p.api_key_is_placeholder) {
    keyInp.placeholder = `粘贴 ${p.api_key_env} 后即可拉取或保存`;
    el.textContent = `检测到示例占位符 (${p.api_key_env})，请粘贴真实密钥`;
    el.classList.add("warn");
  } else if (p.api_key_set) {
    keyInp.placeholder = `留空保持当前 ${p.api_key_env} 不变；粘贴新密钥可覆盖`;
    el.textContent = `已配置 (${p.api_key_env}: ${p.api_key_hint || "****"}) · 留空保存不会覆盖`;
    el.classList.add("ok");
  } else {
    keyInp.placeholder = `粘贴 ${p.api_key_env} 后即可拉取或保存`;
    el.textContent = `未检测到 ${p.api_key_env}，填入密钥后自动解锁在线拉取模型`;
    el.classList.add("warn");
  }
}

function updateSecondaryKeyHint() {
  const p = getProviderMeta($("secondaryProvider").value);
  const el = $("secondaryKeyHint");
  const wrap = $("secondaryApiKeyWrap");
  const inp = $("secondaryApiKey");
  if (!p) return;
  const isLocalNoKey = !p.api_key_env;
  if (wrap) wrap.hidden = isLocalNoKey;
  if (inp) {
    inp.disabled = isLocalNoKey;
    if (isLocalNoKey) inp.value = "";
  }
  if (isLocalNoKey) el.textContent = "无需密钥";
  else if (p.api_key_set) el.textContent = `已配置 ${p.api_key_env} (${p.api_key_hint || "****"})`;
  else el.textContent = `未配置 ${p.api_key_env}`;
}

function updateBaseUrlPreview() {
  const p = getProviderMeta($("provider").value);
  const kind = p ? p.kind : "openai_compatible";
  $("providerKindPill").textContent = KIND_LABELS[kind] || kind;
  updateBaseUrlToggleLabel();
  const full = normalizePreviewUrl($("baseUrl").value, kind);
  const el = $("baseUrlPreview");
  el.textContent = "";
  if (!full) {
    el.textContent = "请输入合法的 http:// 或 https:// Base URL";
    return;
  }
  const lbl = document.createTextNode("实际请求端点：");
  const code = document.createElement("code");
  code.textContent = full;
  el.appendChild(lbl);
  el.appendChild(code);
}

function updateVoiceKeySourceUI() {
  document.querySelectorAll("[data-key-source]").forEach(btn => {
    btn.setAttribute("aria-pressed", btn.dataset.keySource === activeKeySource ? "true" : "false");
  });
  const p = getProviderMeta($("provider").value);
  if (p) {
    if (!p.api_key_env) $("reuseKeyDesc").textContent = "当前主服务商无需密钥";
    else if (p.api_key_set) $("reuseKeyDesc").textContent = `将使用 ${p.api_key_env} (${p.api_key_hint || "****"})`;
    else $("reuseKeyDesc").textContent = `注意：主密钥 ${p.api_key_env} 尚未配置`;
  }
  const isCustomKey = activeKeySource === "custom";
  $("voiceCustomKeyWrap").hidden = !isCustomKey;
  if (appState) {
    const el = $("voiceKeyHint");
    el.className = "hint-line";
    const envName = appState.realtime_api_key_env || "SKYDIVING_REALTIME_API_KEY";
    $("voiceKeyEnvLabel").textContent = envName;
    if (appState.realtime_api_key_is_placeholder) {
      el.textContent = `检测到示例占位符 (${envName})，请粘贴真实语音密钥`;
      el.classList.add("warn");
    } else if (appState.realtime_api_key_set) {
      el.textContent = `已配置 (${envName}: ${appState.realtime_api_key_hint || "****"}) · 留空保存不会覆盖`;
      el.classList.add("ok");
    } else {
      el.textContent = `未配置独立密钥 (${envName})`;
      el.classList.add("warn");
    }
  }
}

function updateVoiceUrlDisplay() {
  const isOff = activeVoiceMode === "off";
  const isCustom = activeVoicePreset === "custom";
  $("voiceUrl").readOnly = !isCustom;
  if (!isCustom) {
    $("voiceUrl").value = buildRealtimePreview(
      activeVoicePreset,
      $("voiceHost").value,
      $("voiceModel").value,
      $("voiceUrl").value,
      activeVoiceTransport
    );
    $("voiceUrlModeHint").textContent = "根据上方预设实时生成（切到「自定义端点」可手动编辑）";
  } else {
    $("voiceUrlModeHint").textContent = "支持 https://、http://、wss://、ws:// 完整端点";
  }
  const u = ($("voiceUrl").value || "").trim();
  const note = $("voiceUrlNote");
  note.className = "hint-line";
  const protoPill = $("voiceProtoPill");
  const br = (appState && appState.bridge_status) ? appState.bridge_status : {};
  const brReady = !!br.available;
  const setupBtn = $("setupBridgeBtn");
  const meta = getPresetMeta(activeVoicePreset);
  const techEl = $("voiceTechBody");
  if (setupBtn) setupBtn.hidden = isOff || brReady;

  if (isOff) {
    protoPill.className = "pill";
    protoPill.textContent = "仅文本模式";
    note.textContent = "当前语音模式已关闭（仅使用文本模型）。";
    if (techEl) {
      techEl.textContent = "当前 voice_mode=off：仅使用文本模型与画面上下文，不发起实时语音信令连接。";
    }
    return;
  }

  const techParts = [];
  if (meta && meta.tech_detail) techParts.push(meta.tech_detail);
  techParts.push(`桥接状态：${brReady ? `已就绪 (${br.mode || "aiortc"} ${br.aiortc_version || ""})` : "未安装（可点击「启用内置语音桥接」或在终端运行 skydiving bridge-setup）"}`);
  if (u) techParts.push(`当前端点：${u}`);
  if (techEl) techEl.textContent = techParts.join("\n");

  if (!u) {
    protoPill.className = "pill warn";
    protoPill.textContent = "未填写端点";
    note.textContent = "请填写上方服务地址或选择预设，面板会自动生成语音端点。";
    return;
  }
  if (/^wss?:\/\//i.test(u)) {
    if (brReady && br.websockets_available) {
      protoPill.className = "pill ok";
      protoPill.textContent = "语音桥接已就绪";
      note.textContent = "内置语音桥接已就绪，保存后即可在 Skydive 中使用该实时语音服务。";
      note.classList.add("ok");
    } else {
      protoPill.className = "pill info";
      protoPill.textContent = "待启用内置语音桥接";
      note.textContent = "点击下方「启用内置语音桥接」后，即可将该语音服务接入 Skydive 桌面端。";
      note.classList.add("warn");
    }
  } else if (/^https?:\/\//i.test(u)) {
    const isNeedsBridge = (
      activeVoicePreset === "openai_realtime"
      || activeVoicePreset === "openai_compat"
      || activeVoicePreset === "bailian_cn"
      || activeVoicePreset === "bailian_intl"
      || /\/(v1\/realtime|webrtc\/realtime)(\/calls)?(\?|$)/i.test(u)
    );
    if (isNeedsBridge && activeVoicePreset !== "skybridge_agent") {
      if (brReady) {
        protoPill.className = "pill ok";
        protoPill.textContent = "语音桥接已就绪";
        note.textContent = "内置语音桥接已就绪，保存后即可直接连接 Skydive 桌面端。";
        note.classList.add("ok");
      } else {
        protoPill.className = "pill warn";
        protoPill.textContent = "待启用内置语音桥接";
        note.textContent = "请点击下方「启用内置语音桥接」，完成准备后即可直接连接 Skydive 桌面端。";
        note.classList.add("warn");
      }
    } else {
      protoPill.className = "pill ok";
      protoPill.textContent = activeVoicePreset === "skybridge_agent" ? "语音代理就绪" : "实时语音就绪";
      note.textContent = activeVoicePreset === "skybridge_agent"
        ? "将直接连接该语音代理服务，保存并测试通过后即可使用。"
        : "实时语音端点格式有效，保存并测试通过后即可使用。";
      note.classList.add("ok");
    }
  } else {
    protoPill.className = "pill danger";
    protoPill.textContent = "地址无效";
    note.textContent = "URL 必须以 https://、http://、wss:// 或 ws:// 开头。";
    note.classList.add("danger");
  }
}

function renderVoicePresets() {
  const grid = $("voicePresetGrid");
  grid.textContent = "";
  voicePresets.forEach(p => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "preset-card";
    btn.dataset.preset = p.id;
    btn.setAttribute("aria-pressed", p.id === activeVoicePreset ? "true" : "false");
    const b = document.createElement("b");
    b.textContent = p.label;
    const sp = document.createElement("span");
    sp.textContent = p.subtitle;
    btn.appendChild(b);
    btn.appendChild(sp);
    btn.addEventListener("click", () => selectVoicePreset(p.id, true));
    grid.appendChild(btn);
  });
}

function renderVoiceTransports(meta) {
  const wrap = $("voiceTransportField");
  const seg = $("voiceTransportSeg");
  seg.textContent = "";
  const list = meta.transports || ["auto"];
  if (list.length <= 1) {
    wrap.hidden = true;
    activeVoiceTransport = list[0];
    return;
  }
  wrap.hidden = false;
  if (!list.includes(activeVoiceTransport)) activeVoiceTransport = meta.default_transport || list[0];
  list.forEach(tr => {
    const b = document.createElement("button");
    b.type = "button";
    b.textContent = TRANSPORT_LABELS[tr] || tr;
    b.setAttribute("aria-pressed", tr === activeVoiceTransport ? "true" : "false");
    b.addEventListener("click", () => {
      activeVoiceTransport = tr;
      renderVoiceTransports(meta);
      updateVoiceUrlDisplay();
      syncDirtyState();
    });
    seg.appendChild(b);
  });
}

function selectVoicePreset(presetId, userTriggered) {
  const prevPreset = activeVoicePreset;
  if (userTriggered && prevPreset && prevPreset !== presetId) {
    voicePresetDrafts[prevPreset] = {
      host: ($("voiceHost").value || "").trim(),
      model: ($("voiceModel").value || "").trim(),
      url: ($("voiceUrl").value || "").trim(),
      transport: activeVoiceTransport,
    };
  }
  activeVoicePreset = presetId;
  const meta = getPresetMeta(presetId);
  document.querySelectorAll(".preset-card").forEach(el => {
    el.setAttribute("aria-pressed", el.dataset.preset === presetId ? "true" : "false");
  });
  const isCustom = presetId === "custom";
  $("voiceHostRow").classList.toggle("grid-2", !isCustom);
  $("voiceHostRow").hidden = isCustom && (!meta.transports || meta.transports.length <= 1);
  $("voiceHost").parentElement.hidden = isCustom;
  if (!isCustom) {
    $("voiceHostLabel").textContent = meta.host_label || "Host / Base URL";
    $("voiceHost").placeholder = meta.host_placeholder || "";
  }
  if (userTriggered) {
    const draft = voicePresetDrafts[presetId];
    activeVoiceTransport = (draft && draft.transport) || meta.default_transport || (meta.transports && meta.transports[0]) || "auto";
    if (!isCustom) {
      $("voiceHost").value = (draft && draft.host !== undefined) ? draft.host : (meta.default_host || "");
    } else {
      $("voiceHost").value = "";
      $("voiceUrl").value = (draft && draft.url !== undefined) ? draft.url : "";
    }
    const presetModels = (meta.models || []).map(id => ({ id, label: id, category: "voice", owned_by: "preset" }));
    lastFetchedModels.voice = presetModels;
    $("voiceModel").value = (draft && draft.model !== undefined) ? draft.model : ((meta.models && meta.models[0]) || "");
    $("voiceModelsCount").textContent = `已载入 ${presetModels.length} 个常用模型，可点击「拉取语音模型」或手填`;
  }
  renderVoiceTransports(meta);
  // Guide box
  $("voiceGuideTitle").textContent = `${meta.label} 配置步骤`;
  const ol = $("voiceGuideSteps");
  ol.textContent = "";
  (meta.steps || []).forEach(line => {
    const li = document.createElement("li");
    li.textContent = line;
    ol.appendChild(li);
  });
  const compatEl = $("voiceCompatNote");
  compatEl.textContent = meta.skydive_compat || "";
  const brReady = !!(appState && appState.bridge_status && appState.bridge_status.available);
  compatEl.className = "hint-line" + (
    (presetId === "skybridge_agent" || brReady) ? " ok" :
    ["openai_realtime", "openai_compat", "bailian_cn", "bailian_intl"].includes(presetId) ? " warn" : ""
  );
  updateVoiceUrlDisplay();
  if (userTriggered) syncDirtyState();
}

function updateVoiceModeUI() {
  const isOff = activeVoiceMode === "off";
  document.querySelectorAll("[data-voice-mode]").forEach(b => {
    b.setAttribute("aria-pressed", b.dataset.voiceMode === activeVoiceMode ? "true" : "false");
  });
  $("voiceConfigFields").hidden = isOff;
  $("voiceOffSummary").hidden = !isOff;
  $("testVoiceBtn").hidden = isOff;
  updateVoiceUrlDisplay();
}

function renderHeaderPills(s) {
  if (!s.api_key_set) setPill($("textStatusPill"), "warn", `文本：待配密钥`);
  else setPill($("textStatusPill"), "ok", `文本：${s.primary_model || s.provider}`);

  if (s.voice_mode === "off") setPill($("voiceStatusPill"), "", "语音：已关闭");
  else if (!s.realtime_upstream_url) setPill($("voiceStatusPill"), "warn", "语音：未配置");
  else if (!s.realtime_effective_key_set && !/^https?:\/\/(127\.0\.0\.1|localhost)/i.test(s.realtime_upstream_url) && !/^wss?:\/\/(127\.0\.0\.1|localhost)/i.test(s.realtime_upstream_url)) {
    setPill($("voiceStatusPill"), "warn", "语音：待配密钥");
  } else setPill($("voiceStatusPill"), "ok", `语音：${s.realtime_model || "已就绪"}`);
}

function renderTextPanel(s) {
  const isFreshPlaceholder = (
    s.provider === "custom"
    && isPlaceholderUrlVal(s.base_url)
    && isPlaceholderModelVal(s.primary_model)
    && !s.api_key_set
    && !!getProviderMeta("openai")
  );
  const initialProvider = isFreshPlaceholder ? "openai" : s.provider;
  const initialMeta = getProviderMeta(initialProvider);
  activeTextProvider = initialProvider;
  renderProviderPresets();
  $("provider").value = initialProvider;
  if (isFreshPlaceholder && initialMeta) {
    $("baseUrl").value = initialMeta.base_url || "";
    $("primaryModel").value = initialMeta.default_model || "";
  } else {
    $("baseUrl").value = s.base_url || "";
    providerBaseDrafts[s.provider] = s.base_url || "";
    $("primaryModel").value = s.primary_model || "";
    if (!isPlaceholderModelVal(s.primary_model) || s.provider === "custom") {
      providerModelDrafts[s.provider] = s.primary_model || "";
    }
  }
  $("primaryThinking").value = s.primary_thinking_level || "";
  $("apiKey").value = "";
  $("dualEnabled").checked = !!s.dual_model_enabled;
  $("secondaryWrap").hidden = !s.dual_model_enabled;
  activeSecondaryProvider = s.secondary_provider || initialProvider;
  $("secondaryProvider").value = activeSecondaryProvider;
  $("secondaryBaseUrl").value = s.secondary_base_url || "";
  $("secondaryModel").value = s.secondary_model || "";
  if (!isPlaceholderModelVal(s.secondary_model) || activeSecondaryProvider === "custom") {
    secondaryModelDrafts[activeSecondaryProvider] = s.secondary_model || "";
  }
  $("secondaryThinking").value = s.secondary_thinking_level || "";
  $("secondaryApiKey").value = "";
  selectTextProvider(initialProvider, false);
  updateSecondaryKeyHint();
  serverSnapshot.text = getTextFormValues();
}

function renderVoicePanel(s) {
  activeVoiceMode = s.voice_mode || "auto";
  activeVoicePreset = s.realtime_preset || "custom";
  activeVoiceTransport = s.realtime_transport || "auto";
  activeKeySource = (s.realtime_key_source === "custom") ? "custom" : "primary";
  if (s.realtime_key_source === "auto" && s.realtime_api_key_set) activeKeySource = "custom";

  renderVoicePresets();
  $("voiceHost").value = s.realtime_host || "";
  $("voiceModel").value = s.realtime_model || "";
  $("voiceUrl").value = s.realtime_upstream_url || "";
  $("voiceApiKey").value = "";
  const pm = getPresetMeta(activeVoicePreset);
  if (!lastFetchedModels.voice.length && pm.models) {
    lastFetchedModels.voice = pm.models.map(id => ({ id, label: id, category: "voice", owned_by: "preset" }));
  }
  selectVoicePreset(activeVoicePreset, false);
  updateVoiceModeUI();
  updateVoiceKeySourceUI();
  serverSnapshot.voice = getVoiceFormValues();
}

function renderOpsPanel(s) {
  const modelLabel = (s.primary_model && !isPlaceholderModelVal(s.primary_model))
    ? `${s.provider} / ${s.primary_model}`
    : (s.api_key_set ? `${s.provider}（待选模型）` : "尚未完成配置");
  $("statPrimary").textContent = modelLabel;
  $("statPrimary").title = `${s.provider} / ${s.primary_model || "-"}`;

  let voiceLabel = "未配置";
  if (s.voice_mode === "off") voiceLabel = "仅文本模式（已关闭）";
  else if (s.realtime_upstream_url) voiceLabel = s.realtime_model ? `已启用 · ${s.realtime_model}` : "已启用语音端点";
  $("statVoice").textContent = voiceLabel;
  $("statVoice").title = s.realtime_upstream_url || "";

  const routeActive = !!(s.routing && s.routing.has_managed_block);
  $("statRoute").textContent = routeActive ? "已开启本地接管" : "未接管（常规状态）";
  if ($("routingControlPill")) {
    setPill($("routingControlPill"), routeActive ? "ok" : "", routeActive ? "已开启接管" : "未接管");
  }
  if ($("startRoutingBtn")) $("startRoutingBtn").disabled = routeActive;
  if ($("stopRoutingBtn")) $("stopRoutingBtn").disabled = !routeActive;
  $("statPoolHits").textContent = String((s.connection_pool && s.connection_pool.pool_hits) ?? 0);
  $("pathsHint").textContent = `配置文件：${s.config_path || "-"} ｜ 密钥文件：${s.env_path || "-"}`;
}

function renderState(s, scope = "all") {
  appState = s;
  providers = s.providers || [];
  voicePresets = s.realtime_presets || [];

  ["provider", "secondaryProvider"].forEach(id => {
    const sel = $(id);
    if (!sel.options.length) {
      providers.forEach(p => {
        const o = document.createElement("option");
        o.value = p.name;
        o.textContent = `${p.name} · ${KIND_LABELS[p.kind] || p.kind}`;
        sel.appendChild(o);
      });
    }
  });

  if (scope === "all" || scope === "text") {
    renderTextPanel(s);
  }
  if (scope === "all" || scope === "voice") {
    renderVoicePanel(s);
  }
  if (scope === "clean") {
    if (!dirtyTabs.text) renderTextPanel(s);
    if (!dirtyTabs.voice) renderVoicePanel(s);
  }
  renderOpsPanel(s);
  renderHeaderPills(s);
  syncDirtyState();
}

/* Searchable Combobox Controller */
function setupCombobox(inputId, listId, getItems) {
  const input = $(inputId);
  const list = $(listId);
  let activeIdx = -1;
  let visible = [];

  function close() {
    list.classList.remove("open");
    input.setAttribute("aria-expanded", "false");
    activeIdx = -1;
  }

  function render(filterText) {
    const q = (filterText || "").trim().toLowerCase();
    const all = getItems() || [];
    visible = q ? all.filter(x => x.id.toLowerCase().includes(q) || (x.label || "").toLowerCase().includes(q)) : all.slice(0, 120);
    list.textContent = "";
    activeIdx = -1;
    if (!all.length) {
      const empty = document.createElement("div");
      empty.className = "combo-empty";
      empty.textContent = "尚未拉取模型列表：可点击右侧按钮在线拉取，或直接输入自定义模型 ID。";
      list.appendChild(empty);
      return;
    }
    const meta = document.createElement("div");
    meta.className = "combo-meta";
    meta.textContent = q
      ? `匹配 ${visible.length} / ${all.length} 个模型（直接输入也可作为自定义 ID）`
      : `共 ${all.length} 个可选模型（可输入关键字筛选，或直接手填任意 ID）`;
    list.appendChild(meta);
    if (!visible.length) {
      const empty = document.createElement("div");
      empty.className = "combo-empty";
      empty.textContent = `未找到匹配项；将直接使用自定义模型 ID：${filterText}`;
      list.appendChild(empty);
      return;
    }
    visible.forEach((item, idx) => {
      const row = document.createElement("div");
      row.className = "combo-opt";
      row.setAttribute("role", "option");
      const mid = document.createElement("span");
      mid.className = "mid";
      mid.textContent = item.id;
      const tag = document.createElement("span");
      tag.className = "tag" + (item.category === "voice" ? " voice" : "");
      tag.textContent = item.category === "voice" ? "语音" : (item.owned_by === "preset" ? "预设" : "文本");
      row.appendChild(mid);
      row.appendChild(tag);
      row.addEventListener("mousedown", e => {
        e.preventDefault();
        input.value = item.id;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        close();
      });
      list.appendChild(row);
    });
  }

  function highlight(idx) {
    const opts = list.querySelectorAll(".combo-opt");
    opts.forEach((o, i) => o.classList.toggle("active", i === idx));
    if (opts[idx]) opts[idx].scrollIntoView({ block: "nearest" });
  }

  input.addEventListener("focus", () => {
    render(input.value);
    list.classList.add("open");
    input.setAttribute("aria-expanded", "true");
  });
  input.addEventListener("input", () => {
    render(input.value);
    list.classList.add("open");
    input.setAttribute("aria-expanded", "true");
  });
  input.addEventListener("blur", () => setTimeout(close, 120));
  input.addEventListener("keydown", e => {
    if (!list.classList.contains("open")) {
      if (e.key === "ArrowDown") { render(input.value); list.classList.add("open"); input.setAttribute("aria-expanded", "true"); }
      return;
    }
    if (e.key === "Escape") { close(); return; }
    if (e.key === "ArrowDown" && visible.length) {
      e.preventDefault();
      activeIdx = (activeIdx + 1) % visible.length;
      highlight(activeIdx);
    } else if (e.key === "ArrowUp" && visible.length) {
      e.preventDefault();
      activeIdx = (activeIdx - 1 + visible.length) % visible.length;
      highlight(activeIdx);
    } else if (e.key === "Enter" && activeIdx >= 0 && visible[activeIdx]) {
      e.preventDefault();
      input.value = visible[activeIdx].id;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      close();
    }
  });
  return { openAndShow: () => { input.focus(); render(""); list.classList.add("open"); input.setAttribute("aria-expanded", "true"); } };
}

function renderResultCard(elId, res, fallbackTitle) {
  const box = $(elId);
  box.hidden = false;
  const ok = !!res.ok;
  const isWarn = ok && res.reachability === "reachable_auth_ok";
  box.className = "result-box " + (isWarn ? "warn" : ok ? "ok" : "danger");
  box.textContent = "";

  const head = document.createElement("div");
  head.className = "result-head";
  const title = document.createElement("span");
  title.textContent = res.message || fallbackTitle;
  const badge = document.createElement("span");
  badge.className = "pill " + (isWarn ? "warn" : ok ? "ok" : "danger");
  badge.textContent = isWarn ? "可达·鉴权通过" : ok ? "连通成功" : (res.status_code ? `HTTP ${res.status_code}` : "失败");
  head.appendChild(title);
  head.appendChild(badge);
  box.appendChild(head);

  const meta = document.createElement("div");
  meta.className = "result-meta";
  const pairs = [];
  if (res.protocol) pairs.push(`协议：${res.protocol}`);
  if (res.latency_ms !== undefined) pairs.push(`耗时：${res.latency_ms} ms`);
  if (res.auth_header) pairs.push(`鉴权头：${res.auth_header}`);
  if (res.auth_source) pairs.push(`密钥来源：${res.auth_source}`);
  if (res.endpoint) pairs.push(`端点：${res.endpoint}`);
  if (res.reply_preview) pairs.push(`回复预览：${res.reply_preview}`);
  pairs.forEach(txt => {
    const sp = document.createElement("span");
    sp.textContent = txt;
    meta.appendChild(sp);
  });
  if (pairs.length) box.appendChild(meta);

  if (res.hint) {
    const hint = document.createElement("div");
    hint.className = "result-hint";
    hint.textContent = res.hint;
    box.appendChild(hint);
  }
  if (res.raw_detail) {
    const det = document.createElement("details");
    const sum = document.createElement("summary");
    sum.textContent = "查看上游原始响应详情（已自动脱敏）";
    const pre = document.createElement("pre");
    pre.textContent = res.raw_detail;
    det.appendChild(sum);
    det.appendChild(pre);
    box.appendChild(det);
  }
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  const d = await r.json();
  if (!r.ok) {
    const err = new Error(d.error || d.message || r.statusText);
    err.payload = d;
    throw err;
  }
  return d;
}

/* Tab switching & URL hash/lang deep-linking */
const TAB_IDS = ["text", "voice", "ops"];
function switchTab(name, updateHash = false) {
  const target = TAB_IDS.includes(name) ? name : "text";
  TAB_IDS.forEach(t => {
    const btn = $("tab-" + t);
    const panel = $("panel-" + t);
    const active = t === target;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    panel.hidden = !active;
  });
  if (updateHash && window.location.hash !== "#" + target) {
    try { history.replaceState(null, "", "#" + target); } catch {}
  }
}
TAB_IDS.forEach(t => $("tab-" + t).addEventListener("click", () => switchTab(t, true)));

function applyHashTab() {
  const h = (window.location.hash || "").replace(/^#/, "").toLowerCase();
  if (TAB_IDS.includes(h)) {
    switchTab(h, false);
    return h;
  }
  return null;
}
window.addEventListener("hashchange", () => applyHashTab());

(function syncLangPreference() {
  try {
    const params = new URLSearchParams(window.location.search);
    const qLang = (params.get("lang") || "").toLowerCase();
    if (qLang === "zh" || qLang === "en") {
      localStorage.setItem("skydiving_lang", qLang);
      document.documentElement.lang = qLang === "zh" ? "zh-CN" : "en";
    } else {
      const saved = localStorage.getItem("skydiving_lang");
      if (saved === "zh" || saved === "en") {
        document.documentElement.lang = saved === "zh" ? "zh-CN" : "en";
      }
    }
  } catch {}
})();

/* Comboboxes */
const primaryCombo = setupCombobox("primaryModel", "primaryModelList", () => lastFetchedModels.primary);
const secondaryCombo = setupCombobox("secondaryModel", "secondaryModelList", () => lastFetchedModels.secondary);
const voiceCombo = setupCombobox("voiceModel", "voiceModelList", () => lastFetchedModels.voice);

/* Text model events */
$("provider").addEventListener("change", () => {
  selectTextProvider($("provider").value, true);
});
$("toggleBaseUrlBtn").addEventListener("click", () => {
  setBaseUrlExpanded(!baseUrlExpanded);
});
$("baseUrl").addEventListener("input", () => {
  providerBaseDrafts[$("provider").value] = $("baseUrl").value;
  updateBaseUrlPreview();
  syncDirtyState();
});
$("primaryModel").addEventListener("input", () => {
  const cur = $("primaryModel").value.trim();
  if (!isPlaceholderModelVal(cur) || $("provider").value === "custom") {
    providerModelDrafts[$("provider").value] = cur;
  }
  renderModelChips($("provider").value);
  syncDirtyState();
});
$("primaryThinking").addEventListener("change", () => syncDirtyState());
$("apiKey").addEventListener("input", () => {
  updateFetchPrimaryButtonState();
  syncDirtyState();
});
$("secondaryProvider").addEventListener("change", () => {
  const prevSec = activeSecondaryProvider;
  const nextSec = $("secondaryProvider").value;
  if (prevSec && prevSec !== nextSec) {
    const prevM = ($("secondaryModel").value || "").trim();
    if (prevM && (!isPlaceholderModelVal(prevM) || prevSec === "custom")) {
      secondaryModelDrafts[prevSec] = prevM;
    }
  }
  activeSecondaryProvider = nextSec;
  const p = getProviderMeta(nextSec);
  lastFetchedModels.secondary = [];
  $("secondaryModelsCount").textContent = "支持在线拉取或手填";
  const draftM = secondaryModelDrafts[nextSec];
  if (draftM && (!isPlaceholderModelVal(draftM) || nextSec === "custom")) {
    $("secondaryModel").value = draftM;
  } else {
    $("secondaryModel").value = (p && nextSec !== "custom") ? (p.default_model || "") : "";
  }
  updateSecondaryKeyHint();
  syncDirtyState();
});
$("secondaryBaseUrl").addEventListener("input", () => syncDirtyState());
$("secondaryThinking").addEventListener("change", () => syncDirtyState());
$("secondaryApiKey").addEventListener("input", () => syncDirtyState());
$("secondaryModel").addEventListener("input", () => {
  const cur = $("secondaryModel").value.trim();
  if (!isPlaceholderModelVal(cur) || $("secondaryProvider").value === "custom") {
    secondaryModelDrafts[$("secondaryProvider").value] = cur;
  }
  syncDirtyState();
});
$("dualEnabled").addEventListener("change", () => {
  $("secondaryWrap").hidden = !$("dualEnabled").checked;
  syncDirtyState();
});
$("toggleKeyBtn").addEventListener("click", () => {
  const inp = $("apiKey");
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  $("toggleKeyBtn").textContent = show ? "隐藏" : "显示";
});
$("clearKeyBtn").addEventListener("click", async () => {
  const prov = $("provider").value;
  const ok = await confirmAction({
    title: "确认清除当前服务商 API Key？",
    message: "清除后将从本地 .env 移除该服务商密钥，其他标签页中未保存的修改不会被覆盖。",
    confirmLabel: "确认清除",
    cancelLabel: "取消",
    danger: true,
  });
  if (!ok) return;
  await withButtonLoading($("clearKeyBtn"), "清除中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ provider: prov, clear_api_key: true }),
      });
      appState = d;
      providers = d.providers || [];
      $("apiKey").value = "";
      updateKeyHintForProvider($("provider").value);
      updateFetchPrimaryButtonState();
      updateVoiceKeySourceUI();
      renderOpsPanel(d);
      renderHeaderPills(d);
      syncDirtyState();
      showToast("已清除当前服务商密钥");
    } catch (e) { showToast("清除失败: " + e.message); }
  }, () => updateKeyHintForProvider($("provider").value));
});
$("discardTextBtn").addEventListener("click", () => {
  if (!appState) return;
  renderTextPanel(appState);
  syncDirtyState();
  showToast("已放弃文本模型页的未保存修改");
});

async function fetchModelsFor(role) {
  const isSec = role === "secondary";
  const btn = $(isSec ? "fetchSecondaryBtn" : "fetchPrimaryBtn");
  const countEl = $(isSec ? "secondaryModelsCount" : "primaryModelsCount");
  await withButtonLoading(btn, "拉取中…", async () => {
    try {
      const payload = isSec
        ? {
            role: "secondary",
            provider: $("secondaryProvider").value,
            base_url: $("secondaryBaseUrl").value.trim(),
            api_key: isMaskedValue($("secondaryApiKey").value) ? "" : $("secondaryApiKey").value.trim(),
          }
        : {
            role: "primary",
            provider: $("provider").value,
            base_url: $("baseUrl").value.trim(),
            api_key: isMaskedValue($("apiKey").value) ? "" : $("apiKey").value.trim(),
          };
      const d = await api("/skydiving/ui/api/models", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      lastFetchedModels[role] = d.models || [];
      countEl.textContent = `已拉取 ${d.count} 个模型（${d.latency_ms} ms）`;
      showToast(`已拉取 ${d.count} 个模型`);
      (isSec ? secondaryCombo : primaryCombo).openAndShow();
    } catch (e) {
      const p = e.payload || {};
      countEl.textContent = `拉取失败：${p.error || e.message}`;
      if (!isSec) renderResultCard("textResult", { ok: false, status_code: p.status_code, endpoint: p.source_url, message: p.error || e.message, hint: p.hint, raw_detail: p.raw_detail }, "模型列表拉取失败");
      showToast("拉取模型失败");
    }
  }, () => {
    if (isSec) btn.disabled = false;
    else updateFetchPrimaryButtonState();
  });
}
$("fetchPrimaryBtn").addEventListener("click", () => fetchModelsFor("primary"));
$("fetchSecondaryBtn").addEventListener("click", () => fetchModelsFor("secondary"));

$("saveBtn").addEventListener("click", async () => {
  const rawKey = $("apiKey").value.trim();
  const rawSecKey = $("secondaryApiKey").value.trim();
  if (isMaskedValue(rawKey) || isMaskedValue(rawSecKey)) {
    renderResultCard("textResult", { ok: false, message: "检测到脱敏星号字符串，已阻止覆盖原有真实密钥。", hint: "请保持密钥框留空（保留原密钥），或粘贴完整的新密钥。" }, "阻止覆盖");
    return;
  }
  await withButtonLoading($("saveBtn"), "保存中…", async () => {
    try {
      const s = await api("/skydiving/ui/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: $("provider").value,
          base_url: $("baseUrl").value.trim(),
          primary_model: $("primaryModel").value.trim(),
          primary_thinking_level: $("primaryThinking").value,
          api_key: rawKey,
          dual_model_enabled: $("dualEnabled").checked,
          secondary_provider: $("secondaryProvider").value,
          secondary_base_url: $("secondaryBaseUrl").value.trim(),
          secondary_model: $("secondaryModel").value.trim(),
          secondary_thinking_level: $("secondaryThinking").value,
          secondary_api_key: rawSecKey,
        }),
      });
      renderState(s, "text");
      const warnText = (s.save_warnings && s.save_warnings.length) ? s.save_warnings.join("；") : "配置已写入配置文件与 .env，并立即热生效。";
      renderResultCard("textResult", { ok: true, message: "文本模型配置已保存", hint: warnText }, "已保存");
      showToast("已保存并热生效");
    } catch (e) {
      renderResultCard("textResult", { ok: false, message: "保存失败：" + e.message, hint: "请检查 Base URL、模型 ID 和思考档位是否合法。" }, "保存失败");
    }
  });
});

$("testTextBtn").addEventListener("click", async () => {
  await withButtonLoading($("testTextBtn"), "测试中…", async () => {
    try {
      const res = await api("/skydiving/ui/api/test-model", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: $("provider").value,
          base_url: $("baseUrl").value.trim(),
          model: $("primaryModel").value.trim(),
          thinking_level: $("primaryThinking").value,
          api_key: isMaskedValue($("apiKey").value) ? "" : $("apiKey").value.trim(),
        }),
      });
      renderResultCard("textResult", res, "文本模型测试");
      showToast(res.ok ? "文本模型连通成功" : "文本模型连接失败");
    } catch (e) {
      renderResultCard("textResult", { ok: false, message: "测试请求失败：" + e.message }, "测试失败");
    }
  });
});

/* Voice model events */
document.querySelectorAll("[data-voice-mode]").forEach(btn => {
  btn.addEventListener("click", () => {
    activeVoiceMode = btn.dataset.voiceMode;
    updateVoiceModeUI();
    syncDirtyState();
  });
});
document.querySelectorAll("[data-key-source]").forEach(btn => {
  btn.addEventListener("click", () => {
    activeKeySource = btn.dataset.keySource;
    updateVoiceKeySourceUI();
    syncDirtyState();
  });
});
$("voiceHost").addEventListener("input", () => {
  voicePresetDrafts[activeVoicePreset] = {
    ...(voicePresetDrafts[activeVoicePreset] || {}),
    host: $("voiceHost").value.trim(),
  };
  updateVoiceUrlDisplay();
  syncDirtyState();
});
$("voiceModel").addEventListener("input", () => {
  voicePresetDrafts[activeVoicePreset] = {
    ...(voicePresetDrafts[activeVoicePreset] || {}),
    model: $("voiceModel").value.trim(),
  };
  updateVoiceUrlDisplay();
  syncDirtyState();
});
$("voiceUrl").addEventListener("input", () => {
  if (activeVoicePreset === "custom") {
    voicePresetDrafts[activeVoicePreset] = {
      ...(voicePresetDrafts[activeVoicePreset] || {}),
      url: $("voiceUrl").value.trim(),
    };
    updateVoiceUrlDisplay();
    syncDirtyState();
  }
});
$("voiceApiKey").addEventListener("input", () => syncDirtyState());
$("toggleVoiceKeyBtn").addEventListener("click", () => {
  const inp = $("voiceApiKey");
  const show = inp.type === "password";
  inp.type = show ? "text" : "password";
  $("toggleVoiceKeyBtn").textContent = show ? "隐藏" : "显示";
});
$("clearVoiceKeyBtn").addEventListener("click", async () => {
  const ok = await confirmAction({
    title: "确认清除独立语音 API Key？",
    message: "清除后将从本地 .env 移除独立语音密钥，不会影响主文本模型及其他标签页中未保存的修改。",
    confirmLabel: "确认清除",
    cancelLabel: "取消",
    danger: true,
  });
  if (!ok) return;
  await withButtonLoading($("clearVoiceKeyBtn"), "清除中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clear_realtime_api_key: true }),
      });
      appState = d;
      providers = d.providers || [];
      $("voiceApiKey").value = "";
      updateVoiceKeySourceUI();
      renderOpsPanel(d);
      renderHeaderPills(d);
      syncDirtyState();
      showToast("已清除独立语音密钥");
    } catch (e) { showToast("清除失败: " + e.message); }
  });
});
$("discardVoiceBtn").addEventListener("click", () => {
  if (!appState) return;
  renderVoicePanel(appState);
  syncDirtyState();
  showToast("已放弃语音模型页的未保存修改");
});
$("copyVoiceUrlBtn").addEventListener("click", async () => {
  const txt = $("voiceUrl").value.trim();
  if (!txt) { showToast("没有可复制的端点地址"); return; }
  try {
    await navigator.clipboard.writeText(txt);
    showToast("已复制端点地址");
  } catch { showToast("浏览器不允许自动复制，请手动选择复制"); }
});

$("fetchVoiceBtn").addEventListener("click", async () => {
  await withButtonLoading($("fetchVoiceBtn"), "拉取中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/voice-models", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          preset: activeVoicePreset,
          host: $("voiceHost").value.trim(),
          upstream_url: $("voiceUrl").value.trim(),
          key_source: activeKeySource,
          api_key: isMaskedValue($("voiceApiKey").value) ? "" : $("voiceApiKey").value.trim(),
        }),
      });
      lastFetchedModels.voice = d.models || [];
      $("voiceModelsCount").textContent = d.source === "online"
        ? `已在线拉取 ${d.count} 个模型（语音模型已置顶，${d.latency_ms} ms）`
        : `已展示 ${d.count} 个推荐语音模型（${d.note || "可手填任意 ID"}）`;
      showToast(d.source === "online" ? `已拉取 ${d.count} 个模型` : "已加载预设语音模型");
      voiceCombo.openAndShow();
    } catch (e) {
      const p = e.payload || {};
      $("voiceModelsCount").textContent = `拉取失败：${p.error || e.message}`;
      renderResultCard("voiceResult", { ok: false, protocol: "模型列表", endpoint: p.source_url, status_code: p.status_code, message: p.error || e.message, hint: p.hint, raw_detail: p.raw_detail }, "语音模型拉取失败");
    }
  });
});

$("saveVoiceBtn").addEventListener("click", async () => {
  const rawRtKey = $("voiceApiKey").value.trim();
  if (isMaskedValue(rawRtKey)) {
    renderResultCard("voiceResult", { ok: false, message: "检测到脱敏星号字符串，已阻止覆盖独立语音密钥。", hint: "留空即可保持现有密钥不变。" }, "阻止覆盖");
    return;
  }
  await withButtonLoading($("saveVoiceBtn"), "保存中…", async () => {
    try {
      const s = await api("/skydiving/ui/api/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          voice_mode: activeVoiceMode,
          realtime_preset: activeVoicePreset,
          realtime_transport: activeVoiceTransport,
          realtime_host: cleanPastedUrl($("voiceHost").value),
          realtime_model: cleanPastedModel($("voiceModel").value),
          realtime_upstream_url: cleanPastedUrl($("voiceUrl").value),
          realtime_key_source: activeKeySource,
          realtime_api_key: activeKeySource === "custom" ? rawRtKey : "",
        }),
      });
      renderState(s, "voice");
      const warnText = (s.save_warnings && s.save_warnings.length) ? s.save_warnings.join("；") : "语音设置已保存并热重载至 Split-TLS 代理。";
      renderResultCard("voiceResult", { ok: true, message: "语音模型配置已保存", hint: warnText }, "已保存");
      showToast("语音设置已保存并热生效");
    } catch (e) {
      renderResultCard("voiceResult", { ok: false, message: "保存失败：" + e.message, hint: "请确认语音端点 URL 以 https://、http://、wss:// 或 ws:// 开头。" }, "保存失败");
    }
  });
});

if ($("setupBridgeBtn")) {
  $("setupBridgeBtn").addEventListener("click", async () => {
    await withButtonLoading($("setupBridgeBtn"), "安装语音桥接中…", async () => {
      try {
        const res = await api("/skydiving/ui/api/bridge-setup", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        });
        if (res.ok) {
          const s = await api("/skydiving/ui/api/state");
          appState = s;
          providers = s.providers || [];
          updateVoiceUrlDisplay();
          renderOpsPanel(s);
          renderHeaderPills(s);
          renderResultCard("voiceResult", { ok: true, message: `内置语音桥接已就绪（aiortc ${res.aiortc_version || ""}）`, hint: `隔离环境：${res.venv_dir || ""}` }, "桥接安装成功");
          showToast("内置语音桥接已启用");
        } else {
          renderResultCard("voiceResult", { ok: false, message: res.error || "安装失败" }, "桥接安装失败");
        }
      } catch (e) {
        renderResultCard("voiceResult", { ok: false, message: "安装请求失败：" + e.message }, "桥接安装失败");
      }
    });
  });
}

$("testVoiceBtn").addEventListener("click", async () => {
  await withButtonLoading($("testVoiceBtn"), "测试中…", async () => {
    try {
      const res = await api("/skydiving/ui/api/test-voice", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          voice_mode: activeVoiceMode,
          upstream_url: $("voiceUrl").value.trim(),
          model: $("voiceModel").value.trim(),
          key_source: activeKeySource,
          api_key: (activeKeySource === "custom" && !isMaskedValue($("voiceApiKey").value)) ? $("voiceApiKey").value.trim() : "",
        }),
      });
      renderResultCard("voiceResult", res, "语音连接测试");
      showToast(res.ok ? "语音连接测试通过" : "语音连接测试失败");
    } catch (e) {
      renderResultCard("voiceResult", { ok: false, message: "测试请求失败：" + e.message }, "测试失败");
    }
  });
});

/* Ops events */
function setOpsBanner(elId, tone, title, desc) {
  const el = $(elId);
  if (!el) return;
  el.hidden = false;
  el.className = "ops-banner " + (tone || "info");
  el.textContent = "";
  const b = document.createElement("b");
  b.textContent = title;
  el.appendChild(b);
  if (desc) {
    const sp = document.createElement("span");
    sp.textContent = desc;
    el.appendChild(sp);
  }
}

function renderE2EResult(d) {
  const list = $("e2eList");
  list.textContent = "";
  const sum = d.summary || { pass: 0, warn: 0, fail: 0, total: 0 };
  const pill = $("e2eOverallPill");
  if (d.overall === "pass") {
    setPill(pill, "ok", `全部通过 (${sum.pass}/${sum.total})`);
    setOpsBanner("opsHealthBanner", "ok", "全部检查通过，连接链路正常", `共检查 ${sum.total} 项，所有环节均已就绪。`);
  } else if (d.overall === "warn") {
    setPill(pill, "warn", `基本就绪 (${sum.warn} 项提示)`);
    setOpsBanner("opsHealthBanner", "warn", "基本就绪，存在少量可选提示", `${sum.pass} 项通过，${sum.warn} 项提示，可按下方建议按需优化。`);
  } else {
    setPill(pill, "danger", `需修复 (${sum.fail} 项未通过)`);
    setOpsBanner("opsHealthBanner", "danger", `发现 ${sum.fail} 项需要修复`, `${sum.pass} 项通过，${sum.warn} 项提示，${sum.fail} 项未就绪；请按下方建议逐项处理。`);
  }

  (d.checks || []).forEach(ch => {
    const st = ch.status === "pass" ? "pass" : (ch.status === "warn" ? "warn" : "fail");
    const row = document.createElement("div");
    row.className = "e2e-row " + st;

    const badge = document.createElement("span");
    badge.className = "pill " + (st === "pass" ? "ok" : (st === "warn" ? "warn" : "danger"));
    badge.textContent = st === "pass" ? "通过" : (st === "warn" ? "提示" : "需修复");

    const body = document.createElement("div");
    body.className = "e2e-body";

    const title = document.createElement("div");
    title.className = "e2e-title";
    title.textContent = ch.label || ch.id;
    body.appendChild(title);

    const summary = document.createElement("div");
    summary.className = "e2e-summary";
    summary.textContent = ch.summary || "";
    body.appendChild(summary);

    if (ch.hint && st !== "pass") {
      const hint = document.createElement("div");
      hint.className = "e2e-hint";
      hint.textContent = "修复建议：" + ch.hint;
      body.appendChild(hint);
    }

    row.appendChild(badge);
    row.appendChild(body);
    list.appendChild(row);
  });
}

$("e2eCheckBtn").addEventListener("click", async () => {
  await withButtonLoading($("e2eCheckBtn"), "检查中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/e2e-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      renderE2EResult(d);
      $("output").textContent = JSON.stringify(d, null, 2);
      showToast(d.overall === "pass" ? "健康检查全部通过" : (d.overall === "warn" ? "检查完成，存在少量提示" : "发现未就绪环节，请按建议修复"));
    } catch (e) {
      setPill($("e2eOverallPill"), "danger", "检查失败");
      setOpsBanner("opsHealthBanner", "danger", "健康检查执行失败", e.message);
      $("output").textContent = "健康检查失败: " + e.message;
      showToast("健康检查失败");
    }
  });
});

$("refreshStateBtn").addEventListener("click", async () => {
  await withButtonLoading($("refreshStateBtn"), "刷新中…", async () => {
    try {
      const s = await api("/skydiving/ui/api/state");
      renderState(s, "clean");
      showToast((dirtyTabs.text || dirtyTabs.voice) ? "状态已刷新（已保留未保存的编辑）" : "状态已刷新");
    } catch (e) {
      $("output").textContent = "刷新状态失败: " + e.message;
      showToast("刷新失败: " + e.message);
    }
  });
});

$("rollbackBtn").addEventListener("click", async () => {
  const ok = await confirmAction({
    title: "确认回滚 Hosts 接管？",
    message: "回滚将恢复系统 Hosts 文件至接管前快照，并停止本地域名接管。未保存的模型表单编辑不会被覆盖。",
    confirmLabel: "确认回滚",
    cancelLabel: "取消",
    danger: true,
  });
  if (!ok) return;
  await withButtonLoading($("rollbackBtn"), "回滚中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/rollback", { method: "POST" });
      $("output").textContent = JSON.stringify(d, null, 2);
      const statusTxt = d.status || "已完成";
      setOpsBanner("opsActionBanner", "ok", "Hosts 回滚已完成", `执行结果：${statusTxt}。如需重新接管流量，请再次启动 Skydiving。`);
      showToast("Hosts 回滚已完成");
      api("/skydiving/ui/api/state").then(s => renderState(s, "clean")).catch(() => {});
    } catch (e) {
      setOpsBanner("opsActionBanner", "danger", "Hosts 回滚失败", e.message);
      $("output").textContent = "回滚失败: " + e.message;
      showToast("回滚失败: " + e.message);
    }
  });
});

$("checkUpdateBtn").addEventListener("click", async () => {
  await withButtonLoading($("checkUpdateBtn"), "检查中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/update");
      $("output").textContent = JSON.stringify(d, null, 2);
      if (d.update_available) {
        $("updateStatus").textContent = `发现新版本：v${d.latest_version}（当前 v${d.current_version}）`;
        setOpsBanner("opsActionBanner", "info", `发现新版本 v${d.latest_version}`, `当前版本 v${d.current_version}，可点击「一键更新」升级。`);
        showToast(`发现新版本 v${d.latest_version}`);
      } else if (d.status === "ok") {
        $("updateStatus").textContent = `已是最新版本：v${d.current_version}`;
        setOpsBanner("opsActionBanner", "ok", `已是最新版本 v${d.current_version}`, "当前无需更新。");
        showToast("已是最新版本");
      } else {
        $("updateStatus").textContent = `检查失败：${d.error || d.status}`;
        setOpsBanner("opsActionBanner", "warn", "未能完成版本检查", d.error || d.status || "请检查网络连接后重试。");
        showToast("检查更新失败");
      }
    } catch (e) {
      setOpsBanner("opsActionBanner", "danger", "检查更新失败", e.message);
      $("output").textContent = "检查更新失败: " + e.message;
      showToast("检查更新失败");
    }
  });
});

$("updateBtn").addEventListener("click", async () => {
  const ok = await confirmAction({
    title: "确认执行一键更新？",
    message: "将下载并应用最新版本的 Skydiving，更新完成后需要重启服务才能生效。",
    confirmLabel: "确认更新",
    cancelLabel: "取消",
    danger: false,
  });
  if (!ok) return;
  await withButtonLoading($("updateBtn"), "更新中…", async () => {
    try {
      const d = await api("/skydiving/ui/api/update", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ dry_run: false }),
      });
      $("output").textContent = JSON.stringify(d, null, 2);
      if (d.status === "updated") {
        $("updateStatus").textContent = `已更新至 v${d.updated_to}，请重启 Skydiving`;
        setOpsBanner("opsActionBanner", "ok", `已更新至 v${d.updated_to}`, "请重启 Skydiving 服务以启用新版本。");
        showToast(`已更新至 v${d.updated_to}`);
      } else {
        $("updateStatus").textContent = `更新状态：${d.status}`;
        setOpsBanner("opsActionBanner", "info", "更新执行完成", `状态：${d.status || "已完成"}`);
        showToast(`更新状态：${d.status || "已完成"}`);
      }
    } catch (e) {
      setOpsBanner("opsActionBanner", "danger", "更新失败", e.message);
      $("output").textContent = "更新失败: " + e.message;
      showToast("更新失败");
    }
  });
});

$("copyLogBtn").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("output").textContent);
    showToast("已复制诊断 JSON");
  } catch { showToast("无法自动复制"); }
});

if ($("caTrustBtn")) {
  $("caTrustBtn").addEventListener("click", async () => {
    await withButtonLoading($("caTrustBtn"), "准备并信任中…", async () => {
      try {
        const d = await api("/skydiving/ui/api/ca-trust", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "user" }),
        });
        $("output").textContent = JSON.stringify(d, null, 2);
        setOpsBanner("opsActionBanner", "ok", "本地 Root CA 已就绪并受系统信任", "证书校验通过，可以继续开启流量接管。");
        showToast("本地 CA 已就绪并信任");
        api("/skydiving/ui/api/state").then(s => renderState(s, "clean")).catch(() => {});
      } catch (e) {
        const p = e.payload || {};
        $("output").textContent = JSON.stringify(p && Object.keys(p).length ? p : { error: e.message }, null, 2);
        setOpsBanner("opsActionBanner", "warn", "本地 CA 信任未自动完成", p.error || e.message || "请在系统弹窗中确认信任，或查看下方技术详情。");
        showToast("CA 信任未完成");
      }
    });
  });
}

if ($("startRoutingBtn")) {
  $("startRoutingBtn").addEventListener("click", async () => {
    const ok = await confirmAction({
      title: "确认开启流量接管？",
      message: "将准备本地证书并请求一次系统管理员授权，以启用端口转发和 Hosts 接管。停止时可一键完整还原。",
      confirmLabel: "开启接管",
      cancelLabel: "取消",
      danger: false,
    });
    if (!ok) return;
    await withButtonLoading($("startRoutingBtn"), "开启中…", async () => {
      try {
        const d = await api("/skydiving/ui/api/routing/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        });
        $("output").textContent = JSON.stringify(d, null, 2);
        setOpsBanner("opsActionBanner", "ok", "流量接管已开启", "现在可以打开 ChatGPT / Skydive 使用自定义模型。");
        showToast("流量接管已开启");
        api("/skydiving/ui/api/state").then(s => renderState(s, "clean")).catch(() => {});
      } catch (e) {
        const p = e.payload || {};
        $("output").textContent = JSON.stringify(p && Object.keys(p).length ? p : { error: e.message }, null, 2);
        setOpsBanner("opsActionBanner", "danger", "开启流量接管未完成", p.error || e.message || "授权已取消或执行失败。");
        showToast("开启流量接管失败");
      }
    }, () => {
      if (appState) renderOpsPanel(appState);
    });
  });
}

if ($("stopRoutingBtn")) {
  $("stopRoutingBtn").addEventListener("click", async () => {
    const ok = await confirmAction({
      title: "确认停止接管并恢复网络？",
      message: "将停止端口转发并字节级还原系统 Hosts 文件。未保存的模型表单编辑不会被覆盖。",
      confirmLabel: "停止并恢复",
      cancelLabel: "取消",
      danger: true,
    });
    if (!ok) return;
    await withButtonLoading($("stopRoutingBtn"), "恢复中…", async () => {
      try {
        const d = await api("/skydiving/ui/api/routing/stop", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({}),
        });
        $("output").textContent = JSON.stringify(d, null, 2);
        setOpsBanner("opsActionBanner", "ok", "已停止流量接管并恢复网络", "系统 Hosts 与端口转发规则已还原。");
        showToast("已恢复网络设置");
        api("/skydiving/ui/api/state").then(s => renderState(s, "clean")).catch(() => {});
      } catch (e) {
        const p = e.payload || {};
        $("output").textContent = JSON.stringify(p && Object.keys(p).length ? p : { error: e.message }, null, 2);
        setOpsBanner("opsActionBanner", "danger", "恢复网络未完成", p.error || e.message || "授权已取消或执行失败。");
        showToast("恢复网络失败");
      }
    }, () => {
      if (appState) renderOpsPanel(appState);
    });
  });
}

const initialHashTab = applyHashTab();
api("/skydiving/ui/api/state").then(s => {
  renderState(s, "all");
  if (initialHashTab === "ops" && $("e2eCheckBtn")) {
    $("e2eCheckBtn").click();
  }
}).catch(e => {
  $("output").textContent = "读取状态失败: " + e.message;
});
</script>
</body>
</html>
"""
