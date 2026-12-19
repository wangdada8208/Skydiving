"""Zero-dependency local Control Panel & Settings Web UI (loopback-only)."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .config import SkydivingConfig, parse_realtime_url

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def is_loopback_origin(origin: str | None) -> bool:
    """Reject cross-origin browser requests from non-loopback sites (CSRF protection)."""
    if not origin:
        return True
    parsed = urlparse(origin.strip())
    return parsed.scheme in ("http", "https") and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


def mask_secret(value: str) -> str:
    val = (value or "").strip()
    if not val:
        return ""
    return f"****{val[-4:]}" if len(val) >= 8 else "****"


def read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def write_env_key(path: Path, key: str, value: str) -> None:
    """Atomically upsert one key in a local .env file with mode 0600 on POSIX."""
    if not key or not key.replace("_", "").isalnum():
        raise ValueError(f"invalid env key: {key!r}")
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    prefix = f"{key}="
    replaced = False
    new_lines: list[str] = []
    for ln in lines:
        if ln.strip().startswith(prefix):
            new_lines.append(f"{key}={value}")
            replaced = True
        else:
            new_lines.append(ln)
    if not replaced:
        new_lines.append(f"{key}={value}")
    data = ("\n".join(new_lines) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.skydiving.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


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
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".skydiving.toml.", dir=str(path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(("\n".join(lines) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def build_ui_state(
    cfg: SkydivingConfig,
    *,
    env_path: Path,
    trace_stats: dict[str, Any],
    pool_stats: dict[str, int],
    route_status: dict[str, Any],
) -> dict[str, Any]:
    """Build secret-free Control Panel state (returns masked hints, NEVER raw keys)."""
    env_vals = {**read_env_file(env_path), **os.environ}
    primary = cfg.dual_model.primary
    p_cfg = cfg.providers[primary.provider]
    key_name = p_cfg.api_key_env
    raw_key = env_vals.get(key_name, "").strip() if key_name else ""
    rt_env_name = cfg.realtime.api_key_env or "SKYDIVING_REALTIME_API_KEY"
    rt_raw_key = env_vals.get(rt_env_name, "").strip()
    return {
        "provider": primary.provider,
        "base_url": primary.base_url_override or p_cfg.base_url,
        "api_key_env": key_name,
        "api_key_set": True if not key_name else bool(raw_key),
        "api_key_hint": mask_secret(raw_key),
        "primary_model": primary.model,
        "dual_model_enabled": cfg.dual_model.enabled,
        "secondary_model": cfg.dual_model.secondary.model,
        "voice_mode": cfg.realtime.voice_mode,
        "realtime_upstream_url": cfg.realtime.upstream_url,
        "realtime_model": cfg.realtime.model or parse_realtime_url(cfg.realtime.upstream_url)["model"],
        "realtime_parsed": parse_realtime_url(cfg.realtime.upstream_url),
        "realtime_api_key_env": rt_env_name,
        "realtime_api_key_set": bool(rt_raw_key),
        "realtime_api_key_hint": mask_secret(rt_raw_key),
        "providers": [
            {"name": n, "kind": p.kind, "base_url": p.base_url, "api_key_env": p.api_key_env}
            for n, p in cfg.providers.items()
        ],
        "trace": trace_stats,
        "connection_pool": pool_stats,
        "routing": route_status,
    }


def apply_ui_config_update(
    cfg: SkydivingConfig,
    body: dict[str, Any],
    *,
    config_path: Path,
    env_path: Path,
) -> None:
    provider = str(body.get("provider", cfg.dual_model.primary.provider)).strip()
    if provider not in cfg.providers:
        raise ValueError(f"unknown provider: '{provider}'")
    cfg.dual_model.primary.provider = provider
    if "primary_model" in body:
        m = str(body["primary_model"]).strip()
        if not m:
            raise ValueError("primary_model must not be empty")
        cfg.dual_model.primary.model = m
    if "base_url" in body:
        u = str(body["base_url"]).strip()
        if u:
            cfg.providers[provider].base_url = u
            cfg.dual_model.primary.base_url_override = ""
    if "dual_model_enabled" in body:
        cfg.dual_model.enabled = bool(body["dual_model_enabled"])
    if "secondary_model" in body:
        sm = str(body["secondary_model"]).strip()
        if sm:
            cfg.dual_model.secondary.model = sm
    if "voice_mode" in body:
        vm = str(body["voice_mode"]).strip().lower()
        if vm in ("off", "auto", "webrtc_upstream"):
            cfg.realtime.voice_mode = vm
    if "realtime_upstream_url" in body:
        cfg.realtime.upstream_url = str(body["realtime_upstream_url"]).strip()
    if "realtime_model" in body:
        cfg.realtime.model = str(body["realtime_model"]).strip()
    if "realtime_api_key_env" in body:
        rke = str(body["realtime_api_key_env"]).strip()
        if rke:
            cfg.realtime.api_key_env = rke
    cfg.validate()
    write_toml_config(config_path, cfg)

    api_key = str(body.get("api_key", "")).strip()
    key_env = cfg.providers[provider].api_key_env
    if api_key and key_env:
        write_env_key(env_path, key_env, api_key)
        os.environ[key_env] = api_key

    rt_key = str(body.get("realtime_api_key", "")).strip()
    rt_key_env = cfg.realtime.api_key_env or "SKYDIVING_REALTIME_API_KEY"
    if rt_key and rt_key_env:
        write_env_key(env_path, rt_key_env, rt_key)
        os.environ[rt_key_env] = rt_key


UI_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Skydiving 控制面板</title>
<style>
  :root {
    --bg: #f5f7fa; --card: #ffffff; --text: #111827; --muted: #6b7280;
    --border: #e5e7eb; --accent: #2563eb; --accent-fg: #ffffff; --ok: #059669; --warn: #d97706;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f172a; --card: #1e293b; --text: #f1f5f9; --muted: #94a3b8;
      --border: #334155; --accent: #3b82f6; --accent-fg: #ffffff; --ok: #10b981; --warn: #f59e0b;
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif; background: var(--bg); color: var(--text); padding: 24px 16px; }
  .wrap { max-width: 720px; margin: 0 auto; display: grid; gap: 16px; }
  h1 { margin: 0; font-size: 20px; display: flex; align-items: center; justify-content: space-between; }
  .badge { font-size: 12px; font-weight: 600; padding: 3px 10px; border-radius: 999px; background: color-mix(in srgb, var(--ok) 15%, transparent); color: var(--ok); }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; display: grid; gap: 12px; }
  label { display: grid; gap: 6px; font-size: 13px; color: var(--muted); }
  input, select { width: 100%; padding: 9px 11px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 14px; }
  .row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
  .toggle { display: flex; align-items: center; gap: 8px; color: var(--text); font-size: 14px; cursor: pointer; }
  .toggle input { width: auto; }
  .actions { display: flex; flex-wrap: wrap; gap: 10px; }
  button { padding: 9px 16px; border-radius: 8px; border: 1px solid var(--border); background: var(--card); color: var(--text); font-size: 14px; font-weight: 500; cursor: pointer; }
  button.primary { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; font-size: 13px; }
  .stat { background: var(--bg); border-radius: 8px; padding: 10px; }
  .stat b { display: block; font-size: 15px; margin-top: 2px; }
  pre { margin: 0; padding: 12px; border-radius: 8px; background: var(--bg); font-size: 12px; overflow: auto; max-height: 220px; border: 1px solid var(--border); }
  .hint { font-size: 12px; color: var(--muted); }
</style>
</head>
<body>
<div class="wrap">
  <h1><span>Skydiving 控制面板</span><span class="badge" id="statusBadge">已就绪</span></h1>

  <div class="card">
    <div class="row">
      <label>提供商 (Provider)
        <select id="provider"></select>
      </label>
      <label>主模型 (Primary Model)
        <input id="primaryModel" placeholder="your-primary-model">
      </label>
    </div>
    <label>API Base URL
      <input id="baseUrl" placeholder="https://api.example.com/v1">
    </label>
    <label>API Key（仅写入本地 .env 权限 0600，绝不回显明文）
      <input id="apiKey" type="password" autocomplete="off" placeholder="输入新密钥以保存/更新">
      <span class="hint" id="keyHint">未检测到密钥</span>
    </label>
    <label class="toggle"><input type="checkbox" id="dualEnabled"> 启用可选双模型路由（Secondary）</label>
    <label id="secondaryWrap" style="display:none">副模型 (Secondary Model)
      <input id="secondaryModel" placeholder="your-secondary-model">
    </label>
    <div class="actions">
      <button class="primary" id="saveBtn">保存设置</button>
      <button id="doctorBtn">运行诊断 (Doctor)</button>
      <button id="rollbackBtn">回滚 Hosts</button>
      <button id="checkUpdateBtn">检查更新</button>
      <button id="updateBtn">一键更新</button>
    </div>
  </div>

  <div class="card">
    <div class="stats">
      <div class="stat">连接池复用<b id="poolHits">-</b></div>
      <div class="stat">丢弃轨迹数<b id="traceDrops">-</b></div>
      <div class="stat">Hosts 状态<b id="routeState">-</b></div>
    </div>
    <div class="hint" id="updateStatus">版本检查：未执行</div>
    <pre id="output">等待操作...</pre>
  </div>
</div>
<script>
const $ = id => document.getElementById(id);
let providers = [];

function render(s) {
  providers = s.providers || [];
  const sel = $("provider");
  if (!sel.options.length) {
    providers.forEach(p => {
      const o = document.createElement("option");
      o.value = p.name; o.textContent = `${p.name} (${p.kind})`;
      sel.appendChild(o);
    });
  }
  sel.value = s.provider;
  $("primaryModel").value = s.primary_model || "";
  $("baseUrl").value = s.base_url || "";
  $("dualEnabled").checked = !!s.dual_model_enabled;
  $("secondaryModel").value = s.secondary_model || "";
  $("secondaryWrap").style.display = s.dual_model_enabled ? "grid" : "none";
  $("keyHint").textContent = s.api_key_env
    ? (s.api_key_set ? `已配置 (${s.api_key_env}: ${s.api_key_hint || "****"})` : `未配置 (${s.api_key_env})`)
    : "当前提供商无需 API Key";
  $("poolHits").textContent = (s.connection_pool && s.connection_pool.pool_hits) ?? 0;
  $("traceDrops").textContent = (s.trace && s.trace.dropped_events) ?? 0;
  $("routeState").textContent = (s.routing && s.routing.journal_state) || "none";
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || r.statusText);
  return d;
}

$("provider").addEventListener("change", () => {
  const p = providers.find(x => x.name === $("provider").value);
  if (p) $("baseUrl").value = p.base_url;
});
$("dualEnabled").addEventListener("change", () => {
  $("secondaryWrap").style.display = $("dualEnabled").checked ? "grid" : "none";
});
$("saveBtn").addEventListener("click", async () => {
  try {
    const s = await api("/skydiving/ui/api/config", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        provider: $("provider").value,
        base_url: $("baseUrl").value,
        primary_model: $("primaryModel").value,
        api_key: $("apiKey").value,
        dual_model_enabled: $("dualEnabled").checked,
        secondary_model: $("secondaryModel").value
      })
    });
    $("apiKey").value = "";
    render(s);
    $("output").textContent = "已保存配置并写入本地 .env（密钥已脱敏隐藏）。";
  } catch (e) { $("output").textContent = "保存失败: " + e.message; }
});
$("doctorBtn").addEventListener("click", async () => {
  try {
    const d = await api("/skydiving/ui/api/doctor", {method: "POST"});
    $("output").textContent = JSON.stringify(d, null, 2);
  } catch (e) { $("output").textContent = "诊断失败: " + e.message; }
});
$("rollbackBtn").addEventListener("click", async () => {
  try {
    const d = await api("/skydiving/ui/api/rollback", {method: "POST"});
    $("output").textContent = JSON.stringify(d, null, 2);
  } catch (e) { $("output").textContent = "回滚失败: " + e.message; }
});
$("checkUpdateBtn").addEventListener("click", async () => {
  try {
    const d = await api("/skydiving/ui/api/update");
    $("updateStatus").textContent = d.update_available
      ? `发现新版本：v${d.latest_version}（当前 v${d.current_version}）`
      : (d.status === "ok" ? `已是最新版本：v${d.current_version}` : `检查失败：${d.error || d.status}`);
    $("output").textContent = JSON.stringify(d, null, 2);
  } catch (e) { $("output").textContent = "检查更新失败: " + e.message; }
});
$("updateBtn").addEventListener("click", async () => {
  try {
    const d = await api("/skydiving/ui/api/update", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({dry_run: false})
    });
    $("updateStatus").textContent = d.status === "updated"
      ? `已更新至 v${d.updated_to}，请重启 Skydiving`
      : `更新状态：${d.status}`;
    $("output").textContent = JSON.stringify(d, null, 2);
  } catch (e) { $("output").textContent = "更新失败: " + e.message; }
});
api("/skydiving/ui/api/state").then(render).catch(e => { $("output").textContent = e.message; });
</script>
</body>
</html>
"""
