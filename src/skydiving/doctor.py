"""Cross-platform healthcheck and full-chain Skydive diagnostics (`skydiving doctor` / `e2e-check`)."""

from __future__ import annotations

import http.client
import json
import os
import platform
import shutil
import socket
import ssl
import sys
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .certs import inspect_ca_cert, inspect_leaf_cert, verify_cert_chain, verify_cert_system_trust
from .config import (
    MODEL_THINKING_RULES,
    SkydivingConfig,
    is_placeholder_model,
    is_placeholder_secret,
    is_placeholder_url,
    load_effective_env,
    resolve_realtime_dialect,
    slot_api_key_env,
    slot_base_url,
)
from .dns_bypass import detect_https_proxy, resolve_real_ips
from .forwarder import default_forwarder_pid_file, forwarder_status, probe_tcp_port
from .platform_ops import (
    default_ca_cert_path, default_config_dir, default_hosts_file, default_state_dir,
    default_trace_dir, detect_skydive_install, is_admin, normalize_platform,
)
from .redaction import redact_text
from .routes import TransactionalRouteManager
from .skydive_bridge import probe_bridge_capabilities


def _probe_tls_healthz(
    connect_host: str,
    port: int,
    server_name: str,
    ca_cert_path: Path | None,
    *,
    timeout: float = 2.0,
) -> dict[str, Any]:
    if not probe_tcp_port(connect_host, port, timeout=min(1.0, timeout)):
        return {"tcp_open": False, "tls_ok": False, "ok": False, "error": f"{connect_host}:{port} is not accepting TCP connections"}
    if ca_cert_path is None or not ca_cert_path.is_file():
        return {"tcp_open": True, "tls_ok": False, "ok": False, "error": "local CA cert missing; cannot verify TLS handshake"}
    try:
        ctx = ssl.create_default_context(cafile=str(ca_cert_path))
        raw = socket.create_connection((connect_host, port), timeout=timeout)
        try:
            tls_sock = ctx.wrap_socket(raw, server_hostname=server_name)
        except Exception as exc:
            raw.close()
            return {"tcp_open": True, "tls_ok": False, "ok": False, "error": f"TLS handshake failed: {exc}"}
        conn = http.client.HTTPConnection(server_name, port, timeout=timeout)
        conn.sock = tls_sock
        try:
            conn.request("GET", "/healthz", headers={"Host": server_name, "Connection": "close"})
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                return {"tcp_open": True, "tls_ok": True, "ok": False, "status_code": resp.status, "error": f"unexpected HTTP {resp.status}"}
            payload = json.loads(body) if body else {}
            is_bridge = isinstance(payload, dict) and payload.get("protocol") == "skydive-v1"
            return {
                "tcp_open": True,
                "tls_ok": True,
                "ok": is_bridge,
                "status_code": resp.status,
                "protocol": payload.get("protocol", "") if isinstance(payload, dict) else "",
                "service": payload.get("service", "") if isinstance(payload, dict) else "",
                "error": "" if is_bridge else "endpoint responded 200 but not skydiving-split-tls",
            }
        finally:
            conn.close()
    except Exception as exc:
        return {"tcp_open": True, "tls_ok": False, "ok": False, "error": redact_text(str(exc))}


def run_skydive_e2e_check(
    config: SkydivingConfig,
    *,
    target_host: str | None = None,
    forward_port: int = 443,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
    dns_servers: list[tuple[str, int]] | list[str] | None = None,
    allow_doh: bool = True,
) -> dict[str, Any]:
    """Run live full-chain Skydive diagnostics covering every hop without leaking secrets."""
    plat = normalize_platform(platform_name)
    is_win = plat == "win32"
    if env is None:
        env_map, _ = load_effective_env(config_path, base_env=os.environ, platform_name=plat)
    else:
        env_map = dict(env)

    hosts_str = default_hosts_file("win32", env_map) if is_win and config.routing.hosts_file == "/etc/hosts" else config.routing.hosts_file
    ca_str = default_ca_cert_path("win32", env_map) if is_win and config.routing.ca_cert_path.startswith("~") else config.routing.ca_cert_path
    ca_p = Path(ca_str).expanduser()
    host = (target_host or (config.server.target_hosts[0] if config.server.target_hosts else "chatgpt.com")).strip().lower().rstrip(".")
    leaf_p = ca_p.parent / f"{host}.pem"

    checks: list[dict[str, Any]] = []

    def _add(cid: str, label: str, status: str, summary: str, *, detail: str = "", hint: str = "") -> None:
        checks.append({
            "id": cid,
            "label": label,
            "status": status,  # pass | warn | fail
            "summary": summary,
            "detail": detail,
            "hint": hint,
        })

    # 1. Local Root CA cert
    ca_info = inspect_ca_cert(ca_p)
    if not ca_info.get("exists"):
        _add("ca_cert", "本地 Root CA 证书", "fail", "尚未生成 CA 证书", detail=str(ca_p), hint="在菜单栏点击「生成并信任本地 CA 证书」或运行 skydiving ca-init。")
    elif ca_info.get("apple_tls_ok"):
        _add("ca_cert", "本地 Root CA 证书", "pass", f"有效（{ca_info.get('signature_algorithm', 'SHA-256')} · v{ca_info.get('version')}）", detail=f"路径: {ca_p} | 到期: {ca_info.get('not_after')}")
    else:
        _add("ca_cert", "本地 Root CA 证书", "fail", "CA 证书存在但未通过规范校验", detail="; ".join(ca_info.get("issues", [])), hint="建议备份旧证书后重新生成本地 CA 并在系统钥匙串中信任。")

    # 2. Leaf cert (SAN / EKU / SHA-256 / <=398d / chain)
    leaf_info = inspect_leaf_cert(leaf_p, expected_host=host)
    chain_ok = verify_cert_chain(leaf_p, ca_p) if (leaf_p.is_file() and ca_p.is_file()) else False
    if not leaf_info.get("exists"):
        _add("leaf_cert", f"叶子证书（{host}）", "fail", "尚未生成域名叶子证书", detail=str(leaf_p), hint="点击「生成并信任本地 CA 证书」或启动服务会自动签发。")
    elif leaf_info.get("apple_tls_ok") and chain_ok:
        _add(
            "leaf_cert",
            f"叶子证书（{host}）",
            "pass",
            f"符合 Apple TLS 规范（{leaf_info.get('validity_days')}天 · SAN/EKU 完备）",
            detail=f"SAN: {', '.join(leaf_info.get('san_dns', []))} | 到期: {leaf_info.get('not_after')}",
        )
    else:
        issues = list(leaf_info.get("issues", []))
        if not chain_ok:
            issues.append("叶子证书无法验证至当前本地 CA")
        _add("leaf_cert", f"叶子证书（{host}）", "fail", "叶子证书不符合 Apple TLS 要求", detail="; ".join(issues), hint="重新运行 skydiving ca-init（会自动重签不合规叶子证书）。")

    # 3. OS trust store check
    trust_target = leaf_p if leaf_p.is_file() else ca_p
    trust = verify_cert_system_trust(
        trust_target,
        host=host if trust_target == leaf_p else None,
        platform_name=plat,
    )
    if trust.get("trusted") is True:
        _add("ca_trust", "系统证书信任状态", "pass", "系统已信任本地 CA 与域名证书", detail=trust.get("detail", ""))
    elif trust.get("trusted") is False:
        if plat == "win32":
            trust_hint = "在 PowerShell 运行 skydiving ca-trust --apply --scope user（当前用户免提权）或以管理员身份运行 skydiving ca-trust --apply --scope machine。"
        elif plat == "linux":
            trust_hint = "以 root/sudo 运行 sudo skydiving ca-trust --apply 将本地 Root CA 安装到系统信任库。"
        else:
            trust_hint = "在 macOS 菜单栏点击「生成并信任本地 CA 证书」或「一键接管流量」导入 macOS 钥匙串（或在终端运行 sudo /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <CA路径>）。"
        _add(
            "ca_trust",
            "系统证书信任状态",
            "fail",
            "系统尚未信任本地 CA（Skydive TLS 握手会被拒绝）",
            detail=trust.get("detail") or trust.get("reason", ""),
            hint=trust_hint,
        )
    else:
        _add("ca_trust", "系统证书信任状态", "warn", f"未能完成系统信任校验（{plat}）", detail=trust.get("reason", ""), hint="请确认系统证书工具（security / certutil / openssl）可用并已信任本地根证书。")

    # 4. /etc/hosts takeover
    mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir, hosts_file=hosts_str, pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file, target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port, socks5_port=config.server.socks5_port,
        ca_cert_path=ca_str, target_platform=plat,
    )
    rt_status = mgr.status()
    hosts_p = Path(hosts_str).expanduser()
    hosts_text = hosts_p.read_text(encoding="utf-8", errors="replace") if hosts_p.is_file() else ""
    host_mapped = rt_status.get("has_managed_block") and (f"127.0.0.1 {host}" in hosts_text)
    if host_mapped:
        _add("hosts_route", "Hosts 域名接管", "pass", f"已将 {host} 指向回环 127.0.0.1 / ::1", detail=f"{hosts_str} | journal={rt_status.get('journal_state')}")
    elif rt_status.get("has_managed_block"):
        _add("hosts_route", "Hosts 域名接管", "warn", f"存在接管块，但未包含 {host}", detail=hosts_str, hint="点击「一键接管流量」重写最新目标域名。")
    else:
        _add("hosts_route", "Hosts 域名接管", "fail", "尚未写入 Hosts 接管记录", detail=hosts_str, hint="在菜单栏点击「一键接管流量（信任 CA + Hosts + 443 转发）」。")

    # 5. Split-TLS (:8443) live TLS handshake
    tls_port = config.server.split_tls_port
    tls_probe = _probe_tls_healthz("127.0.0.1", tls_port, host, ca_p if ca_p.is_file() else None)
    if tls_probe["ok"]:
        _add("split_tls_port", f"Split-TLS 服务（127.0.0.1:{tls_port}）", "pass", "TLS 握手与 /healthz 协议响应正常", detail=f"protocol={tls_probe.get('protocol')}")
    elif tls_probe["tcp_open"]:
        _add("split_tls_port", f"Split-TLS 服务（127.0.0.1:{tls_port}）", "fail", "端口已监听但 TLS/协议检查失败", detail=tls_probe.get("error", ""), hint="查看 ~/Library/Logs/Skydiving/service.log 排查证书或端口冲突。")
    else:
        _add("split_tls_port", f"Split-TLS 服务（127.0.0.1:{tls_port}）", "fail", f"127.0.0.1:{tls_port} 未监听", detail=tls_probe.get("error", ""), hint="请在菜单栏点击「启动服务」，并查看 service.log 确认 Split-TLS 启动成功。")

    # 6. 443 -> 8443 loopback forwarder + live TLS handshake
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)
    fwd_stat = forwarder_status(pid_file=fwd_pid_file, listen_port=forward_port, target_port=tls_port)
    fwd_probe = _probe_tls_healthz("127.0.0.1", forward_port, host, ca_p if ca_p.is_file() else None)
    if fwd_probe["ok"]:
        v6_note = "IPv4+IPv6" if fwd_stat.get("port_open_v6") else "IPv4"
        pid_note = f"PID {fwd_stat['pid']}" if fwd_stat.get("running") else "外部/系统转发"
        _add("port_443_forward", f"443 端口转发（:{forward_port} -> :{tls_port}）", "pass", f"TLS 握手实测通过（{v6_note} · {pid_note}）", detail=f"protocol={fwd_probe.get('protocol')}")
    elif fwd_probe["tcp_open"] and not fwd_stat.get("running"):
        _add("port_443_forward", f"443 端口转发（:{forward_port} -> :{tls_port}）", "fail", f"端口 {forward_port} 被非 Skydiving 进程占用或转发异常", detail=fwd_probe.get("error", ""), hint=f"执行 sudo lsof -nP -iTCP:{forward_port} -sTCP:LISTEN 查看占用进程。")
    elif fwd_probe["tcp_open"]:
        _add("port_443_forward", f"443 端口转发（:{forward_port} -> :{tls_port}）", "fail", f"转发进程已运行（PID {fwd_stat.get('pid')}），但 TLS 握手失败", detail=fwd_probe.get("error", ""), hint="先确保 Split-TLS (:8443) 已启动且本地证书有效。")
    else:
        _add("port_443_forward", f"443 端口转发（:{forward_port} -> :{tls_port}）", "fail", f"127.0.0.1:{forward_port} 未监听（Skydive 会直接报无法连接）", detail="macOS PF 对回环流量常常不触发，需启动 Skydiving 回环转发守护进程。", hint="在菜单栏点击「一键接管流量（信任 CA + Hosts + 443 转发）」。")

    # 7. Real upstream DNS bypass & proxy detection
    self_ports = (config.server.socks5_port, config.server.split_tls_port)
    proxy = detect_https_proxy(host, env=env_map, platform_name=plat, ignore_ports=self_ports)
    real_ips = resolve_real_ips(
        host,
        dns_servers=dns_servers,
        allow_doh=allow_doh,
        allow_system_fallback=False,
        timeout=2.5,
        env=env_map,
        platform_name=plat,
        proxy=proxy,
    )
    proxy_desc = f"{proxy[0]}://{proxy[1]}:{proxy[2]}" if proxy else "未检测到系统代理"
    if real_ips:
        via_note = f"（经代理 DoH {proxy_desc}）" if (proxy and allow_doh) else ""
        _add("upstream_dns_bypass", f"真实上游 DNS 绕过（{host}）", "pass", f"成功绕过 Hosts 解析到公网 IP {real_ips[0]}{via_note}", detail=f"候选公网 IP: {', '.join(real_ips[:4])} | 代理: {proxy_desc}")
    elif proxy:
        _add("upstream_dns_bypass", f"真实上游 DNS 绕过（{host}）", "warn", f"未解析到公网 IP（可能仅存在 Fake-IP/污染 DNS），但检测到上游代理 {proxy_desc}", detail="已拒绝缓存 198.18.0.0/15 Fake-IP 与私网地址；若代理运行在本机，建议确保 DoH 可经代理解析真实公网 IP。", hint="检查代理网络连通性或在环境变量设置 SKYDIVING_UPSTREAM_IP。")
    else:
        _add("upstream_dns_bypass", f"真实上游 DNS 绕过（{host}）", "fail", "无法绕过 /etc/hosts 解析真实公网 IP（可能仅存在 Fake-IP 或 DNS 污染），且未检测到代理", detail="已拒绝 Fake-IP/私网地址以防止 TLS EOF 与自环，非拦截 ChatGPT 请求将返回 502。", hint="检查加密 DoH / 公共 DNS 连通性，或配置 HTTPS_PROXY / SKYDIVING_UPSTREAM_IP。")

    # 8. Primary text model config (secret-free)
    p_slot = config.dual_model.primary
    p_prov = config.providers[p_slot.provider]
    p_key_env = slot_api_key_env(config, p_slot)
    p_base_url = slot_base_url(config, p_slot)
    p_has_key = p_prov.has_api_key(env_map, override_env=p_slot.api_key_env_override)
    if p_has_key and not is_placeholder_model(p_slot.model) and not is_placeholder_url(p_base_url):
        _add("primary_model", "主文本模型配置", "pass", f"{p_slot.provider} / {p_slot.model}（密钥已就绪）", detail=f"base_url={p_base_url} | env={p_key_env or '无需密钥'}")
    elif not p_has_key:
        _add("primary_model", "主文本模型配置", "fail", f"{p_slot.provider} 尚未配置有效 API Key（{p_key_env}）", detail=f"model={p_slot.model}", hint="请在「文本模型」页粘贴真实 API Key 并保存，再用「测试文本模型」验证。")
    elif is_placeholder_url(p_base_url):
        _add("primary_model", "主文本模型配置", "fail", f"接口地址仍为占位值：{p_base_url}", detail=f"provider={p_slot.provider}", hint="请在「文本模型」页选择内置服务商或填写真实 Base URL。")
    else:
        _add("primary_model", "主文本模型配置", "warn", f"模型名仍为占位值：{p_slot.model}", detail=f"provider={p_slot.provider}", hint="请在「文本模型」页选择或输入真实模型 ID。")

    # 9. Realtime voice model config (secret-free)
    rt_url = (config.realtime.upstream_url or "").strip()
    rt_source, rt_active_env, rt_active_val = config.realtime.active_key_info(primary_key_env=p_key_env, env=env_map)
    rt_dialect = resolve_realtime_dialect(rt_url, preset=config.realtime.preset, dialect=config.realtime.dialect) if rt_url else "passthrough"
    bridge_caps = probe_bridge_capabilities(config_path, platform_name=plat, env=env_map)
    bridge_ok = bool(bridge_caps.get("available"))
    if config.realtime.voice_mode == "off":
        _add("voice_model", "实时语音模型配置", "warn", "语音模式已关闭（仅文本）", hint="如需 Skydive 语音通话，请在「语音模型」页切换为自动或 WebRTC 直连。")
    elif not rt_url:
        _add("voice_model", "实时语音模型配置", "fail", "未配置实时语音端点（Skydive 会提示 Couldn't start voice）", detail=f"voice_mode={config.realtime.voice_mode}", hint="请在「语音模型」页选择阿里云百炼、OpenAI Realtime 或「Skydive / SkyBridge Agent Server」预设。")
    else:
        scheme = urllib.parse.urlsplit(rt_url).scheme.lower()
        is_local = (urllib.parse.urlsplit(rt_url).hostname or "") in ("127.0.0.1", "localhost", "::1")
        if scheme in ("ws", "wss"):
            if bridge_ok and bridge_caps.get("websockets_available"):
                _add(
                    "voice_model",
                    "实时语音模型配置",
                    "pass",
                    f"内置 Skydive WebRTC 桥接已就绪（skydive-events <-> WS / {config.realtime.model or '已配端点'}）",
                    detail=f"bridge_mode={bridge_caps.get('mode')} | aiortc={bridge_caps.get('aiortc_version')} | key_source={rt_source}",
                )
            else:
                _add("voice_model", "实时语音模型配置", "warn", f"已配置 WebSocket 端点（{config.realtime.model or '未填模型'}）", detail=f"key_source={rt_source} | key_configured={bool(rt_active_val)} | bridge={bridge_caps.get('mode')}", hint="运行 `skydiving bridge-setup` 安装 aiortc + websockets 启用内置 WS->WebRTC 桥接。")
        elif not rt_active_val and not is_local:
            _add("voice_model", "实时语音模型配置", "fail", f"已填语音端点，但密钥未配置（{rt_active_env}）", detail=f"model={config.realtime.model}", hint="请在「语音模型」页复用主密钥或填写独立语音密钥。")
        elif rt_dialect in ("openai_webrtc", "bailian_webrtc"):
            if bridge_ok:
                _add(
                    "voice_model",
                    "实时语音模型配置",
                    "pass",
                    f"内置 Skydive WebRTC 桥接已就绪（skydive-events <-> {rt_dialect} / {config.realtime.model or '已配端点'}）",
                    detail=f"bridge_mode={bridge_caps.get('mode')} | aiortc={bridge_caps.get('aiortc_version')} | key_source={rt_source}",
                )
            else:
                _add(
                    "voice_model",
                    "实时语音模型配置",
                    "warn",
                    f"已配置 {rt_dialect} 端点，需启用内置桥接以兼容 skydive-events（{config.realtime.model or '已配端点'}）",
                    detail=f"preset={config.realtime.preset or 'custom'} | dialect={rt_dialect} | key_source={rt_source} | bridge=unavailable",
                    hint="直连 OpenAI Realtime / 阿里云百炼使用 oai-events，而非 Skydive 的 skydive-events（id=0 DataChannel + session.created）。请运行 `skydiving bridge-setup` 启用内置 WebRTC 桥接（无需外部 SkyBridge），或改用「Skydive / SkyBridge Agent Server」预设。",
                )
        else:
            _add("voice_model", "实时语音模型配置", "pass", f"WebRTC 端点已就绪（{config.realtime.model or 'passthrough'}）", detail=f"preset={config.realtime.preset or 'custom'} | dialect={rt_dialect} | key_source={rt_source}")

    fail_count = sum(1 for c in checks if c["status"] == "fail")
    warn_count = sum(1 for c in checks if c["status"] == "warn")
    pass_count = sum(1 for c in checks if c["status"] == "pass")
    overall = "fail" if fail_count else ("warn" if warn_count else "pass")
    return {
        "overall": overall,
        "summary": {
            "pass": pass_count,
            "warn": warn_count,
            "fail": fail_count,
            "total": len(checks),
        },
        "target_host": host,
        "forward_port": forward_port,
        "split_tls_port": tls_port,
        "platform": plat,
        "checks": checks,
    }


def run_doctor(
    config: SkydivingConfig,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    warnings = config.validate()
    plat = normalize_platform(platform_name)
    is_mac, is_win = plat == "darwin", plat == "win32"
    hosts_str = default_hosts_file("win32", env) if is_win and config.routing.hosts_file == "/etc/hosts" else config.routing.hosts_file
    ca_str = default_ca_cert_path("win32", env) if is_win and config.routing.ca_cert_path.startswith("~") else config.routing.ca_cert_path
    hosts_p, ca_p = Path(hosts_str).expanduser(), Path(ca_str).expanduser()
    primary_host = config.server.target_hosts[0] if config.server.target_hosts else "chatgpt.com"
    leaf_p = ca_p.parent / f"{primary_host.strip().lower()}.pem"
    skydive = detect_skydive_install(plat, env)
    if env is None:
        env_map, loaded_env_files = load_effective_env(config_path, base_env=os.environ, platform_name=plat)
    else:
        env_map, loaded_env_files = dict(env), []

    mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir, hosts_file=hosts_str, pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file, target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port, socks5_port=config.server.socks5_port,
        ca_cert_path=ca_str, target_platform=plat,
    )

    def _slot(s: Any) -> dict[str, Any]:
        p = config.providers[s.provider]
        key_env = slot_api_key_env(config, s)
        raw_env_val = env_map.get(key_env, "").strip() if key_env else ""
        return {
            "provider": s.provider, "kind": p.kind, "model": s.model, "thinking_level": s.thinking_level,
            "base_url": slot_base_url(config, s),
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(s.model.strip().lower(), ())),
            "api_key_env": key_env,
            "api_key_configured": p.has_api_key(env_map, override_env=s.api_key_env_override),
            "api_key_is_placeholder": bool(key_env and raw_env_val and is_placeholder_secret(raw_env_val)),
        }

    notes: list[str] = []
    if is_win:
        notes += [
            "Windows host detected: run PowerShell as Administrator for hosts edits, netsh portproxy/firewall rules, or machine-scope certutil Root CA trust. User-scope certutil (-user Root) works without elevation.",
            "If both ChatGPT and ChatGPT Classic are installed from Microsoft Store, use the newer ChatGPT desktop app for Skydive.",
        ]
    elif not is_mac:
        notes.append("Running on non-macOS/non-Windows host: core bridge/router/redaction/trace/route-journal work here; live ChatGPT/Skydive desktop interception requires macOS or Windows.")
    has_blocking_issue = False
    for role, slot in (("Primary", config.dual_model.primary), ("Secondary", config.dual_model.secondary)):
        if role == "Secondary" and not config.dual_model.enabled:
            continue
        prov = config.providers[slot.provider]
        key_env = slot_api_key_env(config, slot)
        eff_url = slot_base_url(config, slot)
        raw_val = env_map.get(key_env, "").strip() if key_env else ""
        if key_env and raw_val and is_placeholder_secret(raw_val):
            msg = f"{role} provider '{slot.provider}' API key env '{key_env}' still contains a template placeholder value; replace it with a real key."
            notes.append(msg)
            warnings.append(msg)
            if role == "Primary":
                has_blocking_issue = True
        elif not prov.has_api_key(env_map, override_env=slot.api_key_env_override):
            msg = f"{role} provider '{slot.provider}' API key env '{key_env}' is not set."
            notes.append(msg)
            warnings.append(msg)
            if role == "Primary":
                has_blocking_issue = True
        if is_placeholder_url(eff_url) or is_placeholder_model(slot.model):
            if role == "Primary":
                has_blocking_issue = True

    primary_env = slot_api_key_env(config, config.dual_model.primary)
    rt_source, rt_active_env, rt_active_val = config.realtime.active_key_info(primary_key_env=primary_env, env=env_map)
    rt_dialect = resolve_realtime_dialect(
        config.realtime.upstream_url,
        preset=config.realtime.preset,
        dialect=config.realtime.dialect,
    ) if config.realtime.upstream_url.strip() else "passthrough"
    bridge_caps = probe_bridge_capabilities(config_path, platform_name=plat, env=env_map)
    if config.realtime.voice_mode != "off" and rt_dialect in ("openai_webrtc", "bailian_webrtc"):
        if bridge_caps.get("available"):
            notes.append(
                f"Built-in Skydive WebRTC bridge is ready ({bridge_caps.get('mode')}, aiortc {bridge_caps.get('aiortc_version') or '?'}) "
                f"to translate skydive-events <-> {rt_dialect} automatically."
            )
        else:
            notes.append(
                f"Realtime dialect '{rt_dialect}' speaks oai-events rather than Skydive's skydive-events "
                "(pre-negotiated DataChannel id=0 + session.created + H.264/Opus); run `skydiving bridge-setup` "
                "to enable the built-in WebRTC bridge (or use the skybridge_agent preset on http://127.0.0.1:8765)."
            )
    ca_info = inspect_ca_cert(ca_p) if ca_p.is_file() else {"exists": False, "path": str(ca_p)}
    leaf_info = inspect_leaf_cert(leaf_p, expected_host=primary_host) if leaf_p.is_file() else {"exists": False, "path": str(leaf_p)}
    trust_info = verify_cert_system_trust(
        leaf_p if leaf_p.is_file() else ca_p,
        host=primary_host if leaf_p.is_file() else None,
        platform_name=plat,
    ) if (ca_p.is_file() or leaf_p.is_file()) else {"checked": False, "trusted": False, "reason": "cert_missing"}
    fwd_stat = forwarder_status(
        pid_file=default_forwarder_pid_file(config.routing.state_dir),
        listen_port=443,
        target_port=config.server.split_tls_port,
    )

    return {
        "status": "fail" if has_blocking_issue else ("warn" if warnings else "ok"), "warnings": warnings, "notes": notes,
        "environment": {
            "python_version": sys.version.split()[0],
            "os": {"darwin": "Darwin", "win32": "Windows", "linux": "Linux"}.get(plat, platform.system()),
            "platform": platform.platform(), "normalized_platform": plat,
            "is_macos": is_mac, "is_windows": is_win, "is_admin": is_admin(plat),
            "config_dir": default_config_dir(plat, env),
            "state_dir": default_state_dir(plat, env) if is_win else config.routing.state_dir,
            "hosts_file": str(hosts_p),
            "hosts_readable": os.access(hosts_p, os.R_OK) if hosts_p.exists() else False,
            "hosts_writable": os.access(hosts_p, os.W_OK) if hosts_p.exists() else False,
            "skydive_app_installed": bool(skydive["installed"]), "skydive_install": skydive,
            "openssl_available": shutil.which("openssl") is not None,
            "pfctl_available": shutil.which("pfctl") is not None if is_mac else False,
            "ipconfig_available": shutil.which("ipconfig") is not None if is_win else False,
            "netsh_available": shutil.which("netsh") is not None if is_win else False,
            "certutil_available": shutil.which("certutil") is not None if is_win else False,
            "ca_cert_exists": ca_p.is_file(), "ca_cert_path": str(ca_p),
            "ca_cert_info": ca_info,
            "leaf_cert_info": leaf_info,
            "ca_trusted": trust_info.get("trusted"),
            "ca_trust_detail": trust_info,
            "loaded_env_files": loaded_env_files,
        },
        "forwarder": fwd_stat,
        "dual_model": {"enabled": config.dual_model.enabled, "primary": _slot(config.dual_model.primary), "secondary": _slot(config.dual_model.secondary)},
        "realtime": {
            "voice_mode": config.realtime.voice_mode,
            "preset": config.realtime.preset,
            "dialect": rt_dialect,
            "transport": config.realtime.transport,
            "model": config.realtime.model,
            "upstream_url": config.realtime.upstream_url,
            "upstream_configured": bool(config.realtime.upstream_url.strip()),
            "api_key_env": config.realtime.api_key_env,
            "key_source": config.realtime.key_source,
            "active_key_source": rt_source,
            "active_key_env": rt_active_env,
            "realtime_api_key_configured": bool(rt_active_val),
            "bridge": bridge_caps,
        },
        "routing": mgr.status(),
        "trace_dir": default_trace_dir(plat, env) if is_win else str(Path(config.trace.dir).expanduser()),
    }
