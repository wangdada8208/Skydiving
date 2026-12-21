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


def _platform_remediation(plat: str, *, forward_port: int, tls_port: int) -> dict[str, str]:
    """Return OS-appropriate remediation hints (never leaking macOS-only advice on Windows/Linux)."""
    if plat == "win32":
        return {
            "ca_missing": "在 PowerShell 运行 `skydiving ca-init`，或在 Windows 托盘中初始化本地证书。",
            "ca_invalid": "建议备份旧证书后在 PowerShell 重新运行 `skydiving ca-init`，再执行 `skydiving ca-trust --apply --scope user`。",
            "leaf_missing": "运行 `skydiving ca-init` 或启动服务，会自动签发域名证书。",
            "leaf_invalid": "在 PowerShell 重新运行 `skydiving ca-init` 自动重签域名证书。",
            "ca_trust_fail": "在 PowerShell 运行 `skydiving ca-trust --apply --scope user`（当前用户免提权），或以管理员身份运行 `skydiving ca-trust --apply --scope machine`。",
            "ca_trust_warn": "请确认系统 `certutil` 工具可用，并在 PowerShell 中运行 `skydiving ca-trust --apply --scope user`。",
            "hosts_warn": "以管理员身份运行 `skydiving routes --platform win32 apply --apply` 重写最新目标域名。",
            "hosts_fail": "以管理员身份在 PowerShell 运行 `skydiving up --apply` 或 `skydiving routes --platform win32 apply --apply` 写入 Hosts 接管记录。",
            "tls_fail": r"查看 `%LOCALAPPDATA%\Skydiving\logs\service.log` 排查证书或端口冲突。",
            "tls_down": r"请通过 `Start_Skydiving.cmd` 或 `skydiving up --apply` 启动服务，并查看 `%LOCALAPPDATA%\Skydiving\logs\service.log`。",
            "fwd_occupied": f"在 PowerShell 执行 `netstat -ano | findstr :{forward_port}` 查看占用端口 {forward_port} 的进程 PID。",
            "fwd_tls_fail": f"先确保本地加密代理服务（:{tls_port}）已启动且本地证书有效。",
            "fwd_down": "以管理员身份运行 `skydiving up --apply` 或 `Start_Skydiving.cmd` 启动本地 443 端口转发。",
            "fwd_down_detail": f"127.0.0.1:{forward_port} 未监听，Windows 下需由 Skydiving 转发或 portproxy 将 443 流量转至 :{tls_port}。",
        }
    if plat == "linux":
        return {
            "ca_missing": "在终端运行 `skydiving ca-init` 生成本地根证书。",
            "ca_invalid": "建议备份旧证书后运行 `skydiving ca-init`，再执行 `sudo skydiving ca-trust --apply`。",
            "leaf_missing": "运行 `skydiving ca-init` 或启动服务，会自动签发域名证书。",
            "leaf_invalid": "重新运行 `skydiving ca-init` 自动重签域名证书。",
            "ca_trust_fail": "以 root/sudo 运行 `sudo skydiving ca-trust --apply` 将本地 Root CA 安装到系统信任库。",
            "ca_trust_warn": "请确认系统已安装 `openssl` 与 CA 证书工具，并运行 `sudo skydiving ca-trust --apply`。",
            "hosts_warn": "运行 `sudo skydiving routes apply --apply` 重写最新目标域名。",
            "hosts_fail": "运行 `sudo skydiving up --apply` 或 `sudo skydiving routes apply --apply` 写入 Hosts 接管记录。",
            "tls_fail": "查看本地服务运行日志（如 `~/.local/state/skydiving/service.log` 或 `skydiving serve` 输出）排查证书或端口冲突。",
            "tls_down": "请运行 `skydiving serve` 或 `skydiving up --apply` 启动本地服务，并检查服务输出日志。",
            "fwd_occupied": f"执行 `ss -ltnp | grep :{forward_port}` 查看占用端口 {forward_port} 的进程。",
            "fwd_tls_fail": f"先确保本地加密代理服务（:{tls_port}）已启动且本地证书有效。",
            "fwd_down": f"运行 `sudo skydiving forwarder start --listen-port {forward_port} --target-port {tls_port}` 或 `sudo skydiving up --apply`。",
            "fwd_down_detail": f"127.0.0.1:{forward_port} 未监听，需启动 Skydiving 本地端口转发守护进程。",
        }
    # darwin (macOS)
    return {
        "ca_missing": "在菜单栏点击「生成并信任本地 CA 证书」或运行 `skydiving ca-init`。",
        "ca_invalid": "建议备份旧证书后重新生成本地 CA，并在 macOS 系统钥匙串中信任。",
        "leaf_missing": "在菜单栏点击「生成并信任本地 CA 证书」或启动服务会自动签发。",
        "leaf_invalid": "重新运行 `skydiving ca-init`（会自动重签域名证书）。",
        "ca_trust_fail": "在 macOS 菜单栏点击「生成并信任本地 CA 证书」或「一键接管流量」导入钥匙串（或在终端运行 `sudo skydiving ca-trust --apply`）。",
        "ca_trust_warn": "请确认 macOS `security` 工具可用并已将本地根证书设为始终信任。",
        "hosts_warn": "在菜单栏点击「一键接管流量」重写最新目标域名。",
        "hosts_fail": "在菜单栏点击「一键接管流量（信任 CA + Hosts + 443 转发）」或运行 `skydiving up --apply`。",
        "tls_fail": "查看 `~/Library/Logs/Skydiving/service.log` 排查证书或端口冲突。",
        "tls_down": "请在菜单栏点击「启动服务」，并查看 `~/Library/Logs/Skydiving/service.log` 确认服务启动成功。",
        "fwd_occupied": f"执行 `sudo lsof -nP -iTCP:{forward_port} -sTCP:LISTEN` 查看占用端口 {forward_port} 的进程。",
        "fwd_tls_fail": f"先确保本地加密代理服务（:{tls_port}）已启动且本地证书有效。",
        "fwd_down": "在菜单栏点击「一键接管流量（信任 CA + Hosts + 443 转发）」或运行 `skydiving up --apply`。",
        "fwd_down_detail": f"macOS PF 对回环流量常常不触发，需启动 Skydiving 回环转发守护进程监听 127.0.0.1:{forward_port}。",
    }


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
    tls_port = config.server.split_tls_port
    hints = _platform_remediation(plat, forward_port=forward_port, tls_port=tls_port)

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
        _add("ca_cert", "本地根证书", "fail", "尚未生成本地安全证书", detail=str(ca_p), hint=hints["ca_missing"])
    elif ca_info.get("apple_tls_ok"):
        _add("ca_cert", "本地根证书", "pass", "本地根证书有效且格式合规", detail=f"算法: {ca_info.get('signature_algorithm', 'SHA-256')} v{ca_info.get('version')} | 路径: {ca_p} | 到期: {ca_info.get('not_after')}")
    else:
        _add("ca_cert", "本地根证书", "fail", "本地根证书存在，但格式未通过安全校验", detail="; ".join(ca_info.get("issues", [])), hint=hints["ca_invalid"])

    # 2. Leaf cert (SAN / EKU / SHA-256 / <=398d / chain)
    leaf_info = inspect_leaf_cert(leaf_p, expected_host=host)
    chain_ok = verify_cert_chain(leaf_p, ca_p) if (leaf_p.is_file() and ca_p.is_file()) else False
    if not leaf_info.get("exists"):
        _add("leaf_cert", f"域名安全证书（{host}）", "fail", "尚未生成域名证书", detail=str(leaf_p), hint=hints["leaf_missing"])
    elif leaf_info.get("apple_tls_ok") and chain_ok:
        _add(
            "leaf_cert",
            f"域名安全证书（{host}）",
            "pass",
            f"证书有效且由本地根证书签发（有效期 {leaf_info.get('validity_days')} 天）",
            detail=f"SAN: {', '.join(leaf_info.get('san_dns', []))} | EKU/SHA-256 OK | 到期: {leaf_info.get('not_after')}",
        )
    else:
        issues = list(leaf_info.get("issues", []))
        if not chain_ok:
            issues.append("域名证书无法验证至当前本地根证书")
        _add("leaf_cert", f"域名安全证书（{host}）", "fail", "域名证书不符合安全校验要求", detail="; ".join(issues), hint=hints["leaf_invalid"])

    # 3. OS trust store check
    trust_target = leaf_p if leaf_p.is_file() else ca_p
    trust = verify_cert_system_trust(
        trust_target,
        host=host if trust_target == leaf_p else None,
        platform_name=plat,
    )
    if trust.get("trusted") is True:
        _add("ca_trust", "系统证书信任", "pass", "系统已信任本地安全证书", detail=trust.get("detail", ""))
    elif trust.get("trusted") is False:
        _add(
            "ca_trust",
            "系统证书信任",
            "fail",
            "系统尚未信任本地证书（桌面客户端连接会被拒绝）",
            detail=trust.get("detail") or trust.get("reason", ""),
            hint=hints["ca_trust_fail"],
        )
    else:
        _add("ca_trust", "系统证书信任", "warn", f"未能完成系统信任校验（{plat}）", detail=trust.get("reason", ""), hint=hints["ca_trust_warn"])

    # 4. Hosts takeover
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
        _add("hosts_route", "本地域名接管（Hosts）", "pass", f"已将 {host} 流量引导至本机 Skydiving", detail=f"{hosts_str} | journal={rt_status.get('journal_state')}")
    elif rt_status.get("has_managed_block"):
        _add("hosts_route", "本地域名接管（Hosts）", "warn", f"已启用接管规则，但缺少目标域名 {host}", detail=hosts_str, hint=hints["hosts_warn"])
    else:
        _add("hosts_route", "本地域名接管（Hosts）", "fail", "尚未开启本地域名接管", detail=hosts_str, hint=hints["hosts_fail"])

    # 5. Local TLS proxy (:8443) live handshake
    tls_probe = _probe_tls_healthz("127.0.0.1", tls_port, host, ca_p if ca_p.is_file() else None)
    if tls_probe["ok"]:
        _add("split_tls_port", f"本地代理服务（:{tls_port}）", "pass", "本地加密代理运行正常且响应健康检查", detail=f"127.0.0.1:{tls_port} | protocol={tls_probe.get('protocol')}")
    elif tls_probe["tcp_open"]:
        _add("split_tls_port", f"本地代理服务（:{tls_port}）", "fail", "端口已开启，但安全握手或服务响应异常", detail=tls_probe.get("error", ""), hint=hints["tls_fail"])
    else:
        _add("split_tls_port", f"本地代理服务（:{tls_port}）", "fail", f"本地代理服务未启动（端口 {tls_port} 未监听）", detail=tls_probe.get("error", ""), hint=hints["tls_down"])

    # 6. 443 -> 8443 loopback forwarder + live TLS handshake
    fwd_pid_file = default_forwarder_pid_file(config.routing.state_dir)
    fwd_stat = forwarder_status(pid_file=fwd_pid_file, listen_port=forward_port, target_port=tls_port)
    fwd_probe = _probe_tls_healthz("127.0.0.1", forward_port, host, ca_p if ca_p.is_file() else None)
    if fwd_probe["ok"]:
        v6_note = "IPv4+IPv6" if fwd_stat.get("port_open_v6") else "IPv4"
        pid_note = f"PID {fwd_stat['pid']}" if fwd_stat.get("running") else "外部/系统转发"
        _add("port_443_forward", f"本地端口转发（:{forward_port} -> :{tls_port}）", "pass", "443 入口连接实测正常", detail=f"{v6_note} · {pid_note} | protocol={fwd_probe.get('protocol')}")
    elif fwd_probe["tcp_open"] and not fwd_stat.get("running"):
        _add("port_443_forward", f"本地端口转发（:{forward_port} -> :{tls_port}）", "fail", f"端口 {forward_port} 被其他程序占用或转发异常", detail=fwd_probe.get("error", ""), hint=hints["fwd_occupied"])
    elif fwd_probe["tcp_open"]:
        _add("port_443_forward", f"本地端口转发（:{forward_port} -> :{tls_port}）", "fail", "端口转发已运行，但后端安全握手失败", detail=f"PID {fwd_stat.get('pid')} | {fwd_probe.get('error', '')}", hint=hints["fwd_tls_fail"])
    else:
        _add("port_443_forward", f"本地端口转发（:{forward_port} -> :{tls_port}）", "fail", f"本机 {forward_port} 端口未监听（桌面客户端会提示无法连接）", detail=hints["fwd_down_detail"], hint=hints["fwd_down"])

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
        via_note = "（已通过系统代理）" if (proxy and allow_doh) else ""
        _add("upstream_dns_bypass", f"上游网络解析（{host}）", "pass", f"已获取真实服务器地址 {real_ips[0]}{via_note}", detail=f"候选公网 IP: {', '.join(real_ips[:4])} | 代理: {proxy_desc} | DoH={'on' if allow_doh else 'off'}")
    elif proxy:
        _add("upstream_dns_bypass", f"上游网络解析（{host}）", "warn", f"未直接获取到公网地址，将尝试经由系统代理 {proxy_desc} 访问", detail=f"已拒绝缓存 198.18.0.0/15 Fake-IP 与私网地址；代理={proxy_desc}；建议确保加密 DNS (DoH) 可经代理解析真实公网 IP。", hint="请确认系统代理网络正常，或在环境变量中指定 SKYDIVING_UPSTREAM_IP。")
    else:
        _add("upstream_dns_bypass", f"上游网络解析（{host}）", "fail", "无法解析真实服务器公网地址，且未检测到可用系统代理", detail="已拒绝 198.18.0.0/15 Fake-IP 与私网地址以防回环，非拦截请求将返回 502。", hint="请检查网络或加密 DNS 连通性，或配置 HTTPS_PROXY / SKYDIVING_UPSTREAM_IP。")

    # 8. Primary text model config (secret-free)
    p_slot = config.dual_model.primary
    p_prov = config.providers[p_slot.provider]
    p_key_env = slot_api_key_env(config, p_slot)
    p_base_url = slot_base_url(config, p_slot)
    p_has_key = p_prov.has_api_key(env_map, override_env=p_slot.api_key_env_override)
    if p_has_key and not is_placeholder_model(p_slot.model) and not is_placeholder_url(p_base_url):
        _add("primary_model", "主文本模型", "pass", f"已就绪：{p_slot.provider} / {p_slot.model}", detail=f"base_url={p_base_url} | env={p_key_env or '无需密钥'}")
    elif not p_has_key:
        _add("primary_model", "主文本模型", "fail", f"尚未配置 {p_slot.provider} 的有效 API Key", detail=f"model={p_slot.model} | env={p_key_env}", hint="请在「文本模型」页粘贴真实 API Key 并保存，再用「测试文本模型」验证。")
    elif is_placeholder_url(p_base_url):
        _add("primary_model", "主文本模型", "fail", "接口地址仍为默认示例地址，尚未填写", detail=f"provider={p_slot.provider} | base_url={p_base_url}", hint="请在「文本模型」页选择内置服务商或填写真实接口地址。")
    else:
        _add("primary_model", "主文本模型", "warn", f"模型名称仍为示例占位值：{p_slot.model}", detail=f"provider={p_slot.provider}", hint="请在「文本模型」页选择或输入真实模型 ID。")

    # 9. Realtime voice model config (secret-free)
    rt_url = (config.realtime.upstream_url or "").strip()
    rt_source, rt_active_env, rt_active_val = config.realtime.active_key_info(primary_key_env=p_key_env, env=env_map)
    rt_dialect = resolve_realtime_dialect(rt_url, preset=config.realtime.preset, dialect=config.realtime.dialect) if rt_url else "passthrough"
    bridge_caps = probe_bridge_capabilities(config_path, platform_name=plat, env=env_map)
    bridge_ok = bool(bridge_caps.get("available"))
    if config.realtime.voice_mode == "off":
        _add("voice_model", "实时语音模式", "warn", "语音模式已关闭（当前仅使用文本与画面模式）", hint="如需实时语音通话，请在「语音模型」页切换为自动或 WebRTC 直连。")
    elif not rt_url:
        _add("voice_model", "实时语音模式", "fail", "未配置实时语音地址（客户端会提示无法启动语音）", detail=f"voice_mode={config.realtime.voice_mode}", hint="请在「语音模型」页选择语音服务预设，或将语音模式切换为「关闭（仅文本）」。")
    else:
        scheme = urllib.parse.urlsplit(rt_url).scheme.lower()
        is_local = (urllib.parse.urlsplit(rt_url).hostname or "") in ("127.0.0.1", "localhost", "::1")
        if scheme in ("ws", "wss"):
            if bridge_ok and bridge_caps.get("websockets_available"):
                _add(
                    "voice_model",
                    "实时语音模式",
                    "pass",
                    f"内置语音桥接已就绪（{config.realtime.model or '已配端点'}）",
                    detail=f"skydive-events <-> WS | bridge_mode={bridge_caps.get('mode')} | aiortc={bridge_caps.get('aiortc_version')} | key_source={rt_source}",
                )
            else:
                _add("voice_model", "实时语音模式", "warn", f"已配置 WebSocket 语音地址，但尚未启用内置语音桥接（{config.realtime.model or '未填模型'}）", detail=f"key_source={rt_source} | key_configured={bool(rt_active_val)} | bridge={bridge_caps.get('mode')}", hint="在控制面板「语音模型」页点击「启用内置语音桥接」，或在终端运行 `skydiving bridge-setup`。")
        elif not rt_active_val and not is_local:
            _add("voice_model", "实时语音模式", "fail", f"已填写语音地址，但缺少有效密钥（{rt_active_env}）", detail=f"model={config.realtime.model}", hint="请在「语音模型」页选择复用主密钥或填写独立语音密钥。")
        elif rt_dialect in ("openai_webrtc", "bailian_webrtc"):
            if bridge_ok:
                _add(
                    "voice_model",
                    "实时语音模式",
                    "pass",
                    f"内置语音桥接已就绪（{config.realtime.model or '已配端点'}）",
                    detail=f"skydive-events <-> {rt_dialect} | bridge_mode={bridge_caps.get('mode')} | aiortc={bridge_caps.get('aiortc_version')} | key_source={rt_source}",
                )
            else:
                _add(
                    "voice_model",
                    "实时语音模式",
                    "warn",
                    f"已配置语音服务，但需要启用内置语音桥接才能兼容 Skydive（{config.realtime.model or '已配端点'}）",
                    detail=f"preset={config.realtime.preset or 'custom'} | dialect={rt_dialect} (oai-events vs skydive-events DataChannel id=0 / session.created) | key_source={rt_source} | bridge=unavailable",
                    hint="该语音服务使用 oai-events，而 Skydive 需要 skydive-events。请在「语音模型」页点击「启用内置语音桥接」（或运行 `skydiving bridge-setup`），也可改用「Skydive / SkyBridge Agent Server」预设。",
                )
        else:
            _add("voice_model", "实时语音模式", "pass", f"实时语音已就绪（{config.realtime.model or '直连模式'}）", detail=f"preset={config.realtime.preset or 'custom'} | dialect={rt_dialect} | key_source={rt_source}")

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


_STATUS_LABELS = {
    "pass": "通过",
    "ok": "通过",
    "warn": "提示",
    "fail": "需修复",
}

_STATUS_TAGS = {
    "pass": "[PASS]",
    "ok": "[PASS]",
    "warn": "[WARN]",
    "fail": "[FAIL]",
}

_OS_DISPLAY = {
    "darwin": "macOS",
    "win32": "Windows",
    "linux": "Linux",
}


def present_e2e_check(result: Mapping[str, Any]) -> dict[str, Any]:
    """Build a plain-language presentation structure from run_skydive_e2e_check() output."""
    plat = normalize_platform(str(result.get("platform") or ""))
    overall = str(result.get("overall") or "fail")
    summary = result.get("summary") or {}
    pass_cnt = int(summary.get("pass", 0))
    warn_cnt = int(summary.get("warn", 0))
    fail_cnt = int(summary.get("fail", 0))
    total = int(summary.get("total", len(result.get("checks") or [])))

    if overall == "pass":
        headline = "全部检查通过，连接链路正常"
        subtitle = f"共检查 {total} 项，全部就绪（{_OS_DISPLAY.get(plat, plat)}）。"
    elif overall == "warn":
        headline = "基本就绪，但有少量可选提示"
        subtitle = f"{pass_cnt} 项通过，{warn_cnt} 项提示（{_OS_DISPLAY.get(plat, plat)}）。"
    else:
        headline = f"发现 {fail_cnt} 项需要修复"
        subtitle = f"{pass_cnt} 项通过，{warn_cnt} 项提示，{fail_cnt} 项未就绪（{_OS_DISPLAY.get(plat, plat)}）。"

    items: list[dict[str, str]] = []
    for ch in result.get("checks") or []:
        st = str(ch.get("status") or "fail")
        if st not in ("pass", "warn", "fail"):
            st = "fail"
        items.append({
            "id": str(ch.get("id") or ""),
            "label": str(ch.get("label") or ch.get("id") or ""),
            "status": st,
            "status_label": _STATUS_LABELS[st],
            "summary": redact_text(str(ch.get("summary") or "")),
            "hint": redact_text(str(ch.get("hint") or "")),
            "detail": redact_text(str(ch.get("detail") or "")),
        })

    return {
        "overall": overall,
        "overall_label": _STATUS_LABELS.get(overall, "需修复"),
        "headline": headline,
        "subtitle": subtitle,
        "platform": plat,
        "platform_label": _OS_DISPLAY.get(plat, plat),
        "counts": {"pass": pass_cnt, "warn": warn_cnt, "fail": fail_cnt, "total": total},
        "checks": items,
    }


def present_doctor(result: Mapping[str, Any]) -> dict[str, Any]:
    """Convert run_doctor() nested payload into a plain-language checklist with OS-matched hints."""
    env_info = result.get("environment") or {}
    plat = normalize_platform(str(env_info.get("normalized_platform") or ""))
    hints = _platform_remediation(plat, forward_port=443, tls_port=8443)
    dual = result.get("dual_model") or {}
    primary = dual.get("primary") or {}
    secondary = dual.get("secondary") or {}
    realtime = result.get("realtime") or {}
    routing = result.get("routing") or {}
    fwd = result.get("forwarder") or {}

    checks: list[dict[str, str]] = []

    def _add(cid: str, label: str, status: str, summary: str, *, hint: str = "", detail: str = "") -> None:
        checks.append({
            "id": cid,
            "label": label,
            "status": status,
            "status_label": _STATUS_LABELS[status],
            "summary": redact_text(summary),
            "hint": redact_text(hint),
            "detail": redact_text(detail),
        })

    # 1. Runtime & OS environment
    py_ver = env_info.get("python_version", "?")
    os_label = _OS_DISPLAY.get(plat, str(env_info.get("os") or plat))
    skydive_installed = bool(env_info.get("skydive_app_installed"))
    if plat == "linux":
        _add(
            "environment",
            "运行环境",
            "pass",
            f"{os_label} · Python {py_ver}（核心代理与诊断可用）",
            detail=f"config_dir={env_info.get('config_dir', '')}",
        )
    else:
        app_note = "已检测到桌面客户端" if skydive_installed else "未检测到 ChatGPT / Skydive 桌面客户端"
        _add(
            "environment",
            "运行环境",
            "pass" if skydive_installed else "warn",
            f"{os_label} · Python {py_ver} · {app_note}",
            hint="" if skydive_installed else "请确认已安装官方 ChatGPT / Skydive 桌面客户端。",
            detail=f"admin={env_info.get('is_admin')} | config_dir={env_info.get('config_dir', '')}",
        )

    # 2. Primary text model
    p_prov = str(primary.get("provider") or "")
    p_model = str(primary.get("model") or "")
    p_url = str(primary.get("base_url") or "")
    p_env = str(primary.get("api_key_env") or "")
    p_ok = bool(primary.get("api_key_configured"))
    p_ph_key = bool(primary.get("api_key_is_placeholder"))
    if p_ph_key:
        _add("primary_model", "主文本模型", "fail", f"{p_prov} 的 API Key 仍是示例占位符（{p_env}）", hint="请在控制面板「文本模型」页粘贴真实 API Key 并保存。", detail=f"model={p_model} | base_url={p_url}")
    elif not p_ok:
        _add("primary_model", "主文本模型", "fail", f"{p_prov} 尚未配置有效 API Key（{p_env}）", hint="请在控制面板「文本模型」页粘贴真实 API Key 并保存。", detail=f"model={p_model} | base_url={p_url}")
    elif is_placeholder_url(p_url):
        _add("primary_model", "主文本模型", "fail", "接口地址仍为默认示例地址", hint="请在控制面板「文本模型」页选择服务商或填写真实接口地址。", detail=f"provider={p_prov} | base_url={p_url}")
    elif is_placeholder_model(p_model):
        _add("primary_model", "主文本模型", "warn", f"模型名称仍为示例占位值：{p_model}", hint="请在控制面板「文本模型」页选择或输入真实模型 ID。", detail=f"provider={p_prov}")
    else:
        _add("primary_model", "主文本模型", "pass", f"已就绪：{p_prov} / {p_model}", detail=f"base_url={p_url} | env={p_env or '无需密钥'}")

    # 3. Secondary model (only if enabled)
    if dual.get("enabled"):
        s_prov = str(secondary.get("provider") or "")
        s_model = str(secondary.get("model") or "")
        s_ok = bool(secondary.get("api_key_configured"))
        s_env = str(secondary.get("api_key_env") or "")
        if s_ok:
            _add("secondary_model", "副文本模型（双模型分工）", "pass", f"已启用：{s_prov} / {s_model}", detail=f"env={s_env or '无需密钥'}")
        else:
            _add("secondary_model", "副文本模型（双模型分工）", "warn", f"已启用双模型，但 {s_prov} 尚未配置密钥（{s_env}）", hint="请在「文本模型」页补充副服务商密钥，或关闭双模型分工。")

    # 4. Realtime voice
    v_mode = str(realtime.get("voice_mode") or "off")
    v_url = str(realtime.get("upstream_url") or "")
    v_model = str(realtime.get("model") or "")
    v_bridge = realtime.get("bridge") or {}
    v_dialect = str(realtime.get("dialect") or "passthrough")
    if v_mode == "off":
        _add("voice_model", "实时语音模式", "pass", "已关闭（当前使用纯文本与画面模式）")
    elif not v_url:
        _add("voice_model", "实时语音模式", "warn", "已开启语音模式，但尚未填写语音服务地址", hint="请在「语音模型」页选择预设，或切换为「关闭（仅文本）」。")
    elif v_dialect in ("openai_webrtc", "bailian_webrtc") and not v_bridge.get("available"):
        _add("voice_model", "实时语音模式", "warn", f"已配置语音服务（{v_model or v_dialect}），建议启用内置语音桥接", hint="运行 `skydiving bridge-setup` 或在「语音模型」页点击「启用内置语音桥接」。", detail=f"dialect={v_dialect}")
    else:
        _add("voice_model", "实时语音模式", "pass", f"已配置：{v_model or '已填端点'}（模式：{v_mode}）", detail=f"dialect={v_dialect} | bridge={v_bridge.get('available')}")

    # 5. Local CA & system trust
    ca_exists = bool(env_info.get("ca_cert_exists"))
    ca_trusted = env_info.get("ca_trusted")
    if not ca_exists:
        _add("ca_trust", "本地证书与系统信任", "warn", "尚未生成本地安全证书", hint=hints["ca_missing"], detail=str(env_info.get("ca_cert_path") or ""))
    elif ca_trusted is True:
        _add("ca_trust", "本地证书与系统信任", "pass", "本地根证书已生成且受系统信任", detail=str(env_info.get("ca_cert_path") or ""))
    elif ca_trusted is False:
        _add("ca_trust", "本地证书与系统信任", "warn", "本地证书已生成，但系统尚未信任", hint=hints["ca_trust_fail"], detail=str(env_info.get("ca_cert_path") or ""))
    else:
        _add("ca_trust", "本地证书与系统信任", "warn", "本地证书已生成，未能自动确认系统信任状态", hint=hints["ca_trust_warn"], detail=str(env_info.get("ca_cert_path") or ""))

    # 6. Hosts routing & forwarder
    has_block = bool(routing.get("has_managed_block"))
    fwd_open = bool(fwd.get("port_open"))
    if has_block and fwd_open:
        _add("routing", "流量接管与端口转发", "pass", "Hosts 接管与本地 443 转发均已激活", detail=f"hosts={env_info.get('hosts_file', '')} | journal={routing.get('journal_state', '')}")
    elif has_block:
        _add("routing", "流量接管与端口转发", "warn", "Hosts 已接管，但本地 443 端口转发未运行", hint=hints["fwd_down"], detail=f"hosts={env_info.get('hosts_file', '')}")
    else:
        _add("routing", "流量接管与端口转发", "warn", "尚未开启流量接管（常规未启动状态）", hint=hints["hosts_fail"], detail=f"hosts={env_info.get('hosts_file', '')}")

    fail_cnt = sum(1 for c in checks if c["status"] == "fail")
    warn_cnt = sum(1 for c in checks if c["status"] == "warn")
    pass_cnt = sum(1 for c in checks if c["status"] == "pass")
    raw_status = str(result.get("status") or "ok")
    overall = "fail" if (raw_status == "fail" or fail_cnt) else ("warn" if (raw_status == "warn" or warn_cnt) else "pass")

    if overall == "pass":
        headline = "环境与配置状态正常"
    elif overall == "warn":
        headline = "配置可用，存在可优化提示"
    else:
        headline = f"发现 {fail_cnt} 项配置阻断，需要修复"

    return {
        "overall": overall,
        "overall_label": _STATUS_LABELS.get(overall, "提示"),
        "headline": headline,
        "subtitle": f"{pass_cnt} 项通过 · {warn_cnt} 项提示 · {fail_cnt} 项需修复（{os_label}）",
        "platform": plat,
        "platform_label": os_label,
        "counts": {"pass": pass_cnt, "warn": warn_cnt, "fail": fail_cnt, "total": len(checks)},
        "checks": checks,
    }


def _render_presentation_text(title: str, presented: Mapping[str, Any]) -> str:
    lines = [
        f"=== {title} ({presented.get('platform_label', '')}) ===",
        f"结论: {presented.get('headline', '')}",
        f"概览: {presented.get('subtitle', '')}",
        "",
    ]
    for item in presented.get("checks") or []:
        st = str(item.get("status") or "fail")
        tag = _STATUS_TAGS.get(st, "[FAIL]")
        lines.append(f"{tag} {item.get('label', '')}: {item.get('summary', '')}")
        hint = str(item.get("hint") or "").strip()
        if hint and st != "pass":
            lines.append(f"       建议: {hint}")
    lines.append("")
    lines.append("提示: 如需完整机器可读 JSON，请追加 --json 参数。")
    return "\n".join(lines)


def format_e2e_check_text(result: Mapping[str, Any]) -> str:
    """Render run_skydive_e2e_check() output as a readable plain-language terminal report."""
    return _render_presentation_text("Skydiving 全链路健康检查", present_e2e_check(result))


def format_doctor_text(result: Mapping[str, Any]) -> str:
    """Render run_doctor() output as a readable plain-language terminal report."""
    return _render_presentation_text("Skydiving 环境体检", present_doctor(result))
