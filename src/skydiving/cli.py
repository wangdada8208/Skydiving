"""Unified CLI entry point for Skydiving."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import signal
import sys
import traceback
import webbrowser
from pathlib import Path
from typing import Sequence

from .certs import (
    ensure_host_leaf_cert,
    inspect_ca_cert,
    install_ca_system_trust,
    verify_cert_system_trust,
)
from .config import ConfigError, load_config, load_effective_env
from .doctor import format_doctor_text, format_e2e_check_text, run_doctor, run_skydive_e2e_check
from .forwarder import (
    default_forwarder_pid_file,
    forwarder_status,
    run_forwarder_foreground,
    start_forwarder_daemon,
    stop_forwarder,
)
from .lifecycle import (
    ServerStack,
    _pid_file,
    _remove_pid_file,
    _write_pid_record,
    ensure_config_file,
    ensure_local_ca,
    initialize_local_workspace,
    run_down,
    run_up,
)
from .platform_ops import build_ca_trust_commands, default_ca_cert_path, default_hosts_file, normalize_platform
from .router import DualModelRouter
from .routes import TransactionalRouteManager
from .server import create_server
from .skydive_bridge import probe_bridge_capabilities, setup_bridge_venv
from .split_proxy import Socks5ProxyServer, SplitTLSServer
from .trace import TrajectoryRecorder
from .updater import apply_update, check_update


def build_parser() -> argparse.ArgumentParser:
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Output machine-readable JSON instead of plain-language summary",
    )

    p = argparse.ArgumentParser(prog="skydiving", description="Provider-agnostic bridge & transactional route manager for unmodified ChatGPT / Skydive desktop app")
    p.add_argument("--config", "-c", default=None, help="Path to TOML configuration file")
    p.add_argument("--json", dest="json_output", action="store_true", default=False, help="Output machine-readable JSON instead of plain-language summary")
    sub = p.add_subparsers(dest="command", required=False)

    for name in ("up", "down"):
        sp = sub.add_parser(name, parents=[json_parent], help=f"One-command {name} (recover, routes, server lifecycle)")
        sp.add_argument("--apply", action="store_true", help="Apply changes (default is dry-run)")
        sp.add_argument("--dry-run", action="store_true", help="Preview actions without mutating system files")
        sp.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)
        sp.add_argument("--ca-scope", choices=["user", "machine"], default="user")
        if name == "up":
            sp.add_argument("--no-serve", action="store_true", help="Prepare/apply without blocking on HTTP server")

    doc = sub.add_parser("doctor", parents=[json_parent], help="Check environment, model configuration, certificates, and routing health")
    doc.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)

    e2e = sub.add_parser("e2e-check", parents=[json_parent], help="Run live full-chain Skydive diagnostics")
    e2e.add_argument("--host", default=None)
    e2e.add_argument("--port", type=int, default=443)
    e2e.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)

    cfg = sub.add_parser("config", parents=[json_parent], help="Validate or display active sanitized configuration").add_subparsers(dest="config_cmd", required=True)
    cfg.add_parser("validate", parents=[json_parent], help="Validate configuration file and report warnings")
    cfg.add_parser("show", parents=[json_parent], help="Display active configuration (secrets redacted)")

    ca = sub.add_parser("ca-commands", parents=[json_parent], help="Print OS-specific Root CA trust and uninstall commands")
    ca.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)
    ca.add_argument("--scope", choices=["user", "machine"], default="user")

    ca_init = sub.add_parser("ca-init", parents=[json_parent], help="Generate local Root CA and Apple-compliant leaf cert in user space")
    ca_init.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)
    ca_init.add_argument("--scope", choices=["user", "machine"], default="machine")
    ca_init.add_argument("--trust", action="store_true", help="Also import local CA into OS trust store")

    ca_trust = sub.add_parser("ca-trust", parents=[json_parent], help="Verify or install local Root CA in OS trust store")
    ca_trust.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)
    ca_trust.add_argument("--scope", choices=["user", "machine"], default="machine")
    ca_trust.add_argument("--ca-path", default=None, help="Explicit absolute path to CA PEM (recommended when elevated)")
    ca_trust.add_argument("--leaf-path", default=None, help="Optional leaf PEM path for SSL verification")
    ca_trust.add_argument("--host", default=None)
    ca_trust.add_argument("--apply", action="store_true", help="Actually import CA into trust store")

    fw = sub.add_parser("forwarder", parents=[json_parent], help="Manage loopback TCP 443 -> split_tls_port transparent forwarder")
    fw_sub = fw.add_subparsers(dest="fw_cmd", required=True)
    for act, act_help in (
        ("start", "Start loopback TCP forwarder daemon"),
        ("stop", "Stop running loopback TCP forwarder"),
        ("status", "Check loopback TCP forwarder status"),
        ("run", "Run loopback TCP forwarder in foreground"),
    ):
        fsp = fw_sub.add_parser(act, parents=[json_parent], help=act_help)
        fsp.add_argument("--listen-port", type=int, default=443)
        fsp.add_argument("--target-port", type=int, default=None)
        fsp.add_argument("--pid-file", default=None)
        if act in ("start", "run"):
            fsp.add_argument("--log-file", default=None)
            fsp.add_argument("--listen-v4", default="127.0.0.1")
            fsp.add_argument("--listen-v6", default="::1")
            fsp.add_argument("--no-ipv6", action="store_true")
            fsp.add_argument(
                "--per-process-passthrough",
                dest="per_process_passthrough",
                action="store_true",
                default=None,
                help="Enable macOS per-process L4 TCP passthrough for non-Skydive apps",
            )
            fsp.add_argument(
                "--no-per-process-passthrough",
                dest="per_process_passthrough",
                action="store_false",
                help="Disable per-process L4 TCP passthrough (forward all :443 traffic to Split-TLS)",
            )
            fsp.add_argument(
                "--intercept-process",
                default=None,
                help="Comma-separated process names to route into Split-TLS (default from config: Skydive)",
            )
            fsp.add_argument(
                "--upstream-host",
                default=None,
                help="Fallback upstream hostname for L4 TCP passthrough (default from config target_hosts[0])",
            )
        if act == "start":
            fsp.add_argument("--restart", action="store_true")
        if act == "run":
            fsp.add_argument("--ready-file", default=None)

    rt = sub.add_parser("route-task", parents=[json_parent], help="Preview dual-model routing decision for a given task kind")
    rt.add_argument("task_kind")
    for flag in ("--previous-error", "--force-role", "--provider", "--model", "--thinking-level"):
        rt.add_argument(flag, default=None, choices=["primary", "secondary"] if flag == "--force-role" else None)
    rt.add_argument("--confidence", type=float, default=None)
    rt.add_argument("--retry-count", type=int, default=0)

    rm = sub.add_parser("routes", parents=[json_parent], help="Plan, apply, inspect, recover, or rollback transactional Hosts/routing rules")
    rm.add_argument("--platform", choices=["darwin", "win32", "linux"], default=None)
    rm_sub = rm.add_subparsers(dest="routes_cmd", required=True)
    for act, act_help in (
        ("plan", "Preview transactional routing plan"),
        ("status", "Inspect current Hosts and route journal status"),
        ("recover", "Recover from an interrupted route transaction"),
    ):
        rm_sub.add_parser(act, parents=[json_parent], help=act_help)
    for act, act_help in (
        ("apply", "Apply Hosts/routing rules (dry-run unless --apply)"),
        ("rollback", "Rollback Hosts/routing rules from snapshot (dry-run unless --apply)"),
    ):
        rm_sub.add_parser(act, parents=[json_parent], help=act_help).add_argument("--apply", action="store_true")

    tr = sub.add_parser("trace", parents=[json_parent], help="List or inspect recorded session trajectories").add_subparsers(dest="trace_cmd", required=True)
    tr.add_parser("list", parents=[json_parent], help="List recorded trace sessions")
    tr.add_parser("inspect", parents=[json_parent], help="Inspect events for a trace session").add_argument("session_id")

    srv = sub.add_parser("serve", parents=[json_parent], help="Start local HTTP control, Split-TLS, and SOCKS5 server stack")
    srv.add_argument("--host", default=None)
    srv.add_argument("--port", type=int, default=None)
    p_upd = sub.add_parser("update", parents=[json_parent], help="Check or apply Skydiving self-update")
    p_upd.add_argument("--check", action="store_true", help="Only check latest GitHub Release")
    p_upd.add_argument("--apply", action="store_true", help="Apply update (default is dry-run)")
    p_br = sub.add_parser("bridge-setup", parents=[json_parent], help="Check or install isolated aiortc venv for built-in Skydive WebRTC bridge")
    p_br.add_argument("--check", action="store_true", help="Only inspect bridge capability status")
    p_br.add_argument("--upgrade", action="store_true", help="Upgrade aiortc and websockets in the isolated venv")
    ui_p = sub.add_parser("ui", parents=[json_parent], help="Start server and open local Control Panel")
    ui_p.add_argument("--host", default=None)
    ui_p.add_argument("--port", type=int, default=None)
    ui_p.add_argument("--no-browser", action="store_true")
    return p


def _format_plain_value(val: object, indent: int = 0) -> list[str]:
    pad = "  " * indent
    if isinstance(val, dict):
        if not val:
            return [f"{pad}(空)"]
        lines: list[str] = []
        for k, v in val.items():
            if isinstance(v, (dict, list)):
                if not v:
                    lines.append(f"{pad}{k}: (空)")
                elif isinstance(v, list) and all(not isinstance(item, (dict, list)) for item in v):
                    lines.append(f"{pad}{k}: {', '.join(str(item) for item in v)}")
                else:
                    lines.append(f"{pad}{k}:")
                    lines.extend(_format_plain_value(v, indent + 1))
            else:
                lines.append(f"{pad}{k}: {v}")
        return lines
    if isinstance(val, list):
        if not val:
            return [f"{pad}(空)"]
        lines = []
        for item in val:
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}-")
                lines.extend(_format_plain_value(item, indent + 1))
            else:
                lines.append(f"{pad}- {item}")
        return lines
    return [f"{pad}{val}"]


def _format_cli_plain(command: str, data: object, *, dry_run: bool = False) -> str:
    if command == "doctor" and isinstance(data, dict):
        return format_doctor_text(data)
    if command == "e2e-check" and isinstance(data, dict):
        return format_e2e_check_text(data)

    lines: list[str] = []
    if dry_run:
        lines.append("[预览模式 Dry-Run] 当前未修改系统文件或执行实际变更；如需应用更改，请追加 --apply 参数。")
        lines.append("")

    if isinstance(data, dict):
        status = data.get("status")
        if status is not None:
            lines.append(f"状态: {status}")
        if command == "config" and "valid" in data:
            warns = data.get("warnings") or []
            lines.append("配置校验: 通过" if data.get("valid") else "配置校验: 失败")
            if warns:
                lines.append("告警:")
                for w in warns:
                    lines.append(f"  - {w}")
            else:
                lines.append("告警: 无")
            return "\n".join(lines)
        lines.extend(_format_plain_value(data))
    else:
        lines.extend(_format_plain_value(data))
    return "\n".join(lines)


def _out(data: object, *, as_json: bool = False, command: str = "", dry_run: bool = False) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return
    print(_format_cli_plain(command, data, dry_run=dry_run))


def _is_control_panel_running(host: str, port: int, *, timeout: float = 0.5) -> bool:
    import http.client

    target = host if host in ("127.0.0.1", "localhost", "::1") else "127.0.0.1"
    conn = http.client.HTTPConnection(target, int(port), timeout=timeout)
    try:
        conn.request("GET", "/healthz", headers={"Connection": "close"})
        resp = conn.getresponse()
        resp.read()
        return resp.status == 200
    except OSError:
        return False
    finally:
        conn.close()


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    as_json = bool(getattr(args, "json_output", False))
    cmd = args.command or "ui"
    cfg_path = ensure_config_file(args.config) if cmd in ("up", "down", "ui") else args.config
    eff_env, _ = load_effective_env(cfg_path, base_env=os.environ)
    for k, v in eff_env.items():
        if k not in os.environ or not os.environ[k].strip():
            os.environ[k] = v
    try:
        cfg = load_config(cfg_path, env=eff_env)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if cmd == "up":
        do_apply = bool(args.apply and not args.dry_run)
        res = run_up(cfg, apply=do_apply, platform_name=args.platform, ca_scope=args.ca_scope, start_server=not args.no_serve, config_path=cfg_path)
        _out(res, as_json=as_json, command=cmd, dry_run=not do_apply)
        return 1 if res.get("status") == "startup_failed" else 0
    elif cmd == "down":
        do_apply = bool(args.apply and not args.dry_run)
        _out(run_down(cfg, apply=do_apply, platform_name=args.platform, ca_scope=args.ca_scope), as_json=as_json, command=cmd, dry_run=not do_apply)
    elif cmd == "doctor":
        _out(run_doctor(cfg, platform_name=args.platform, config_path=cfg_path), as_json=as_json, command=cmd)
    elif cmd == "e2e-check":
        res = run_skydive_e2e_check(cfg, target_host=args.host, forward_port=args.port, platform_name=args.platform, config_path=cfg_path)
        _out(res, as_json=as_json, command=cmd)
        return 0 if res.get("overall") != "fail" else 1
    elif cmd == "config":
        _out({"valid": True, "warnings": cfg.validate()} if args.config_cmd == "validate" else cfg.to_public_dict(), as_json=as_json, command=cmd)
    elif cmd == "ca-commands":
        plat = normalize_platform(args.platform)
        ca_p = default_ca_cert_path("win32") if plat == "win32" and cfg.routing.ca_cert_path.startswith("~") else cfg.routing.ca_cert_path
        _out(build_ca_trust_commands(str(Path(ca_p).expanduser()), platform_name=plat, scope=args.scope), as_json=as_json, command=cmd)
    elif cmd == "ca-init":
        plat = normalize_platform(args.platform)
        ca_p = default_ca_cert_path("win32") if plat == "win32" and cfg.routing.ca_cert_path.startswith("~") else cfg.routing.ca_cert_path
        ca_path_obj = Path(ca_p).expanduser()
        res = ensure_local_ca(ca_path_obj, apply=True)
        primary_host = cfg.server.target_hosts[0] if cfg.server.target_hosts else "chatgpt.com"
        if res.get("status") in ("exists", "generated"):
            res["ca_info"] = inspect_ca_cert(ca_path_obj)
            res["leaf_cert"] = ensure_host_leaf_cert(primary_host, ca_path_obj, apply=True)
            leaf_path_obj = Path(res["leaf_cert"]["cert_path"]) if res["leaf_cert"].get("cert_path") else None
            if args.trust:
                res["trust_install"] = install_ca_system_trust(
                    ca_path_obj,
                    scope=args.scope,
                    platform_name=plat,
                    verify_leaf_path=leaf_path_obj,
                    verify_host=primary_host,
                )
            res["trust_status"] = verify_cert_system_trust(
                leaf_path_obj if (leaf_path_obj and leaf_path_obj.is_file()) else ca_path_obj,
                host=primary_host if (leaf_path_obj and leaf_path_obj.is_file()) else None,
                platform_name=plat,
            )
        res["trust_commands"] = build_ca_trust_commands(str(ca_path_obj), platform_name=plat, scope=args.scope)
        _out(res, as_json=as_json, command=cmd)
        return 0 if res.get("status") in ("exists", "generated") else 1
    elif cmd == "ca-trust":
        plat = normalize_platform(args.platform)
        ca_str = args.ca_path or (default_ca_cert_path("win32") if plat == "win32" and cfg.routing.ca_cert_path.startswith("~") else cfg.routing.ca_cert_path)
        ca_obj = Path(ca_str).expanduser()
        primary_host = args.host or (cfg.server.target_hosts[0] if cfg.server.target_hosts else "chatgpt.com")
        leaf_obj = Path(args.leaf_path).expanduser() if args.leaf_path else (ca_obj.parent / f"{primary_host.strip().lower()}.pem")
        if args.apply:
            res = install_ca_system_trust(
                ca_obj,
                scope=args.scope,
                platform_name=plat,
                verify_leaf_path=leaf_obj if leaf_obj.is_file() else None,
                verify_host=primary_host,
            )
            _out(res, as_json=as_json, command=cmd)
            return 0 if res.get("trusted") is True else 1
        target_cert = leaf_obj if leaf_obj.is_file() else ca_obj
        ver = verify_cert_system_trust(
            target_cert,
            host=primary_host if target_cert == leaf_obj else None,
            platform_name=plat,
        )
        _out(ver, as_json=as_json, command=cmd)
        return 0 if ver.get("trusted") is True else 1
    elif cmd == "forwarder":
        pid_file = Path(args.pid_file).expanduser() if args.pid_file else default_forwarder_pid_file(cfg.routing.state_dir)
        target_port = cfg.server.split_tls_port if args.target_port is None else args.target_port
        fc = args.fw_cmd
        if fc == "status":
            _out(forwarder_status(pid_file=pid_file, listen_port=args.listen_port, target_port=target_port), as_json=as_json, command=cmd)
            return 0
        if fc == "stop":
            res = stop_forwarder(pid_file=pid_file)
            _out(res, as_json=as_json, command=cmd)
            return 0 if res.get("status") in ("stopped", "no_pid_file", "stale_pid_cleaned") else 1
        if fc in ("start", "run"):
            eff_per_proc = (
                args.per_process_passthrough
                if args.per_process_passthrough is not None
                else (cfg.server.per_process_passthrough if sys.platform == "darwin" else False)
            )
            eff_intercept = args.intercept_process or cfg.server.intercept_process
            eff_upstream = args.upstream_host or (cfg.server.target_hosts[0] if cfg.server.target_hosts else "chatgpt.com")
        if fc == "start":
            res = start_forwarder_daemon(
                listen_port=args.listen_port,
                target_port=target_port,
                pid_file=pid_file,
                log_file=args.log_file,
                restart=bool(args.restart),
                listen_v4=args.listen_v4,
                listen_v6=None if args.no_ipv6 else args.listen_v6,
                per_process_passthrough=eff_per_proc,
                intercept_processes=eff_intercept,
                upstream_host=eff_upstream,
            )
            _out(res, as_json=as_json, command=cmd)
            return 0 if res.get("running") else 1
        if fc == "run":
            return run_forwarder_foreground(
                listen_port=args.listen_port,
                target_port=target_port,
                pid_file=pid_file,
                ready_file=args.ready_file,
                log_file=args.log_file,
                listen_v4=args.listen_v4,
                listen_v6=None if args.no_ipv6 else args.listen_v6,
                per_process_passthrough=eff_per_proc,
                intercept_processes=eff_intercept,
                upstream_host=eff_upstream,
            )
    elif cmd == "route-task":
        _out(DualModelRouter(cfg).route(
            args.task_kind, previous_error=args.previous_error, confidence=args.confidence,
            retry_count=args.retry_count, force_role=args.force_role,
            provider_override=args.provider, model_override=args.model, thinking_level_override=args.thinking_level,
        ).to_dict(), as_json=as_json, command=cmd)
    elif cmd == "routes":
        plat = normalize_platform(args.platform)
        hf = default_hosts_file("win32") if plat == "win32" and cfg.routing.hosts_file == "/etc/hosts" else cfg.routing.hosts_file
        ca_p = default_ca_cert_path("win32") if plat == "win32" and cfg.routing.ca_cert_path.startswith("~") else cfg.routing.ca_cert_path
        mgr = TransactionalRouteManager(
            state_dir=cfg.routing.state_dir, hosts_file=hf, pf_anchor=cfg.routing.pf_anchor,
            pf_anchor_file=cfg.routing.pf_anchor_file, target_hosts=cfg.server.target_hosts,
            split_tls_port=cfg.server.split_tls_port, socks5_port=cfg.server.socks5_port,
            ca_cert_path=ca_p, target_platform=plat,
        )
        rc = args.routes_cmd
        is_dry = rc in ("apply", "rollback") and not args.apply
        _out(
            mgr.plan().to_dict() if rc == "plan" else mgr.status() if rc == "status" else mgr.recover() if rc == "recover" else mgr.apply(dry_run=not args.apply) if rc == "apply" else mgr.rollback(dry_run=not args.apply),
            as_json=as_json,
            command=cmd,
            dry_run=is_dry,
        )
    elif cmd == "trace":
        rec = TrajectoryRecorder(cfg.trace.dir, max_sessions=cfg.trace.max_sessions, redact=cfg.trace.redact_secrets, async_mode=False)
        _out({"sessions": [s.to_dict() for s in rec.list_sessions()]} if args.trace_cmd == "list" else {"session_id": args.session_id, "events": rec.read_events(args.session_id)}, as_json=as_json, command=cmd)
    elif cmd == "ui":
        cfg.server.host = getattr(args, "host", None) or cfg.server.host
        cfg.server.port = getattr(args, "port", None) or cfg.server.port
        no_browser = bool(getattr(args, "no_browser", False))
        resolved_cfg = ensure_config_file(args.config)
        initialize_local_workspace(cfg, config_path=resolved_cfg)
        url = f"http://{cfg.server.host}:{cfg.server.port}/ui"
        if _is_control_panel_running(cfg.server.host, cfg.server.port):
            print(f"Skydiving Control Panel already running: {url}", flush=True)
            if not no_browser:
                webbrowser.open(url)
            return 0
        shutdown_token = secrets.token_hex(16)
        stack = ServerStack(cfg, config_path=resolved_cfg, shutdown_token=shutdown_token, allow_degraded=True)
        stack.start()
        url = f"http://{cfg.server.host}:{stack.control_port}/ui"
        pf = _pid_file(cfg.routing.state_dir)
        pid_rec = _write_pid_record(
            pf,
            pid=os.getpid(),
            control_host=cfg.server.host,
            control_port=stack.control_port,
            shutdown_token=shutdown_token,
        )
        active_pf = Path(pid_rec.get("pid_file") or pf)
        print(f"Skydiving Control Panel: {url}", flush=True)
        if not no_browser:
            webbrowser.open(url)
        try:
            stack.serve_forever()
        except KeyboardInterrupt:
            print("Skydiving shutting down cleanly...", flush=True)
        finally:
            stack.stop()
            _remove_pid_file(active_pf)
    elif cmd == "update":
        if args.check and not args.apply:
            _out(check_update(), as_json=as_json, command=cmd)
        else:
            _out(apply_update(dry_run=not args.apply), as_json=as_json, command=cmd, dry_run=not args.apply)
    elif cmd == "bridge-setup":
        if args.check:
            res = probe_bridge_capabilities(cfg_path, env=eff_env, use_cache=False)
            _out(res, as_json=as_json, command=cmd)
            return 0 if res.get("available") else 1
        res = setup_bridge_venv(cfg_path, env=eff_env, upgrade=bool(args.upgrade))
        _out(res, as_json=as_json, command=cmd)
        return 0 if res.get("ok") else 1
    elif cmd == "serve":
        cfg.server.host = args.host or cfg.server.host
        cfg.server.port = args.port or cfg.server.port
        resolved_cfg = ensure_config_file(args.config)
        shutdown_token = secrets.token_hex(16)
        stack = ServerStack(cfg, config_path=resolved_cfg, shutdown_token=shutdown_token, allow_degraded=True)
        stack.start()
        pf = _pid_file(cfg.routing.state_dir)
        pid_rec = _write_pid_record(
            pf,
            pid=os.getpid(),
            control_host=cfg.server.host,
            control_port=stack.control_port,
            shutdown_token=shutdown_token,
        )
        active_pf = Path(pid_rec.get("pid_file") or pf)
        try:
            stack.serve_forever()
        except KeyboardInterrupt:
            print("Skydiving shutting down cleanly...", flush=True)
        finally:
            stack.stop()
            _remove_pid_file(active_pf)
    else:
        return 1
    return 0
