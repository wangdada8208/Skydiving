"""Unified CLI entry point for Skydiving."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .config import ConfigError, load_config
from .doctor import run_doctor
from .router import DualModelRouter
from .routes import TransactionalRouteManager
from .server import create_server
from .trace import TrajectoryRecorder


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skydiving",
        description="Dual-model, provider-agnostic bridge & transactional route manager for Skydive.app",
    )
    parser.add_argument("--config", "-c", help="Path to TOML configuration file", default=None)

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Run environment, config, dual-model, and route diagnostics")

    cfg_p = sub.add_parser("config", help="Inspect or validate configuration")
    cfg_sub = cfg_p.add_subparsers(dest="config_cmd", required=True)
    cfg_sub.add_parser("validate", help="Validate config and thinking_level compatibility")
    cfg_sub.add_parser("show", help="Print secret-free effective config as JSON")

    rt_p = sub.add_parser("route-task", help="Preview dual-model routing decision for a task")
    rt_p.add_argument("task_kind", help="e.g. planning, reasoning, action_execution, code_edit, tool_call")
    rt_p.add_argument("--previous-error", default=None)
    rt_p.add_argument("--confidence", type=float, default=None)
    rt_p.add_argument("--retry-count", type=int, default=0)
    rt_p.add_argument("--force-role", choices=["primary", "secondary"], default=None)
    rt_p.add_argument("--provider", default=None)
    rt_p.add_argument("--model", default=None)
    rt_p.add_argument("--thinking-level", default=None)

    rm_p = sub.add_parser("routes", help="Manage transactional hosts/pf routes")
    rm_sub = rm_p.add_subparsers(dest="routes_cmd", required=True)
    for action in ("plan", "status", "recover"):
        rm_sub.add_parser(action)
    apply_p = rm_sub.add_parser("apply")
    apply_p.add_argument("--apply", action="store_true", help="Actually mutate files (default is dry-run)")
    rb_p = rm_sub.add_parser("rollback")
    rb_p.add_argument("--apply", action="store_true", help="Actually restore snapshot (default is dry-run)")

    tr_p = sub.add_parser("trace", help="Inspect recorded trajectory sessions")
    tr_sub = tr_p.add_subparsers(dest="trace_cmd", required=True)
    tr_sub.add_parser("list")
    insp_p = tr_sub.add_parser("inspect")
    insp_p.add_argument("session_id")

    srv_p = sub.add_parser("serve", help="Start the Skydiving HTTP bridge/control server")
    srv_p.add_argument("--host", default=None)
    srv_p.add_argument("--port", type=int, default=None)

    return parser


def _print_json(data: object) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    if args.command == "doctor":
        _print_json(run_doctor(config))
        return 0

    if args.command == "config":
        if args.config_cmd == "validate":
            warnings = config.validate()
            _print_json({"valid": True, "warnings": warnings})
            return 0
        if args.config_cmd == "show":
            _print_json(config.to_public_dict())
            return 0

    if args.command == "route-task":
        router = DualModelRouter(config)
        decision = router.route(
            args.task_kind,
            previous_error=args.previous_error,
            confidence=args.confidence,
            retry_count=args.retry_count,
            force_role=args.force_role,
            provider_override=args.provider,
            model_override=args.model,
            thinking_level_override=args.thinking_level,
        )
        _print_json(decision.to_dict())
        return 0

    if args.command == "routes":
        mgr = TransactionalRouteManager(
            state_dir=config.routing.state_dir,
            hosts_file=config.routing.hosts_file,
            pf_anchor=config.routing.pf_anchor,
            pf_anchor_file=config.routing.pf_anchor_file,
            target_hosts=config.server.target_hosts,
            split_tls_port=config.server.split_tls_port,
        )
        if args.routes_cmd == "plan":
            _print_json(mgr.plan().to_dict())
        elif args.routes_cmd == "status":
            _print_json(mgr.status())
        elif args.routes_cmd == "recover":
            _print_json(mgr.recover())
        elif args.routes_cmd == "apply":
            _print_json(mgr.apply(dry_run=not args.apply))
        elif args.routes_cmd == "rollback":
            _print_json(mgr.rollback(dry_run=not args.apply))
        return 0

    if args.command == "trace":
        recorder = TrajectoryRecorder(
            config.trace.dir,
            max_sessions=config.trace.max_sessions,
            redact=config.trace.redact_secrets,
        )
        if args.trace_cmd == "list":
            _print_json({"sessions": [s.to_dict() for s in recorder.list_sessions()]})
        elif args.trace_cmd == "inspect":
            _print_json({"session_id": args.session_id, "events": recorder.read_events(args.session_id)})
        return 0

    if args.command == "serve":
        if args.host:
            config.server.host = args.host
        if args.port:
            config.server.port = args.port
        srv = create_server(config)
        print(f"Skydiving listening on http://{config.server.host}:{config.server.port}", flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    return 1
