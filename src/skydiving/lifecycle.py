"""One-command lifecycle orchestration (`skydiving up` / `skydiving down`)."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Any, Callable

from .config import SkydivingConfig
from .platform_ops import (
    build_ca_trust_commands,
    default_ca_cert_path,
    default_hosts_file,
    normalize_platform,
)
from .routes import TransactionalRouteManager
from .server import create_server


def ensure_config_file(config_path: str | None) -> str | None:
    """Copy config/skydiving.example.toml -> config/skydiving.toml if missing."""
    if config_path:
        p = Path(config_path).expanduser()
        if p.is_file():
            return str(p)
        example = p.with_name("skydiving.example.toml")
        if p.name == "skydiving.toml" and example.is_file():
            shutil.copy2(example, p)
            return str(p)
        return str(p)
    default_cfg = Path("config/skydiving.toml")
    example_cfg = Path("config/skydiving.example.toml")
    if not default_cfg.is_file() and example_cfg.is_file():
        shutil.copy2(example_cfg, default_cfg)
        return str(default_cfg)
    return str(default_cfg) if default_cfg.is_file() else (str(example_cfg) if example_cfg.is_file() else None)


def _effective_paths(config: SkydivingConfig, plat: str) -> tuple[str, str]:
    hosts = default_hosts_file("win32") if plat == "win32" and config.routing.hosts_file == "/etc/hosts" else config.routing.hosts_file
    ca = default_ca_cert_path("win32") if plat == "win32" and config.routing.ca_cert_path.startswith("~") else config.routing.ca_cert_path
    return hosts, ca


def _make_manager(config: SkydivingConfig, plat: str) -> TransactionalRouteManager:
    hosts, ca = _effective_paths(config, plat)
    return TransactionalRouteManager(
        state_dir=config.routing.state_dir,
        hosts_file=hosts,
        pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port,
        socks5_port=config.server.socks5_port,
        ca_cert_path=ca,
        target_platform=plat,
    )


def ensure_local_ca(ca_cert_path: Path, *, apply: bool) -> dict[str, Any]:
    """Ensure local Root CA cert exists; generate via openssl when apply=True and available."""
    if ca_cert_path.is_file():
        return {"status": "exists", "path": str(ca_cert_path), "generated": False}
    if not apply:
        return {"status": "missing_dry_run", "path": str(ca_cert_path), "generated": False}
    openssl = shutil.which("openssl")
    if not openssl:
        return {"status": "openssl_unavailable", "path": str(ca_cert_path), "generated": False, "note": "Install OpenSSL to auto-generate a local Root CA cert."}
    ca_cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path = ca_cert_path.with_suffix(".key")
    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
        "-keyout", str(key_path), "-out", str(ca_cert_path),
        "-subj", "/CN=Skydiving Local CA",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        return {"status": "generation_failed", "path": str(ca_cert_path), "generated": False, "error": res.stderr.strip()[:300]}
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return {"status": "generated", "path": str(ca_cert_path), "key_path": str(key_path), "generated": True}


def _pid_file(state_dir: str | Path) -> Path:
    return Path(state_dir).expanduser() / "skydiving.pid"


def _stop_tracked_pid(state_dir: str | Path, *, apply: bool) -> dict[str, Any]:
    pf = _pid_file(state_dir)
    if not pf.is_file():
        return {"status": "no_pid_file", "stopped": False}
    try:
        pid = int(pf.read_text(encoding="utf-8").strip())
    except ValueError:
        if apply:
            pf.unlink(missing_ok=True)
        return {"status": "invalid_pid_file", "stopped": False}
    if not apply:
        return {"status": "dry_run", "pid": pid, "stopped": False}
    stopped = False
    try:
        os.kill(pid, signal.SIGTERM)
        stopped = True
    except ProcessLookupError:
        pass
    except OSError as exc:
        return {"status": "signal_error", "pid": pid, "stopped": False, "error": str(exc)}
    pf.unlink(missing_ok=True)
    return {"status": "stopped" if stopped else "stale_pid", "pid": pid, "stopped": stopped}


def run_up(
    config: SkydivingConfig,
    *,
    apply: bool = False,
    platform_name: str | None = None,
    ca_scope: str = "user",
    start_server: bool = True,
    serve_fn: Callable[[SkydivingConfig], None] | None = None,
) -> dict[str, Any]:
    """One-command start: recover -> CA check/plan -> apply routes -> serve with auto-rollback."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    mgr = _make_manager(config, plat)

    recovery = mgr.recover()
    ca_cert = ensure_local_ca(Path(ca_str).expanduser(), apply=apply)
    ca_trust = build_ca_trust_commands(ca_str, platform_name=plat, scope=ca_scope)
    apply_res = mgr.apply(dry_run=not apply)

    primary = config.dual_model.primary
    api_key_ready = config.providers[primary.provider].has_api_key()
    warnings: list[str] = []
    if not api_key_ready:
        env_name = config.providers[primary.provider].api_key_env
        warnings.append(f"API key env '{env_name}' is not set yet; running in local/control mode.")

    summary: dict[str, Any] = {
        "action": "up",
        "mode": "apply" if apply else "dry_run",
        "os_platform": plat,
        "api_key_configured": api_key_ready,
        "warnings": warnings,
        "recovery": recovery,
        "ca_cert": ca_cert,
        "ca_trust_plan": ca_trust,
        "routes": apply_res,
        "served": False,
        "auto_rolled_back": False,
    }

    if not apply or not start_server:
        return summary

    pf = _pid_file(config.routing.state_dir)
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(str(os.getpid()), encoding="utf-8")

    def _run_server() -> None:
        if serve_fn is not None:
            serve_fn(config)
            return
        srv = create_server(config)
        print(f"Skydiving listening on http://{config.server.host}:{config.server.port} (Ctrl+C to stop & rollback)", flush=True)
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        try:
            srv.serve_forever()
        finally:
            signal.signal(signal.SIGTERM, prev_sigterm)
            srv.server_close()

    try:
        summary["served"] = True
        _run_server()
    except KeyboardInterrupt:
        summary["interrupted"] = True
    finally:
        summary["rollback"] = mgr.rollback(dry_run=False)
        summary["auto_rolled_back"] = True
        pf.unlink(missing_ok=True)
    return summary


def run_down(
    config: SkydivingConfig,
    *,
    apply: bool = False,
    platform_name: str | None = None,
    ca_scope: str = "user",
) -> dict[str, Any]:
    """One-command stop & exact rollback of hosts/routes."""
    plat = normalize_platform(platform_name)
    _, ca_str = _effective_paths(config, plat)
    mgr = _make_manager(config, plat)
    pid_res = _stop_tracked_pid(config.routing.state_dir, apply=apply)
    recovery = mgr.recover() if apply else {"status": "skipped_dry_run", "recovered": False}
    rb = mgr.rollback(dry_run=not apply)
    return {
        "action": "down",
        "mode": "apply" if apply else "dry_run",
        "os_platform": plat,
        "process": pid_res,
        "recovery": recovery,
        "rollback": rb,
        "ca_trust_rollback_plan": build_ca_trust_commands(ca_str, platform_name=plat, scope=ca_scope)["rollback"],
    }
