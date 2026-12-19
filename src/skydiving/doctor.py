"""Cross-platform healthcheck and environment diagnostics (`skydiving doctor`)."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .config import MODEL_THINKING_RULES, SkydivingConfig, load_effective_env
from .platform_ops import (
    default_ca_cert_path, default_config_dir, default_hosts_file, default_state_dir,
    default_trace_dir, detect_skydive_install, is_admin, normalize_platform,
)
from .routes import TransactionalRouteManager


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
        return {
            "provider": s.provider, "model": s.model, "thinking_level": s.thinking_level,
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(s.model.strip().lower(), ())),
            "api_key_env": p.api_key_env, "api_key_configured": p.has_api_key(env_map),
        }

    notes: list[str] = []
    if is_win:
        notes += [
            "Windows host detected: run PowerShell as Administrator for hosts edits, netsh portproxy/firewall rules, or machine-scope certutil Root CA trust. User-scope certutil (-user Root) works without elevation.",
            "If both ChatGPT and ChatGPT Classic are installed from Microsoft Store, use the newer ChatGPT desktop app for Skydive.",
        ]
    elif not is_mac:
        notes.append("Running on non-macOS/non-Windows host: core bridge/router/redaction/trace/route-journal work here; live ChatGPT/Skydive desktop interception requires macOS or Windows.")
    for role, slot in (("Primary", config.dual_model.primary), ("Secondary", config.dual_model.secondary)):
        if role == "Secondary" and not config.dual_model.enabled:
            continue
        prov = config.providers[slot.provider]
        if not prov.has_api_key(env_map):
            notes.append(f"{role} provider '{slot.provider}' API key env '{prov.api_key_env}' is not set.")

    return {
        "status": "warn" if warnings else "ok", "warnings": warnings, "notes": notes,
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
            "loaded_env_files": loaded_env_files,
        },
        "dual_model": {"enabled": config.dual_model.enabled, "primary": _slot(config.dual_model.primary), "secondary": _slot(config.dual_model.secondary)},
        "realtime": {
            "voice_mode": config.realtime.voice_mode,
            "upstream_configured": bool(config.realtime.upstream_url.strip()),
            "api_key_env": config.realtime.api_key_env,
            "realtime_api_key_configured": config.realtime.has_api_key(
                primary_key_env=config.providers[config.dual_model.primary.provider].api_key_env,
                env=env_map,
            ),
        },
        "routing": mgr.status(),
        "trace_dir": default_trace_dir(plat, env) if is_win else str(Path(config.trace.dir).expanduser()),
    }
