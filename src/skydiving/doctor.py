"""Cross-platform healthcheck and environment diagnostics (`skydiving doctor`)."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .config import MODEL_THINKING_RULES, SkydivingConfig
from .platform_ops import (
    default_ca_cert_path,
    default_config_dir,
    default_hosts_file,
    default_state_dir,
    default_trace_dir,
    detect_skydive_install,
    is_admin,
    normalize_platform,
)
from .routes import TransactionalRouteManager


def run_doctor(
    config: SkydivingConfig,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Return a structured, secret-free diagnostic report for macOS, Windows, or Linux."""
    warnings = config.validate()
    norm_plat = normalize_platform(platform_name)
    is_macos = norm_plat == "darwin"
    is_windows = norm_plat == "win32"

    effective_hosts = (
        default_hosts_file("win32", env)
        if is_windows and config.routing.hosts_file == "/etc/hosts"
        else config.routing.hosts_file
    )
    effective_ca = (
        default_ca_cert_path("win32", env)
        if is_windows and config.routing.ca_cert_path.startswith("~")
        else config.routing.ca_cert_path
    )

    route_mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir,
        hosts_file=effective_hosts,
        pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port,
        socks5_port=config.server.socks5_port,
        ca_cert_path=effective_ca,
        target_platform=norm_plat,
    )

    primary = config.dual_model.primary
    secondary = config.dual_model.secondary
    primary_provider = config.providers[primary.provider]
    secondary_provider = config.providers[secondary.provider]

    ca_path = Path(effective_ca).expanduser()
    hosts_path = Path(effective_hosts).expanduser()
    skydive_info = detect_skydive_install(norm_plat, env)

    os_display = {"darwin": "Darwin", "win32": "Windows", "linux": "Linux"}.get(norm_plat, platform.system())

    checks: dict[str, Any] = {
        "python_version": sys.version.split()[0],
        "os": os_display,
        "platform": platform.platform(),
        "normalized_platform": norm_plat,
        "is_macos": is_macos,
        "is_windows": is_windows,
        "is_admin": is_admin(norm_plat),
        "config_dir": default_config_dir(norm_plat, env),
        "state_dir": default_state_dir(norm_plat, env) if is_windows else config.routing.state_dir,
        "hosts_file": str(hosts_path),
        "hosts_readable": os.access(hosts_path, os.R_OK) if hosts_path.exists() else False,
        "hosts_writable": os.access(hosts_path, os.W_OK) if hosts_path.exists() else False,
        "skydive_app_installed": bool(skydive_info["installed"]),
        "skydive_install": skydive_info,
        "openssl_available": shutil.which("openssl") is not None,
        "pfctl_available": shutil.which("pfctl") is not None if is_macos else False,
        "ipconfig_available": shutil.which("ipconfig") is not None if is_windows else False,
        "netsh_available": shutil.which("netsh") is not None if is_windows else False,
        "certutil_available": shutil.which("certutil") is not None if is_windows else False,
        "ca_cert_exists": ca_path.is_file(),
        "ca_cert_path": str(ca_path),
    }

    env_map = dict(env) if env is not None else None
    dual_model_report = {
        "enabled": config.dual_model.enabled,
        "primary": {
            "provider": primary.provider,
            "model": primary.model,
            "thinking_level": primary.thinking_level,
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(primary.model, ())),
            "api_key_env": primary_provider.api_key_env,
            "api_key_configured": primary_provider.has_api_key(env_map),
        },
        "secondary": {
            "provider": secondary.provider,
            "model": secondary.model,
            "thinking_level": secondary.thinking_level,
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(secondary.model, ())),
            "api_key_env": secondary_provider.api_key_env,
            "api_key_configured": secondary_provider.has_api_key(env_map),
        },
    }

    status = "warn" if warnings else "ok"
    notes: list[str] = []
    if is_windows:
        notes.append(
            "Windows host detected: run PowerShell as Administrator for hosts edits, "
            "netsh portproxy/firewall rules, or machine-scope certutil Root CA trust. "
            "User-scope certutil (-user Root) works without elevation."
        )
        notes.append(
            "If both ChatGPT and ChatGPT Classic are installed from Microsoft Store, "
            "use the newer ChatGPT desktop app for Skydive."
        )
    elif not is_macos:
        notes.append(
            "Running on non-macOS/non-Windows host: core bridge/router/redaction/trace/route-journal "
            "work here; live ChatGPT/Skydive desktop interception requires macOS or Windows."
        )

    if not primary_provider.has_api_key(env_map):
        notes.append(
            f"Primary provider '{primary.provider}' API key env '{primary_provider.api_key_env}' is not set."
        )
    if config.dual_model.enabled and not secondary_provider.has_api_key(env_map):
        notes.append(
            f"Secondary provider '{secondary.provider}' API key env '{secondary_provider.api_key_env}' is not set."
        )

    return {
        "status": status,
        "warnings": warnings,
        "notes": notes,
        "environment": checks,
        "dual_model": dual_model_report,
        "routing": route_mgr.status(),
        "trace_dir": default_trace_dir(norm_plat, env) if is_windows else str(Path(config.trace.dir).expanduser()),
    }
