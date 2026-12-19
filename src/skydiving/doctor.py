"""Healthcheck and environment diagnostics CLI engine (`skydiving doctor`)."""

from __future__ import annotations

import platform
import shutil
import sys
from pathlib import Path
from typing import Any

from .config import MODEL_THINKING_RULES, SkydivingConfig
from .routes import TransactionalRouteManager


def run_doctor(config: SkydivingConfig) -> dict[str, Any]:
    """Return a structured, secret-free diagnostic report."""
    warnings = config.validate()
    os_name = platform.system()
    route_mgr = TransactionalRouteManager(
        state_dir=config.routing.state_dir,
        hosts_file=config.routing.hosts_file,
        pf_anchor=config.routing.pf_anchor,
        pf_anchor_file=config.routing.pf_anchor_file,
        target_hosts=config.server.target_hosts,
        split_tls_port=config.server.split_tls_port,
    )

    primary = config.dual_model.primary
    secondary = config.dual_model.secondary
    primary_provider = config.providers[primary.provider]
    secondary_provider = config.providers[secondary.provider]

    ca_path = Path(config.routing.ca_cert_path).expanduser()
    skydive_app_exists = Path("/Applications/Skydive.app").exists() if os_name == "Darwin" else False

    checks = {
        "python_version": sys.version.split()[0],
        "os": os_name,
        "platform": platform.platform(),
        "is_macos": os_name == "Darwin",
        "skydive_app_installed": skydive_app_exists,
        "openssl_available": shutil.which("openssl") is not None,
        "pfctl_available": shutil.which("pfctl") is not None,
        "ca_cert_exists": ca_path.is_file(),
        "ca_cert_path": str(ca_path),
    }

    dual_model_report = {
        "enabled": config.dual_model.enabled,
        "primary": {
            "provider": primary.provider,
            "model": primary.model,
            "thinking_level": primary.thinking_level,
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(primary.model, ())),
            "api_key_env": primary_provider.api_key_env,
            "api_key_configured": primary_provider.has_api_key(),
        },
        "secondary": {
            "provider": secondary.provider,
            "model": secondary.model,
            "thinking_level": secondary.thinking_level,
            "supported_thinking_levels": list(MODEL_THINKING_RULES.get(secondary.model, ())),
            "api_key_env": secondary_provider.api_key_env,
            "api_key_configured": secondary_provider.has_api_key(),
        },
    }

    status = "ok"
    if warnings:
        status = "warn"

    notes: list[str] = []
    if not checks["is_macos"]:
        notes.append(
            "Running on non-macOS host: core bridge/router/redaction/trace/route-journal work here; "
            "live Skydive.app, pfctl, and macOS Keychain CA trust require macOS."
        )
    if not primary_provider.has_api_key():
        notes.append(
            f"Primary provider '{primary.provider}' API key env '{primary_provider.api_key_env}' is not set."
        )
    if not secondary_provider.has_api_key():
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
        "trace_dir": str(Path(config.trace.dir).expanduser()),
    }
