"""Cross-platform OS adapter layer for macOS, Windows, and Linux.

All mutating OS commands (pfctl, netsh, ipconfig, certutil, security) are
returned strictly as declarative command plans for dry-run inspection or
explicit user-approved scripts. Nothing executes privileged mutations implicitly.
"""

from __future__ import annotations

import ctypes
import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def normalize_platform(platform_name: str | None = None) -> str:
    raw = (platform_name or sys.platform).strip().lower()
    if raw in ("darwin", "macos", "osx"):
        return "darwin"
    if raw.startswith("win"):
        return "win32"
    return "linux"


def _env_source(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def default_hosts_file(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        src = _env_source(env)
        sys_root = src.get("SystemRoot") or src.get("WINDIR") or r"C:\Windows"
        sys_root = sys_root.rstrip("\\/")
        return rf"{sys_root}\System32\drivers\etc\hosts"
    return "/etc/hosts"


def default_config_dir(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    plat = normalize_platform(platform_name)
    src = _env_source(env)
    if plat == "win32":
        base = src.get("APPDATA") or src.get("LOCALAPPDATA")
        if base:
            return rf"{base.rstrip(chr(92) + chr(47))}\Skydiving"
        return r"C:\ProgramData\Skydiving"
    if plat == "darwin":
        return "~/Library/Application Support/Skydiving"
    return "~/.config/skydiving"


def default_state_dir(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        base = _env_source(env).get("LOCALAPPDATA")
        if base:
            return rf"{base.rstrip(chr(92) + chr(47))}\Skydiving\state"
        return r"C:\ProgramData\Skydiving\state"
    return "./state"


def default_trace_dir(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        base = _env_source(env).get("LOCALAPPDATA")
        if base:
            return rf"{base.rstrip(chr(92) + chr(47))}\Skydiving\logs\traces"
        return r"C:\ProgramData\Skydiving\logs\traces"
    return "./logs/traces"


def default_ca_cert_path(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        base = _env_source(env).get("LOCALAPPDATA")
        if base:
            return rf"{base.rstrip(chr(92) + chr(47))}\Skydiving\certs\skydiving-ca.pem"
        return r"C:\ProgramData\Skydiving\certs\skydiving-ca.pem"
    return "~/.local/share/skydiving-certs/skydiving-ca.pem"


def is_admin(platform_name: str | None = None) -> bool:
    plat = normalize_platform(platform_name)
    actual = normalize_platform(sys.platform)
    if plat == "win32" and actual == "win32":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    if plat != "win32" and hasattr(os, "geteuid"):
        try:
            return os.geteuid() == 0
        except Exception:
            return False
    return False


def detect_line_ending(data: bytes, platform_name: str | None = None) -> str:
    if b"\r\n" in data:
        return "\r\n"
    if b"\n" in data:
        return "\n"
    return "\r\n" if normalize_platform(platform_name) == "win32" else "\n"


def clear_readonly_if_needed(path: Path) -> bool:
    """Clear read-only permission bit on an existing file before atomic replace."""
    if not path.exists():
        return False
    try:
        mode = path.stat().st_mode
        if not (mode & stat.S_IWUSR):
            os.chmod(path, mode | stat.S_IWUSR | stat.S_IRUSR)
            return True
    except OSError:
        return False
    return False


def detect_skydive_install(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    plat = normalize_platform(platform_name)
    actual = normalize_platform(sys.platform)
    src = _env_source(env)

    if plat == "darwin":
        candidates = ["/Applications/Skydive.app", "/Applications/ChatGPT.app"]
        found = [p for p in candidates if actual == "darwin" and Path(p).exists()]
        return {
            "platform": "darwin",
            "installed": bool(found),
            "paths_checked": candidates,
            "paths_found": found,
            "note": "Official macOS ChatGPT / Skydive desktop app.",
        }

    if plat == "win32":
        local_app = (src.get("LOCALAPPDATA") or "").rstrip("\\/")
        prog_files = (src.get("ProgramFiles") or r"C:\Program Files").rstrip("\\/")
        candidates = [
            rf"{local_app}\Programs\ChatGPT\ChatGPT.exe" if local_app else r"%LOCALAPPDATA%\Programs\ChatGPT\ChatGPT.exe",
            rf"{prog_files}\OpenAI\ChatGPT\ChatGPT.exe",
        ]
        found = [p for p in candidates if actual == "win32" and Path(p).exists()]
        return {
            "platform": "win32",
            "installed": bool(found),
            "paths_checked": candidates,
            "paths_found": found,
            "store_package_hint": "Microsoft Store ChatGPT app (prefer ChatGPT over ChatGPT Classic)",
            "note": (
                "Skydive is available in the ChatGPT desktop app for Windows "
                "(OpenAI update, Dec 18, 2026)."
            ),
        }

    return {
        "platform": plat,
        "installed": False,
        "paths_checked": [],
        "paths_found": [],
        "note": "Desktop Skydive app is macOS/Windows only; Linux hosts run core bridge/router/tests.",
    }


def build_dns_flush_command(platform_name: str | None = None) -> list[str]:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        return ["ipconfig", "/flushdns"]
    if plat == "darwin":
        return ["dscacheutil", "-flushcache"]
    return ["resolvectl", "flush-caches"]


def build_windows_firewall_commands(
    rule_name: str = "Skydiving Loopback Bridge",
    *,
    split_tls_port: int = 8443,
    socks5_port: int = 1086,
) -> dict[str, list[str]]:
    ports = f"{split_tls_port},{socks5_port}"
    return {
        "apply": [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={rule_name}",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            f"localport={ports}",
            "remoteip=127.0.0.1",
            "profile=any",
        ],
        "rollback": [
            "netsh",
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            f"name={rule_name}",
        ],
    }


def build_windows_proxy_plan(
    *,
    host: str = "127.0.0.1",
    split_tls_port: int = 8443,
    socks5_port: int = 1086,
) -> dict[str, Any]:
    return {
        "winhttp_status": ["netsh", "winhttp", "show", "proxy"],
        "portproxy_apply": [
            "netsh",
            "interface",
            "portproxy",
            "add",
            "v4tov4",
            "listenaddress=127.0.0.1",
            "listenport=443",
            f"connectaddress={host}",
            f"connectport={split_tls_port}",
        ],
        "portproxy_rollback": [
            "netsh",
            "interface",
            "portproxy",
            "delete",
            "v4tov4",
            "listenaddress=127.0.0.1",
            "listenport=443",
        ],
        "socks5_endpoint": f"socks5://{host}:{socks5_port}",
        "firewall": build_windows_firewall_commands(
            split_tls_port=split_tls_port,
            socks5_port=socks5_port,
        ),
        "requires_admin": True,
    }


def build_ca_trust_commands(
    ca_cert_path: str,
    *,
    platform_name: str | None = None,
    scope: str = "user",
    cert_identifier: str = "Skydiving Local CA",
) -> dict[str, Any]:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported Windows cert store scope: {scope!r} (use 'user' or 'machine')")
        if scope == "user":
            apply_cmd = ["certutil", "-addstore", "-user", "Root", ca_cert_path]
            rollback_cmd = ["certutil", "-delstore", "-user", "Root", cert_identifier]
            requires_admin = False
        else:
            apply_cmd = ["certutil", "-addstore", "Root", ca_cert_path]
            rollback_cmd = ["certutil", "-delstore", "Root", cert_identifier]
            requires_admin = True
        return {
            "platform": "win32",
            "scope": scope,
            "requires_admin": requires_admin,
            "apply": apply_cmd,
            "rollback": rollback_cmd,
        }

    if plat == "darwin":
        return {
            "platform": "darwin",
            "scope": scope,
            "requires_admin": scope == "machine",
            "apply": [
                "security",
                "add-trusted-cert",
                "-d",
                "-r",
                "trustRoot",
                "-k",
                "/Library/Keychains/System.keychain" if scope == "machine" else "~/Library/Keychains/login.keychain-db",
                ca_cert_path,
            ],
            "rollback": ["security", "remove-trusted-cert", "-d", ca_cert_path],
        }

    return {
        "platform": plat,
        "scope": scope,
        "requires_admin": False,
        "apply": [],
        "rollback": [],
        "note": "Root CA trust installation is only applicable on macOS or Windows hosts.",
    }
