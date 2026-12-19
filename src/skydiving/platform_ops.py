"""Cross-platform OS adapter layer for macOS, Windows, and Linux."""

from __future__ import annotations

import ctypes
import os
import shlex
import shutil
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any


def normalize_platform(platform_name: str | None = None) -> str:
    raw = (platform_name or sys.platform).strip().lower()
    if raw in ("darwin", "macos", "osx"):
        return "darwin"
    return "win32" if raw.startswith("win") else "linux"


def _win_dir(env: Mapping[str, str] | None, var: str, *parts: str, fallback: str) -> str:
    base = (os.environ if env is None else env).get(var)
    if base:
        return base.rstrip("\\/") + "\\" + "\\".join(parts)
    return fallback


def default_hosts_file(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> str:
    if normalize_platform(platform_name) == "win32":
        src = os.environ if env is None else env
        root = (src.get("SystemRoot") or src.get("WINDIR") or r"C:\Windows").rstrip("\\/")
        return rf"{root}\System32\drivers\etc\hosts"
    return "/etc/hosts"


def default_config_dir(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> str:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        src = os.environ if env is None else env
        var = "APPDATA" if src.get("APPDATA") else "LOCALAPPDATA"
        return _win_dir(src, var, "Skydiving", fallback=r"C:\ProgramData\Skydiving")
    return "~/Library/Application Support/Skydiving" if plat == "darwin" else "~/.config/skydiving"


def default_state_dir(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> str:
    return _win_dir(env, "LOCALAPPDATA", "Skydiving", "state", fallback=r"C:\ProgramData\Skydiving\state") if normalize_platform(platform_name) == "win32" else "./state"


def default_trace_dir(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> str:
    return _win_dir(env, "LOCALAPPDATA", "Skydiving", "logs", "traces", fallback=r"C:\ProgramData\Skydiving\logs\traces") if normalize_platform(platform_name) == "win32" else "./logs/traces"


def default_ca_cert_path(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> str:
    return _win_dir(env, "LOCALAPPDATA", "Skydiving", "certs", "skydiving-ca.pem", fallback=r"C:\ProgramData\Skydiving\certs\skydiving-ca.pem") if normalize_platform(platform_name) == "win32" else "~/.local/share/skydiving-certs/skydiving-ca.pem"


def is_admin(platform_name: str | None = None) -> bool:
    plat, actual = normalize_platform(platform_name), normalize_platform(sys.platform)
    try:
        if plat == "win32" and actual == "win32":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        if plat != "win32" and hasattr(os, "geteuid"):
            return os.geteuid() == 0
    except Exception:
        pass
    return False


def detect_line_ending(data: bytes, platform_name: str | None = None) -> str:
    if b"\r\n" in data:
        return "\r\n"
    if b"\n" in data:
        return "\n"
    return "\r\n" if normalize_platform(platform_name) == "win32" else "\n"


def clear_readonly_if_needed(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        mode = path.stat().st_mode
        if not (mode & stat.S_IWUSR):
            os.chmod(path, mode | stat.S_IWUSR | stat.S_IRUSR)
            return True
    except OSError:
        pass
    return False


def _is_posix() -> bool:
    return os.name == "posix"


def resolve_invoking_user_ids(env: Mapping[str, str] | None = None) -> tuple[int, int] | None:
    """Return (uid, gid) of the non-root invoking user when running elevated on POSIX, else None."""
    if not _is_posix():
        return None
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return None
    try:
        if geteuid() != 0:
            return None
    except OSError:
        return None

    source = os.environ if env is None else env
    raw_uid = (source.get("SUDO_UID") or "").strip()
    raw_gid = (source.get("SUDO_GID") or "").strip()
    if raw_uid.isdigit():
        uid = int(raw_uid)
        if uid > 0:
            if raw_gid.isdigit():
                return (uid, int(raw_gid))
            try:
                import pwd

                pw = pwd.getpwuid(uid)
                return (int(pw.pw_uid), int(pw.pw_gid))
            except (ImportError, KeyError, OSError):
                pass

    for key in ("SUDO_USER", "SKYDIVING_REAL_USER"):
        username = (source.get(key) or "").strip()
        if not username or username == "root":
            continue
        try:
            import pwd

            pw = pwd.getpwnam(username)
            if pw.pw_uid > 0:
                return (int(pw.pw_uid), int(pw.pw_gid))
        except (ImportError, KeyError, OSError):
            continue
    return None


def restore_user_ownership(
    path: str | Path,
    *,
    recursive: bool = False,
    stop_at: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Best-effort chown back to invoking non-root user when running elevated on POSIX.

    Safe no-op on Windows, when not running as root, or when no invoking non-root user is known.
    Never follows symlinks.
    """
    if not _is_posix() or not hasattr(os, "chown"):
        return False
    ids = resolve_invoking_user_ids(env)
    if ids is None:
        return False
    uid, gid = ids
    target = Path(path).expanduser()
    if not target.exists() or target.is_symlink():
        return False

    changed = False

    def _chown_one(p: Path) -> None:
        nonlocal changed
        try:
            if p.is_symlink():
                return
            os.chown(p, uid, gid)
            changed = True
        except OSError:
            pass

    if stop_at is not None:
        stop_resolved = Path(stop_at).expanduser().resolve(strict=False)
        cur = target.parent
        visited: set[Path] = set()
        while cur not in visited and cur != cur.parent:
            visited.add(cur)
            cur_resolved = cur.resolve(strict=False)
            try:
                cur_resolved.relative_to(stop_resolved)
            except ValueError:
                break
            try:
                if cur.exists() and not cur.is_symlink() and cur.stat().st_uid == 0:
                    _chown_one(cur)
            except OSError:
                pass
            if cur_resolved == stop_resolved:
                break
            cur = cur.parent

    _chown_one(target)
    if recursive and target.is_dir():
        for root_dir, dirnames, filenames in os.walk(target, followlinks=False):
            root_path = Path(root_dir)
            for name in dirnames:
                _chown_one(root_path / name)
            for name in filenames:
                _chown_one(root_path / name)
    return changed


def detect_skydive_install(platform_name: str | None = None, env: Mapping[str, str] | None = None) -> dict[str, Any]:
    plat, actual = normalize_platform(platform_name), normalize_platform(sys.platform)
    src = os.environ if env is None else env
    if plat == "darwin":
        cands = ["/Applications/Skydive.app", "/Applications/ChatGPT.app"]
        found = [p for p in cands if actual == "darwin" and Path(p).exists()]
        return {"platform": "darwin", "installed": bool(found), "paths_checked": cands, "paths_found": found, "note": "Official macOS ChatGPT / Skydive desktop app."}
    if plat == "win32":
        la = (src.get("LOCALAPPDATA") or "").rstrip("\\/")
        pf = (src.get("ProgramFiles") or r"C:\Program Files").rstrip("\\/")
        cands = [rf"{la}\Programs\ChatGPT\ChatGPT.exe" if la else r"%LOCALAPPDATA%\Programs\ChatGPT\ChatGPT.exe", rf"{pf}\OpenAI\ChatGPT\ChatGPT.exe"]
        found = [p for p in cands if actual == "win32" and Path(p).exists()]
        return {
            "platform": "win32", "installed": bool(found), "paths_checked": cands, "paths_found": found,
            "store_package_hint": "Microsoft Store ChatGPT app (prefer ChatGPT over ChatGPT Classic)",
            "note": "Skydive is available in the ChatGPT desktop app for Windows (OpenAI update, Dec 18, 2026).",
        }
    return {"platform": plat, "installed": False, "paths_checked": [], "paths_found": [], "note": "Desktop Skydive app is macOS/Windows only; Linux runs core bridge/router/tests."}


def build_dns_flush_command(platform_name: str | None = None) -> list[str]:
    return {"win32": ["ipconfig", "/flushdns"], "darwin": ["dscacheutil", "-flushcache"]}.get(normalize_platform(platform_name), ["resolvectl", "flush-caches"])


def build_windows_firewall_commands(rule_name: str = "Skydiving Loopback Bridge", *, split_tls_port: int = 8443, socks5_port: int = 1086) -> dict[str, list[str]]:
    return {
        "apply": ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=allow", "protocol=TCP", f"localport={split_tls_port},{socks5_port}", "remoteip=127.0.0.1", "profile=any"],
        "rollback": ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
    }


def build_windows_proxy_plan(*, host: str = "127.0.0.1", split_tls_port: int = 8443, socks5_port: int = 1086) -> dict[str, Any]:
    return {
        "winhttp_status": ["netsh", "winhttp", "show", "proxy"],
        "portproxy_apply": ["netsh", "interface", "portproxy", "add", "v4tov4", "listenaddress=127.0.0.1", "listenport=443", f"connectaddress={host}", f"connectport={split_tls_port}"],
        "portproxy_rollback": ["netsh", "interface", "portproxy", "delete", "v4tov4", "listenaddress=127.0.0.1", "listenport=443"],
        "portproxy_v6_apply": ["netsh", "interface", "portproxy", "add", "v6tov4", "listenaddress=::1", "listenport=443", f"connectaddress={host}", f"connectport={split_tls_port}"],
        "portproxy_v6_rollback": ["netsh", "interface", "portproxy", "delete", "v6tov4", "listenaddress=::1", "listenport=443"],
        "socks5_endpoint": f"socks5://{host}:{socks5_port}",
        "firewall": build_windows_firewall_commands(split_tls_port=split_tls_port, socks5_port=socks5_port),
        "requires_admin": True,
    }


def build_ca_trust_commands(ca_cert_path: str, *, platform_name: str | None = None, scope: str = "user", cert_identifier: str = "Skydiving Local Root CA") -> dict[str, Any]:
    plat = normalize_platform(platform_name)
    if plat == "win32":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported Windows cert store scope: {scope!r} (use 'user' or 'machine')")
        u = ["-user"] if scope == "user" else []
        return {"platform": "win32", "scope": scope, "requires_admin": scope == "machine", "apply": ["certutil", "-addstore", *u, "Root", ca_cert_path], "rollback": ["certutil", "-delstore", *u, "Root", cert_identifier]}
    if plat == "darwin":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported macOS cert store scope: {scope!r} (use 'user' or 'machine')")
        is_machine = scope == "machine"
        kc = "/Library/Keychains/System.keychain" if is_machine else "~/Library/Keychains/login.keychain-db"
        domain_flag = ["-d"] if is_machine else []
        return {
            "platform": "darwin",
            "scope": scope,
            "requires_admin": is_machine,
            "apply": ["security", "add-trusted-cert", *domain_flag, "-r", "trustRoot", "-k", kc, ca_cert_path],
            "rollback": ["security", "remove-trusted-cert", *domain_flag, ca_cert_path],
        }
    if scope not in ("user", "machine"):
        raise ValueError(f"unsupported Linux cert store scope: {scope!r} (use 'user' or 'machine')")
    if shutil.which("update-ca-trust") and not shutil.which("update-ca-certificates"):
        anchor = "/etc/pki/ca-trust/source/anchors/skydiving-local-root-ca.crt"
        apply_cmd = ["sh", "-c", f"cp {shlex.quote(ca_cert_path)} {anchor} && update-ca-trust extract"]
        rb_cmd = ["sh", "-c", f"rm -f {anchor} && update-ca-trust extract"]
    else:
        anchor = "/usr/local/share/ca-certificates/skydiving-local-root-ca.crt"
        apply_cmd = ["sh", "-c", f"cp {shlex.quote(ca_cert_path)} {anchor} && update-ca-certificates"]
        rb_cmd = ["sh", "-c", f"rm -f {anchor} && update-ca-certificates --fresh"]
    return {
        "platform": plat,
        "scope": scope,
        "requires_admin": True,
        "anchor_path": anchor,
        "apply": apply_cmd,
        "rollback": rb_cmd,
    }
