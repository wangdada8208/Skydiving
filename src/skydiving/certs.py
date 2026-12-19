"""Local Root CA and per-host TLS leaf certificate manager (pure stdlib + openssl)."""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import shlex
import shutil
import ssl
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .platform_ops import build_ca_trust_commands, normalize_platform

APPLE_LEAF_MAX_DAYS = 398
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _clean_command_output(stdout: str | None, stderr: str | None, *, max_len: int = 800) -> str:
    """Strip ANSI escape codes and join non-empty stdout/stderr cleanly with newlines."""
    parts: list[str] = []
    for raw in (stdout, stderr):
        if not raw:
            continue
        cleaned = _ANSI_ESCAPE_RE.sub("", raw).strip()
        if cleaned:
            parts.append(cleaned)
    combined = "\n".join(parts)
    return combined[:max_len]


def _is_macos_interaction_denied(output: str) -> bool:
    """Detect macOS SecTrustSettingsSetTrustSettings non-interactive authorization denial."""
    low = (output or "").lower()
    return (
        "no user interaction was possible" in low
        or "errauthorizationinteractionnotallowed" in low
        or "(-60007)" in low
    )


def resolve_macos_user_keychain(security_bin: str = "/usr/bin/security") -> str:
    """Resolve the active macOS user login keychain path, falling back to login.keychain-db."""
    fallback = (Path.home() / "Library/Keychains/login.keychain-db").as_posix()
    try:
        res = subprocess.run(
            [security_bin, "default-keychain", "-d", "user"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if res.returncode == 0:
            candidate = (res.stdout or "").strip().strip('"').strip()
            if candidate:
                return candidate
    except Exception:
        pass
    return fallback


def _chmod_secret(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _chmod_public(path: Path) -> None:
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _parse_openssl_date(raw: str) -> datetime | None:
    text = " ".join((raw or "").strip().split())
    if not text:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _write_fullchain(leaf_p: Path, ca_p: Path, fullchain_p: Path) -> None:
    leaf_txt = leaf_p.read_text(encoding="utf-8").strip()
    ca_txt = ca_p.read_text(encoding="utf-8").strip()
    fullchain_p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{fullchain_p.name}.skydiving.", dir=str(fullchain_p.parent))
    tmp_p = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"{leaf_txt}\n{ca_txt}\n")
            fh.flush()
            os.fsync(fh.fileno())
        _chmod_public(tmp_p)
        os.replace(tmp_p, fullchain_p)
    except Exception:
        tmp_p.unlink(missing_ok=True)
        raise


def inspect_cert(cert_path: Path, *, is_ca: bool = False, expected_host: str | None = None) -> dict[str, Any]:
    """Inspect an X.509 certificate using openssl for Apple TLS compliance."""
    p = Path(cert_path).expanduser()
    if not p.is_file():
        return {"exists": False, "path": str(p), "apple_tls_ok": False, "issues": ["certificate file missing"]}
    openssl = shutil.which("openssl")
    if not openssl:
        return {"exists": True, "path": str(p), "apple_tls_ok": False, "issues": ["openssl unavailable"]}

    res = subprocess.run([openssl, "x509", "-in", str(p), "-noout", "-text"], capture_output=True, text=True)
    if res.returncode != 0:
        return {
            "exists": True,
            "path": str(p),
            "apple_tls_ok": False,
            "issues": [f"failed parsing cert: {(res.stderr or res.stdout).strip()[:200]}"],
        }
    txt = res.stdout
    ver_m = re.search(r"Version:\s*(\d+)", txt)
    version = int(ver_m.group(1)) if ver_m else 0

    sig_m = re.search(r"Signature Algorithm:\s*([^\n]+)", txt)
    sig_alg = sig_m.group(1).strip() if sig_m else ""

    iss_m = re.search(r"Issuer:\s*([^\n]+)", txt)
    issuer = iss_m.group(1).strip() if iss_m else ""

    sub_m = re.search(r"Subject:\s*([^\n]+)", txt)
    subject = sub_m.group(1).strip() if sub_m else ""

    nb_m = re.search(r"Not Before:\s*([^\n]+)", txt)
    na_m = re.search(r"Not After\s*:\s*([^\n]+)", txt)
    nb_dt = _parse_openssl_date(nb_m.group(1)) if nb_m else None
    na_dt = _parse_openssl_date(na_m.group(1)) if na_m else None
    now = datetime.now(timezone.utc)
    expired = bool(na_dt is not None and na_dt <= now)
    not_yet_valid = bool(nb_dt is not None and nb_dt > now)
    validity_days = ((na_dt - nb_dt).total_seconds() / 86400.0) if (nb_dt and na_dt) else None

    bc_m = re.search(r"X509v3 Basic Constraints:(?:\s*critical)?\s*\n\s*([^\n]+)", txt)
    basic_constraints = bc_m.group(1).strip() if bc_m else ""
    bc_is_ca = "CA:TRUE" in basic_constraints.upper()

    ku_m = re.search(r"X509v3 Key Usage:(?:\s*critical)?\s*\n\s*([^\n]+)", txt)
    key_usage = ku_m.group(1).strip() if ku_m else ""

    eku_m = re.search(r"X509v3 Extended Key Usage:(?:\s*critical)?\s*\n\s*([^\n]+)", txt)
    ext_key_usage = eku_m.group(1).strip() if eku_m else ""

    san_m = re.search(r"X509v3 Subject Alternative Name:(?:\s*critical)?\s*\n\s*([^\n]+)", txt)
    san_raw = san_m.group(1).strip() if san_m else ""
    san_dns = [x.strip()[4:].lower() for x in san_raw.split(",") if x.strip().startswith("DNS:")]
    san_ips = [x.strip()[11:].strip() for x in san_raw.split(",") if x.strip().startswith("IP Address:")]

    has_ski = "X509v3 Subject Key Identifier:" in txt
    has_aki = "X509v3 Authority Key Identifier:" in txt
    is_self_signed = bool(issuer and subject and issuer == subject)

    issues: list[str] = []
    if version != 3:
        issues.append(f"X.509 version must be 3 (got {version})")
    sig_low = sig_alg.lower()
    if not any(h in sig_low for h in ("sha256", "sha384", "sha512")):
        issues.append(f"signature algorithm must be SHA-256 or stronger (got {sig_alg or 'unknown'})")
    if expired:
        issues.append("certificate is expired")
    if not_yet_valid:
        issues.append("certificate is not yet valid")

    if is_ca:
        if not bc_is_ca:
            issues.append("CA certificate missing basicConstraints CA:TRUE")
        if "certificate sign" not in key_usage.lower() and "keycertsign" not in key_usage.lower():
            issues.append("CA certificate missing keyUsage keyCertSign")
    else:
        if bc_is_ca:
            issues.append("leaf certificate must have CA:FALSE")
        if is_self_signed:
            issues.append("leaf certificate must not be self-signed")
        if validity_days is not None and validity_days > APPLE_LEAF_MAX_DAYS:
            issues.append(f"leaf validity {validity_days:.1f} days exceeds Apple {APPLE_LEAF_MAX_DAYS}-day limit")
        eku_low = ext_key_usage.lower()
        if "tls web server authentication" not in eku_low and "serverauth" not in eku_low:
            issues.append("leaf certificate missing extendedKeyUsage serverAuth")
        if not has_aki:
            issues.append("leaf certificate missing authorityKeyIdentifier")
        if not has_ski:
            issues.append("leaf certificate missing subjectKeyIdentifier")
        if expected_host:
            eh = expected_host.strip().lower().rstrip(".")
            if _is_ip_literal(eh):
                if eh not in san_ips:
                    issues.append(f"leaf SAN missing IP:{eh}")
            else:
                if eh not in san_dns:
                    issues.append(f"leaf SAN missing DNS:{eh}")
                if f"*.{eh}" not in san_dns:
                    issues.append(f"leaf SAN missing DNS:*.{eh}")

    return {
        "exists": True,
        "path": str(p),
        "version": version,
        "signature_algorithm": sig_alg,
        "issuer": issuer,
        "subject": subject,
        "is_self_signed": is_self_signed,
        "not_before": nb_dt.isoformat() if nb_dt else None,
        "not_after": na_dt.isoformat() if na_dt else None,
        "expired": expired,
        "validity_days": round(validity_days, 1) if validity_days is not None else None,
        "basic_constraints": basic_constraints,
        "is_ca": bc_is_ca,
        "key_usage": key_usage,
        "extended_key_usage": ext_key_usage,
        "san_dns": san_dns,
        "san_ips": san_ips,
        "has_ski": has_ski,
        "has_aki": has_aki,
        "apple_tls_ok": not issues,
        "issues": issues,
    }


def inspect_ca_cert(ca_cert_path: Path) -> dict[str, Any]:
    return inspect_cert(ca_cert_path, is_ca=True)


def inspect_leaf_cert(leaf_cert_path: Path, expected_host: str | None = None) -> dict[str, Any]:
    return inspect_cert(leaf_cert_path, is_ca=False, expected_host=expected_host)


def ensure_local_ca(ca_cert_path: Path, *, apply: bool = True) -> dict[str, Any]:
    """Ensure local Root CA cert + private key exist with proper X.509 v3 CA:TRUE constraints."""
    cert_p = Path(ca_cert_path).expanduser()
    key_p = cert_p.with_suffix(".key")
    if cert_p.is_file() and key_p.is_file():
        return {"status": "exists", "path": str(cert_p), "key_path": str(key_p), "generated": False}
    if not apply:
        return {"status": "missing_dry_run", "path": str(cert_p), "key_path": str(key_p), "generated": False}
    openssl = shutil.which("openssl")
    if not openssl:
        return {
            "status": "openssl_unavailable",
            "path": str(cert_p),
            "generated": False,
            "note": "Install OpenSSL to generate a local Root CA cert.",
        }

    cert_p.parent.mkdir(parents=True, exist_ok=True)
    ext_text = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_ca\n"
        "prompt = no\n"
        "[dn]\n"
        "CN = Skydiving Local Root CA\n"
        "O = Skydiving Local\n"
        "[v3_ca]\n"
        "basicConstraints = critical,CA:TRUE\n"
        "keyUsage = critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier = hash\n"
        "authorityKeyIdentifier = keyid:always,issuer\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as cf:
        cf.write(ext_text)
        cfg_file = Path(cf.name)
    try:
        cmd = [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-nodes", "-days", "825",
            "-keyout", str(key_p), "-out", str(cert_p), "-config", str(cfg_file),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
    finally:
        cfg_file.unlink(missing_ok=True)

    if res.returncode != 0:
        return {
            "status": "generation_failed",
            "path": str(cert_p),
            "generated": False,
            "error": (res.stderr or res.stdout).strip()[:400],
        }
    _chmod_secret(key_p)
    _chmod_public(cert_p)
    return {"status": "generated", "path": str(cert_p), "key_path": str(key_p), "generated": True}


def ensure_host_leaf_cert(
    host: str,
    ca_cert_path: Path,
    *,
    cert_dir: Path | None = None,
    apply: bool = True,
) -> dict[str, Any]:
    """Ensure a per-host Apple-TLS-compliant leaf cert (<=398d, SHA-256, SAN, EKU, AKI/SKI) exists."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host or "/" in clean_host or "\\" in clean_host or " " in clean_host:
        raise ValueError(f"invalid TLS hostname: {host!r}")

    ca_p = Path(ca_cert_path).expanduser()
    ca_key_p = ca_p.with_suffix(".key")
    out_dir = Path(cert_dir).expanduser() if cert_dir is not None else ca_p.parent
    leaf_p = out_dir / f"{clean_host}.pem"
    leaf_key_p = out_dir / f"{clean_host}-key.pem"
    fullchain_p = out_dir / f"{clean_host}-fullchain.pem"

    if leaf_p.is_file() and leaf_key_p.is_file() and ca_p.is_file():
        if verify_cert_chain(leaf_p, ca_p):
            leaf_info = inspect_leaf_cert(leaf_p, expected_host=clean_host)
            if leaf_info.get("apple_tls_ok"):
                if not fullchain_p.is_file():
                    try:
                        _write_fullchain(leaf_p, ca_p, fullchain_p)
                    except OSError:
                        pass
                return {
                    "status": "exists",
                    "host": clean_host,
                    "cert_path": str(leaf_p),
                    "key_path": str(leaf_key_p),
                    "fullchain_path": str(fullchain_p) if fullchain_p.is_file() else str(leaf_p),
                    "generated": False,
                    "info": leaf_info,
                }

    if not apply:
        return {
            "status": "missing_dry_run",
            "host": clean_host,
            "cert_path": str(leaf_p),
            "key_path": str(leaf_key_p),
            "fullchain_path": str(fullchain_p),
            "generated": False,
        }

    ca_res = ensure_local_ca(ca_p, apply=True)
    if ca_res.get("status") not in ("exists", "generated"):
        return {"status": "ca_failed", "host": clean_host, "generated": False, "ca_result": ca_res}

    openssl = shutil.which("openssl")
    if not openssl:
        return {"status": "openssl_unavailable", "host": clean_host, "generated": False}

    out_dir.mkdir(parents=True, exist_ok=True)
    san_line = f"IP:{clean_host.strip('[]')}" if _is_ip_literal(clean_host) else f"DNS:{clean_host},DNS:*.{clean_host}"
    serial_hex = f"0x{(secrets.randbits(127) | 1):x}"
    with tempfile.TemporaryDirectory(prefix=".skydiving_leaf_", dir=str(out_dir)) as td:
        td_p = Path(td)
        csr_p = td_p / "leaf.csr"
        ext_p = td_p / "leaf.ext"
        tmp_key_p = td_p / "leaf-key.pem"
        tmp_leaf_p = td_p / "leaf.pem"
        tmp_fullchain_p = td_p / "leaf-fullchain.pem"
        ext_p.write_text(
            "basicConstraints = critical,CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectKeyIdentifier = hash\n"
            "authorityKeyIdentifier = keyid,issuer\n"
            f"subjectAltName = {san_line}\n",
            encoding="utf-8",
        )
        r_csr = subprocess.run(
            [
                openssl, "req", "-newkey", "rsa:2048", "-sha256", "-nodes",
                "-keyout", str(tmp_key_p), "-out", str(csr_p),
                "-subj", f"/CN={clean_host}",
            ],
            capture_output=True, text=True,
        )
        if r_csr.returncode != 0:
            return {
                "status": "csr_failed",
                "host": clean_host,
                "generated": False,
                "error": (r_csr.stderr or r_csr.stdout).strip()[:400],
            }
        r_sign = subprocess.run(
            [
                openssl, "x509", "-req", "-sha256", "-in", str(csr_p),
                "-CA", str(ca_p), "-CAkey", str(ca_key_p), "-set_serial", serial_hex,
                "-out", str(tmp_leaf_p), "-days", "365", "-extfile", str(ext_p),
            ],
            capture_output=True, text=True,
        )
        if r_sign.returncode != 0:
            return {
                "status": "sign_failed",
                "host": clean_host,
                "generated": False,
                "error": (r_sign.stderr or r_sign.stdout).strip()[:400],
            }
        _chmod_secret(tmp_key_p)
        _chmod_public(tmp_leaf_p)
        _write_fullchain(tmp_leaf_p, ca_p, tmp_fullchain_p)
        os.replace(tmp_key_p, leaf_key_p)
        os.replace(tmp_leaf_p, leaf_p)
        os.replace(tmp_fullchain_p, fullchain_p)
    leaf_info = inspect_leaf_cert(leaf_p, expected_host=clean_host)
    return {
        "status": "generated",
        "host": clean_host,
        "cert_path": str(leaf_p),
        "key_path": str(leaf_key_p),
        "fullchain_path": str(fullchain_p),
        "generated": True,
        "info": leaf_info,
    }


def verify_cert_chain(leaf_cert_path: Path, ca_cert_path: Path) -> bool:
    """Return True if leaf_cert_path validates cleanly against ca_cert_path."""
    openssl = shutil.which("openssl")
    if not openssl or not leaf_cert_path.is_file() or not ca_cert_path.is_file():
        return False
    res = subprocess.run(
        [openssl, "verify", "-CAfile", str(ca_cert_path), str(leaf_cert_path)],
        capture_output=True, text=True,
    )
    return res.returncode == 0


def verify_cert_system_trust(
    cert_path: Path,
    *,
    host: str | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Check whether the OS trust store trusts cert_path (and optional SSL policy for host)."""
    plat = normalize_platform(platform_name)
    cp = Path(cert_path).expanduser()
    if not cp.is_file():
        return {"checked": False, "trusted": False, "platform": plat, "reason": "cert_missing", "path": str(cp)}

    if plat == "darwin":
        sec = shutil.which("security") or "/usr/bin/security"
        if not Path(sec).exists():
            return {"checked": False, "trusted": None, "platform": plat, "reason": "security_cli_missing", "path": str(cp)}
        # IMPORTANT: Do NOT pass -r <ca>; that bypasses the OS keychain trust store!
        cmd = [sec, "verify-cert", "-c", str(cp.resolve())]
        if host:
            cmd += ["-p", "ssl", "-s", host.strip().lower().rstrip(".")]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5.0)
            detail = _clean_command_output(res.stdout, res.stderr, max_len=400)
            return {
                "checked": True,
                "trusted": res.returncode == 0,
                "returncode": res.returncode,
                "platform": plat,
                "path": str(cp),
                "host": host or "",
                "detail": detail,
                "command": cmd,
            }
        except Exception as exc:
            return {"checked": False, "trusted": None, "platform": plat, "reason": str(exc), "path": str(cp)}

    if plat == "win32":
        certutil = shutil.which("certutil")
        if not certutil:
            return {"checked": False, "trusted": None, "platform": plat, "reason": "certutil_missing", "path": str(cp)}
        cmd = [certutil, "-verify", str(cp.resolve())]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
            detail = _clean_command_output(res.stdout, res.stderr, max_len=400)
            low = detail.lower()
            untrusted_markers = (
                "cert_trust_is_untrusted_root",
                "cert_trust_is_partial_chain",
                "cert_trust_is_not_time_valid",
                "cert_trust_is_revoked",
            )
            trusted = res.returncode == 0 and not any(m in low for m in untrusted_markers)
            if trusted and host:
                leaf_info = inspect_leaf_cert(cp, expected_host=host)
                san_issues = [iss for iss in leaf_info.get("issues", []) if "SAN" in iss]
                if san_issues:
                    trusted = False
                    detail = f"{detail}\n{'; '.join(san_issues)}".strip()
            return {
                "checked": True,
                "trusted": trusted,
                "returncode": res.returncode,
                "platform": plat,
                "path": str(cp),
                "host": host or "",
                "detail": detail,
                "command": cmd,
            }
        except Exception as exc:
            return {"checked": False, "trusted": None, "platform": plat, "reason": str(exc), "path": str(cp)}

    if plat == "linux":
        openssl = shutil.which("openssl")
        if not openssl:
            return {"checked": False, "trusted": None, "platform": plat, "reason": "openssl_missing", "path": str(cp)}
        cmd = [openssl, "verify"]
        if host:
            cmd += ["-verify_hostname", host.strip().lower().rstrip(".")]
        cmd.append(str(cp.resolve()))
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
            detail = _clean_command_output(res.stdout, res.stderr, max_len=400)
            return {
                "checked": True,
                "trusted": res.returncode == 0,
                "returncode": res.returncode,
                "platform": plat,
                "path": str(cp),
                "host": host or "",
                "detail": detail,
                "command": cmd,
            }
        except Exception as exc:
            return {"checked": False, "trusted": None, "platform": plat, "reason": str(exc), "path": str(cp)}

    return {
        "checked": False,
        "trusted": None,
        "platform": plat,
        "reason": "unsupported_platform",
        "path": str(cp),
    }


def install_ca_system_trust(
    ca_cert_path: Path,
    *,
    scope: str = "machine",
    platform_name: str | None = None,
    verify_leaf_path: Path | None = None,
    verify_host: str | None = None,
) -> dict[str, Any]:
    """Import local Root CA into OS trust store (macOS Keychain / Windows Cert Store)."""
    plat = normalize_platform(platform_name)
    abs_ca = Path(ca_cert_path).expanduser().resolve()
    if not abs_ca.is_file():
        return {"status": "ca_missing", "trusted": False, "path": str(abs_ca)}

    if plat == "darwin":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported macOS cert store scope: {scope!r} (use 'user' or 'machine')")
        sec = shutil.which("security") or "/usr/bin/security"
        if not Path(sec).exists():
            return {"status": "install_error", "trusted": False, "error": "security CLI not found", "path": str(abs_ca)}
        is_machine = scope == "machine"
        kc = "/Library/Keychains/System.keychain" if is_machine else resolve_macos_user_keychain(sec)
        domain_flag = ["-d"] if is_machine else []
        cmd = [sec, "add-trusted-cert", *domain_flag, "-r", "trustRoot", "-k", kc, str(abs_ca)]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0)
        except Exception as exc:
            return {"status": "install_error", "trusted": False, "error": str(exc), "scope": scope, "keychain": kc, "command": cmd}
        if res.returncode != 0:
            err_text = _clean_command_output(res.stdout, res.stderr, max_len=400)
            interaction_denied = _is_macos_interaction_denied(err_text)
            sudo_cmd = f"sudo /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain {shlex.quote(str(abs_ca))}"
            if interaction_denied:
                hint = (
                    "macOS SecTrustSettingsSetTrustSettings requires an interactive GUI or Terminal session. "
                    f"Run in Terminal: {sudo_cmd}"
                )
            elif is_machine:
                hint = f"Run in Terminal with sudo: {sudo_cmd} (or retry with --scope user in an interactive GUI session)."
            else:
                hint = f"Ensure your login keychain is unlocked, or run in Terminal: {sudo_cmd}"
            return {
                "status": "install_failed",
                "trusted": False,
                "returncode": res.returncode,
                "scope": scope,
                "keychain": kc,
                "interaction_denied": interaction_denied,
                "error": err_text,
                "hint": hint,
                "command": cmd,
            }
        verify_target = verify_leaf_path if (verify_leaf_path and Path(verify_leaf_path).is_file()) else abs_ca
        ver = verify_cert_system_trust(
            Path(verify_target),
            host=verify_host if verify_target == verify_leaf_path else None,
            platform_name=plat,
        )
        return {
            "status": "trusted" if ver.get("trusted") else "installed_verify_failed",
            "trusted": bool(ver.get("trusted")),
            "scope": scope,
            "keychain": kc,
            "path": str(abs_ca),
            "verification": ver,
        }

    if plat == "win32":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported Windows cert store scope: {scope!r} (use 'user' or 'machine')")
        certutil = shutil.which("certutil")
        if not certutil:
            return {
                "status": "certutil_missing",
                "checked": False,
                "trusted": None,
                "platform": plat,
                "scope": scope,
                "error": "certutil not found on PATH",
                "path": str(abs_ca),
            }
        plan = build_ca_trust_commands(str(abs_ca), platform_name="win32", scope=scope)
        cmd = [certutil, *plan["apply"][1:]]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0)
        except Exception as exc:
            return {"status": "install_error", "trusted": False, "platform": plat, "scope": scope, "error": str(exc), "command": cmd}
        if res.returncode != 0:
            err_text = _clean_command_output(res.stdout, res.stderr, max_len=400)
            if scope == "machine":
                hint = "Run PowerShell as Administrator to install into LocalMachine Root, or retry with --scope user (no elevation required)."
            else:
                hint = "Ensure your Windows user profile certificate store is accessible, or run PowerShell as Administrator with --scope machine."
            return {
                "status": "install_failed",
                "trusted": False,
                "returncode": res.returncode,
                "platform": plat,
                "scope": scope,
                "error": err_text,
                "hint": hint,
                "command": cmd,
            }
        verify_target = verify_leaf_path if (verify_leaf_path and Path(verify_leaf_path).is_file()) else abs_ca
        ver = verify_cert_system_trust(
            Path(verify_target),
            host=verify_host if verify_target == verify_leaf_path else None,
            platform_name=plat,
        )
        return {
            "status": "trusted" if ver.get("trusted") else "installed_verify_failed",
            "trusted": bool(ver.get("trusted")),
            "platform": plat,
            "scope": scope,
            "path": str(abs_ca),
            "verification": ver,
            "command": cmd,
        }

    if plat == "linux":
        if scope not in ("user", "machine"):
            raise ValueError(f"unsupported Linux cert store scope: {scope!r} (use 'user' or 'machine')")
        update_certs = shutil.which("update-ca-certificates")
        update_trust = shutil.which("update-ca-trust")
        if update_certs:
            anchor_dir = Path("/usr/local/share/ca-certificates")
            anchor_path = anchor_dir / "skydiving-local-root-ca.crt"
            cmd = [update_certs]
        elif update_trust:
            pki_dir = Path("/etc/pki/ca-trust/source/anchors")
            arch_dir = Path("/etc/ca-certificates/trust-source/anchors")
            anchor_dir = pki_dir if pki_dir.exists() or not arch_dir.exists() else arch_dir
            anchor_path = anchor_dir / "skydiving-local-root-ca.crt"
            cmd = [update_trust, "extract"]
        else:
            plan = build_ca_trust_commands(str(abs_ca), platform_name=plat, scope=scope)
            return {
                "status": "ca_tool_missing",
                "checked": False,
                "trusted": None,
                "platform": plat,
                "scope": scope,
                "error": "Neither update-ca-certificates nor update-ca-trust was found.",
                "path": str(abs_ca),
                "trust_commands": plan,
            }
        try:
            anchor_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(abs_ca, anchor_path)
            _chmod_public(anchor_path)
        except OSError as exc:
            return {
                "status": "install_failed",
                "trusted": False,
                "platform": plat,
                "scope": scope,
                "anchor_path": str(anchor_path),
                "error": str(exc),
                "hint": f"Run with sudo to install {anchor_path} and update the system CA trust store.",
            }
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0)
        except Exception as exc:
            return {
                "status": "install_error",
                "trusted": False,
                "platform": plat,
                "scope": scope,
                "anchor_path": str(anchor_path),
                "error": str(exc),
                "command": cmd,
            }
        if res.returncode != 0:
            err_text = _clean_command_output(res.stdout, res.stderr, max_len=400)
            return {
                "status": "install_failed",
                "trusted": False,
                "returncode": res.returncode,
                "platform": plat,
                "scope": scope,
                "anchor_path": str(anchor_path),
                "error": err_text,
                "hint": f"Run with sudo: {' '.join(cmd)}",
                "command": cmd,
            }
        verify_target = verify_leaf_path if (verify_leaf_path and Path(verify_leaf_path).is_file()) else abs_ca
        ver = verify_cert_system_trust(
            Path(verify_target),
            host=verify_host if verify_target == verify_leaf_path else None,
            platform_name=plat,
        )
        return {
            "status": "trusted" if ver.get("trusted") else "installed_verify_failed",
            "trusted": bool(ver.get("trusted")),
            "platform": plat,
            "scope": scope,
            "anchor_path": str(anchor_path),
            "path": str(abs_ca),
            "verification": ver,
            "command": cmd,
        }

    plan = build_ca_trust_commands(str(abs_ca), platform_name=plat, scope=scope)
    return {"status": "unsupported_platform", "trusted": None, "trust_commands": plan}


def create_ssl_context_for_host(host: str, ca_cert_path: Path) -> ssl.SSLContext:
    """Build a server SSLContext with a CA-signed Apple-compliant leaf cert + full chain."""
    leaf_res = ensure_host_leaf_cert(host, ca_cert_path, apply=True)
    if leaf_res.get("status") not in ("exists", "generated"):
        raise RuntimeError(f"Failed preparing TLS leaf cert for {host}: {leaf_res}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    certfile = leaf_res.get("fullchain_path") or leaf_res["cert_path"]
    ctx.load_cert_chain(certfile=certfile, keyfile=leaf_res["key_path"])
    return ctx
