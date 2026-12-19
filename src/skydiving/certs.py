"""Local Root CA and per-host TLS leaf certificate manager (pure stdlib + openssl)."""

from __future__ import annotations

import os
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Any


def _chmod_secret(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_local_ca(ca_cert_path: Path, *, apply: bool = True) -> dict[str, Any]:
    """Ensure local Root CA cert + private key exist with proper CA:TRUE constraints."""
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
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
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
    return {"status": "generated", "path": str(cert_p), "key_path": str(key_p), "generated": True}


def ensure_host_leaf_cert(
    host: str,
    ca_cert_path: Path,
    *,
    cert_dir: Path | None = None,
    apply: bool = True,
) -> dict[str, Any]:
    """Ensure a per-host leaf TLS cert signed by the local Root CA exists."""
    clean_host = host.strip().lower().rstrip(".")
    if not clean_host or "/" in clean_host or "\\" in clean_host or " " in clean_host:
        raise ValueError(f"invalid TLS hostname: {host!r}")

    ca_p = Path(ca_cert_path).expanduser()
    ca_key_p = ca_p.with_suffix(".key")
    out_dir = Path(cert_dir).expanduser() if cert_dir is not None else ca_p.parent
    leaf_p = out_dir / f"{clean_host}.pem"
    leaf_key_p = out_dir / f"{clean_host}-key.pem"

    if leaf_p.is_file() and leaf_key_p.is_file() and ca_p.is_file():
        if verify_cert_chain(leaf_p, ca_p):
            return {
                "status": "exists",
                "host": clean_host,
                "cert_path": str(leaf_p),
                "key_path": str(leaf_key_p),
                "generated": False,
            }

    if not apply:
        return {
            "status": "missing_dry_run",
            "host": clean_host,
            "cert_path": str(leaf_p),
            "key_path": str(leaf_key_p),
            "generated": False,
        }

    ca_res = ensure_local_ca(ca_p, apply=True)
    if ca_res.get("status") not in ("exists", "generated"):
        return {"status": "ca_failed", "host": clean_host, "generated": False, "ca_result": ca_res}

    openssl = shutil.which("openssl")
    if not openssl:
        return {"status": "openssl_unavailable", "host": clean_host, "generated": False}

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="skydiving_leaf_") as td:
        td_p = Path(td)
        csr_p = td_p / "leaf.csr"
        ext_p = td_p / "leaf.ext"
        ext_p.write_text(
            "basicConstraints = CA:FALSE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            f"subjectAltName = DNS:{clean_host},DNS:*.{clean_host}\n",
            encoding="utf-8",
        )
        r_csr = subprocess.run(
            [
                openssl, "req", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(leaf_key_p), "-out", str(csr_p),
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
                openssl, "x509", "-req", "-in", str(csr_p),
                "-CA", str(ca_p), "-CAkey", str(ca_key_p), "-CAcreateserial",
                "-out", str(leaf_p), "-days", "365", "-extfile", str(ext_p),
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
    _chmod_secret(leaf_key_p)
    return {
        "status": "generated",
        "host": clean_host,
        "cert_path": str(leaf_p),
        "key_path": str(leaf_key_p),
        "generated": True,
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


def create_ssl_context_for_host(host: str, ca_cert_path: Path) -> ssl.SSLContext:
    """Build a server SSLContext with a CA-signed leaf cert for the requested host."""
    leaf_res = ensure_host_leaf_cert(host, ca_cert_path, apply=True)
    if leaf_res.get("status") not in ("exists", "generated"):
        raise RuntimeError(f"Failed preparing TLS leaf cert for {host}: {leaf_res}")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=leaf_res["cert_path"], keyfile=leaf_res["key_path"])
    return ctx
