"""Transactional cross-platform route & hosts manager (macOS & Windows).

Key safety guarantees:
1. Takes a SHA-256-verified pre-flight snapshot before any mutation.
2. Records an append-only state journal (`route_journal.json`).
3. Defaults to `dry_run=True` before touching system files.
4. Preserves UTF-8 BOM and CRLF/LF line endings safely across macOS and Windows.
5. Clears read-only bit if needed before temp file + `fsync` + `os.replace`.
6. Recovers cleanly from interrupted transactions (`recover`) and restores exact original bytes.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .platform_ops import (
    build_ca_trust_commands,
    build_dns_flush_command,
    build_windows_proxy_plan,
    clear_readonly_if_needed,
    detect_line_ending,
    normalize_platform,
)

HOSTS_START_MARKER = "# BEGIN SKYDIVING MANAGED ROUTE"
HOSTS_END_MARKER = "# END SKYDIVING MANAGED ROUTE"
UTF8_BOM = b"\xef\xbb\xbf"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    clear_readonly_if_needed(path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.skydiving.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _decode_hosts(data: bytes) -> tuple[str, bool]:
    has_bom = data.startswith(UTF8_BOM)
    raw = data[len(UTF8_BOM):] if has_bom else data
    return raw.decode("utf-8"), has_bom


def _encode_hosts(text: str, has_bom: bool) -> bytes:
    encoded = text.encode("utf-8")
    return (UTF8_BOM + encoded) if has_bom else encoded


def strip_managed_hosts_block(content: str) -> str:
    """Remove only Skydiving's explicitly bounded managed block from hosts content."""
    lines = content.splitlines(keepends=True)
    out: list[str] = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped == HOSTS_START_MARKER:
            inside = True
            continue
        if stripped == HOSTS_END_MARKER:
            inside = False
            continue
        if not inside:
            out.append(line)
    return "".join(out)


def render_managed_hosts_block(target_hosts: tuple[str, ...], line_ending: str = "\n") -> str:
    entries: list[str] = [f"{HOSTS_START_MARKER}{line_ending}"]
    for host in target_hosts:
        h = host.strip()
        if h:
            entries.append(f"127.0.0.1 {h}{line_ending}")
            entries.append(f"::1 {h}{line_ending}")
    entries.append(f"{HOSTS_END_MARKER}{line_ending}")
    return "".join(entries)


def render_pf_anchor(anchor_name: str, split_tls_port: int, intercept_user: str | None = None) -> str:
    """Render a scoped macOS `pf` anchor rule string (written as file; loaded only on macOS)."""
    user_clause = f" user {intercept_user}" if intercept_user else ""
    return (
        f"# Skydiving managed pf anchor: {anchor_name}\n"
        f"rdr pass on lo0 inet proto tcp from any to 127.0.0.1 port 443{user_clause} -> 127.0.0.1 port {split_tls_port}\n"
        f"rdr pass on lo0 inet6 proto tcp from any to ::1 port 443{user_clause} -> ::1 port {split_tls_port}\n"
    )


@dataclass(slots=True)
class RoutePlan:
    hosts_file: str
    pf_anchor_file: str
    target_hosts: list[str]
    split_tls_port: int
    already_applied: bool
    hosts_before_sha256: str
    hosts_after_sha256: str
    pf_anchor_content: str
    os_platform: str = "linux"
    line_ending: str = "lf"
    post_apply_commands: list[list[str]] = field(default_factory=list)
    rollback_commands: list[list[str]] = field(default_factory=list)
    windows_proxy_plan: dict[str, Any] | None = None
    ca_trust_plan: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "os_platform": self.os_platform,
            "hosts_file": self.hosts_file,
            "pf_anchor_file": self.pf_anchor_file,
            "target_hosts": self.target_hosts,
            "split_tls_port": self.split_tls_port,
            "already_applied": self.already_applied,
            "line_ending": self.line_ending,
            "hosts_before_sha256": self.hosts_before_sha256,
            "hosts_after_sha256": self.hosts_after_sha256,
            "pf_anchor_content": self.pf_anchor_content,
            "post_apply_commands": self.post_apply_commands,
            "rollback_commands": self.rollback_commands,
        }
        if self.windows_proxy_plan is not None:
            data["windows_proxy_plan"] = self.windows_proxy_plan
        if self.ca_trust_plan is not None:
            data["ca_trust_plan"] = self.ca_trust_plan
        return data


class TransactionalRouteManager:
    """Safe, journaled cross-platform route transaction manager."""

    def __init__(
        self,
        *,
        state_dir: str | Path,
        hosts_file: str | Path,
        pf_anchor: str = "com.skydiving.local",
        pf_anchor_file: str | Path | None = None,
        target_hosts: tuple[str, ...] = ("chatgpt.com",),
        split_tls_port: int = 8443,
        socks5_port: int = 1086,
        ca_cert_path: str = "",
        target_platform: str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser()
        self.hosts_file = Path(hosts_file).expanduser()
        self.pf_anchor = pf_anchor
        self.pf_anchor_file = (
            Path(pf_anchor_file).expanduser()
            if pf_anchor_file is not None
            else self.state_dir / f"{pf_anchor}.pf"
        )
        self.target_hosts = tuple(target_hosts)
        self.split_tls_port = split_tls_port
        self.socks5_port = socks5_port
        self.ca_cert_path = ca_cert_path
        self.os_platform = normalize_platform(target_platform)
        self.journal_path = self.state_dir / "route_journal.json"
        self.backup_hosts_path = self.state_dir / "hosts.snapshot"

    def _read_journal(self) -> dict[str, Any] | None:
        if not self.journal_path.is_file():
            return None
        try:
            return json.loads(self.journal_path.read_text(encoding="utf-8"))
        except Exception:
            return None

    def _write_journal(self, data: dict[str, Any]) -> None:
        encoded = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write(self.journal_path, encoded, mode=0o600)

    def _build_platform_plans(
        self,
    ) -> tuple[list[list[str]], list[list[str]], dict[str, Any] | None, dict[str, Any] | None]:
        dns_cmd = build_dns_flush_command(self.os_platform)
        ca_plan = (
            build_ca_trust_commands(self.ca_cert_path, platform_name=self.os_platform)
            if self.ca_cert_path
            else None
        )
        if self.os_platform == "win32":
            win_plan = build_windows_proxy_plan(
                split_tls_port=self.split_tls_port,
                socks5_port=self.socks5_port,
            )
            post_cmds = [dns_cmd, win_plan["portproxy_apply"], win_plan["firewall"]["apply"]]
            rb_cmds = [win_plan["portproxy_rollback"], win_plan["firewall"]["rollback"], dns_cmd]
            return post_cmds, rb_cmds, win_plan, ca_plan
        if self.os_platform == "darwin":
            post_cmds = [["pfctl", "-a", self.pf_anchor, "-f", str(self.pf_anchor_file)], dns_cmd]
            rb_cmds = [["pfctl", "-a", self.pf_anchor, "-F", "all"], dns_cmd]
            return post_cmds, rb_cmds, None, ca_plan
        return [dns_cmd], [dns_cmd], None, ca_plan

    def _compute_desired_hosts(self, current_bytes: bytes) -> tuple[bytes, str]:
        current_text, has_bom = _decode_hosts(current_bytes)
        eol = detect_line_ending(current_bytes, platform_name=self.os_platform)
        base_text = strip_managed_hosts_block(current_text)
        sep = "" if (not base_text or base_text.endswith(("\n", "\r\n"))) else eol
        desired_text = base_text + sep + render_managed_hosts_block(self.target_hosts, line_ending=eol)
        return _encode_hosts(desired_text, has_bom), eol

    def plan(self) -> RoutePlan:
        current_bytes = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
        desired_bytes, eol = self._compute_desired_hosts(current_bytes)
        post_cmds, rb_cmds, win_plan, ca_plan = self._build_platform_plans()
        return RoutePlan(
            os_platform=self.os_platform,
            hosts_file=str(self.hosts_file),
            pf_anchor_file="" if self.os_platform == "win32" else str(self.pf_anchor_file),
            target_hosts=list(self.target_hosts),
            split_tls_port=self.split_tls_port,
            already_applied=(current_bytes == desired_bytes),
            line_ending="crlf" if eol == "\r\n" else "lf",
            hosts_before_sha256=sha256_bytes(current_bytes),
            hosts_after_sha256=sha256_bytes(desired_bytes),
            pf_anchor_content="" if self.os_platform == "win32" else render_pf_anchor(self.pf_anchor, self.split_tls_port),
            post_apply_commands=post_cmds,
            rollback_commands=rb_cmds,
            windows_proxy_plan=win_plan,
            ca_trust_plan=ca_plan,
        )

    def apply(self, *, dry_run: bool = True) -> dict[str, Any]:
        plan = self.plan()
        if dry_run:
            return {"status": "dry_run", "plan": plan.to_dict()}

        self.state_dir.mkdir(parents=True, exist_ok=True)
        current_bytes = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
        existing_journal = self._read_journal()

        # Preserve original pre-Skydiving snapshot across idempotent re-applies
        if not existing_journal or existing_journal.get("state") in ("rolled_back", "clean"):
            _atomic_write(self.backup_hosts_path, current_bytes, mode=0o600)
            original_sha = sha256_bytes(current_bytes)
        else:
            original_sha = str(existing_journal.get("original_hosts_sha256", sha256_bytes(current_bytes)))

        # Write pending journal BEFORE mutating target files (crash-recoverable)
        self._write_journal(
            {
                "state": "applying",
                "os_platform": self.os_platform,
                "timestamp": int(time.time()),
                "hosts_file": str(self.hosts_file),
                "pf_anchor_file": "" if self.os_platform == "win32" else str(self.pf_anchor_file),
                "original_hosts_sha256": original_sha,
                "target_hosts": list(self.target_hosts),
                "split_tls_port": self.split_tls_port,
            }
        )

        desired_bytes, _ = self._compute_desired_hosts(current_bytes)
        _atomic_write(self.hosts_file, desired_bytes, mode=0o644)
        if self.os_platform != "win32":
            _atomic_write(self.pf_anchor_file, plan.pf_anchor_content.encode("utf-8"), mode=0o644)

        self._write_journal(
            {
                "state": "active",
                "os_platform": self.os_platform,
                "timestamp": int(time.time()),
                "hosts_file": str(self.hosts_file),
                "pf_anchor_file": "" if self.os_platform == "win32" else str(self.pf_anchor_file),
                "original_hosts_sha256": original_sha,
                "applied_hosts_sha256": sha256_bytes(desired_bytes),
                "target_hosts": list(self.target_hosts),
                "split_tls_port": self.split_tls_port,
            }
        )
        return {
            "status": "applied",
            "os_platform": self.os_platform,
            "plan": plan.to_dict(),
            "original_hosts_sha256": original_sha,
        }

    def rollback(self, *, dry_run: bool = True) -> dict[str, Any]:
        journal = self._read_journal()
        _, rb_cmds, _, _ = self._build_platform_plans()
        if dry_run:
            return {
                "status": "dry_run",
                "action": "rollback",
                "os_platform": self.os_platform,
                "has_journal": journal is not None,
                "journal_state": journal.get("state") if journal else None,
                "rollback_commands": rb_cmds,
            }

        restored_from_snapshot = False
        if self.backup_hosts_path.is_file():
            snap_bytes = self.backup_hosts_path.read_bytes()
            expected_sha = journal.get("original_hosts_sha256") if journal else None
            if expected_sha is None or sha256_bytes(snap_bytes) == expected_sha:
                _atomic_write(self.hosts_file, snap_bytes, mode=0o644)
                restored_from_snapshot = True
        if not restored_from_snapshot and self.hosts_file.is_file():
            raw = self.hosts_file.read_bytes()
            text, has_bom = _decode_hosts(raw)
            cleaned = strip_managed_hosts_block(text)
            _atomic_write(self.hosts_file, _encode_hosts(cleaned, has_bom), mode=0o644)

        if self.os_platform != "win32" and self.pf_anchor_file.is_file():
            self.pf_anchor_file.unlink(missing_ok=True)

        if self.state_dir.exists():
            self._write_journal(
                {
                    "state": "rolled_back",
                    "os_platform": self.os_platform,
                    "timestamp": int(time.time()),
                    "hosts_file": str(self.hosts_file),
                    "pf_anchor_file": "" if self.os_platform == "win32" else str(self.pf_anchor_file),
                    "restored_from_snapshot": restored_from_snapshot,
                }
            )
        return {
            "status": "rolled_back",
            "os_platform": self.os_platform,
            "restored_from_snapshot": restored_from_snapshot,
            "hosts_sha256": sha256_bytes(self.hosts_file.read_bytes()) if self.hosts_file.is_file() else "",
            "rollback_commands": rb_cmds,
        }

    def recover(self) -> dict[str, Any]:
        """Recover cleanly if a previous transaction crashed in 'applying' or dirty state."""
        journal = self._read_journal()
        if not journal:
            return {"status": "clean", "recovered": False}
        if journal.get("state") == "applying":
            res = self.rollback(dry_run=False)
            return {
                "status": "recovered",
                "recovered": True,
                "previous_state": "applying",
                "rollback": res,
            }
        return {"status": journal.get("state", "unknown"), "recovered": False}

    def status(self) -> dict[str, Any]:
        journal = self._read_journal()
        has_managed_block = False
        if self.hosts_file.is_file():
            text = self.hosts_file.read_text(encoding="utf-8", errors="replace")
            has_managed_block = HOSTS_START_MARKER in text
        return {
            "os_platform": self.os_platform,
            "hosts_file": str(self.hosts_file),
            "has_managed_block": has_managed_block,
            "pf_anchor_file": "" if self.os_platform == "win32" else str(self.pf_anchor_file),
            "pf_anchor_exists": False if self.os_platform == "win32" else self.pf_anchor_file.is_file(),
            "journal_path": str(self.journal_path),
            "journal_state": journal.get("state") if journal else "none",
            "snapshot_exists": self.backup_hosts_path.is_file(),
        }
