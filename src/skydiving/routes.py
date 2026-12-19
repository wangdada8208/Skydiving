"""Transactional route & hosts manager with SHA-256 snapshot and crash recovery.

Addresses SkyBridge's ad-hoc shell script cleanup (`sed -i.bak` / `rm -rf`) by:
1. Taking a SHA-256-verified pre-flight snapshot before any mutation.
2. Recording an append-only state journal (`route_journal.json`).
3. Supporting `--dry-run` planning before touching system files.
4. Atomically replacing `/etc/hosts` and `pf` anchor files via temp file + `fsync` + `os.replace`.
5. Recovering cleanly from interrupted transactions (`recover`) and restoring exact original bytes.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HOSTS_START_MARKER = "# BEGIN SKYDIVING MANAGED ROUTE"
HOSTS_END_MARKER = "# END SKYDIVING MANAGED ROUTE"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.skydiving.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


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


def render_managed_hosts_block(target_hosts: tuple[str, ...]) -> str:
    entries: list[str] = [f"{HOSTS_START_MARKER}\n"]
    for host in target_hosts:
        h = host.strip()
        if h:
            entries.append(f"127.0.0.1 {h}\n")
            entries.append(f"::1 {h}\n")
    entries.append(f"{HOSTS_END_MARKER}\n")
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "hosts_file": self.hosts_file,
            "pf_anchor_file": self.pf_anchor_file,
            "target_hosts": self.target_hosts,
            "split_tls_port": self.split_tls_port,
            "already_applied": self.already_applied,
            "hosts_before_sha256": self.hosts_before_sha256,
            "hosts_after_sha256": self.hosts_after_sha256,
            "pf_anchor_content": self.pf_anchor_content,
        }


class TransactionalRouteManager:
    """Safe, journaled route transaction manager testable on Linux without root."""

    def __init__(
        self,
        *,
        state_dir: str | Path,
        hosts_file: str | Path,
        pf_anchor: str = "com.skydiving.local",
        pf_anchor_file: str | Path | None = None,
        target_hosts: tuple[str, ...] = ("chatgpt.com",),
        split_tls_port: int = 8443,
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

    def plan(self) -> RoutePlan:
        current_bytes = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
        current_text = current_bytes.decode("utf-8")
        base_text = strip_managed_hosts_block(current_text)
        sep = "" if (not base_text or base_text.endswith("\n")) else "\n"
        desired_text = base_text + sep + render_managed_hosts_block(self.target_hosts)
        desired_bytes = desired_text.encode("utf-8")
        return RoutePlan(
            hosts_file=str(self.hosts_file),
            pf_anchor_file=str(self.pf_anchor_file),
            target_hosts=list(self.target_hosts),
            split_tls_port=self.split_tls_port,
            already_applied=(current_bytes == desired_bytes),
            hosts_before_sha256=sha256_bytes(current_bytes),
            hosts_after_sha256=sha256_bytes(desired_bytes),
            pf_anchor_content=render_pf_anchor(self.pf_anchor, self.split_tls_port),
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
                "timestamp": int(time.time()),
                "hosts_file": str(self.hosts_file),
                "pf_anchor_file": str(self.pf_anchor_file),
                "original_hosts_sha256": original_sha,
                "target_hosts": list(self.target_hosts),
                "split_tls_port": self.split_tls_port,
            }
        )

        base_text = strip_managed_hosts_block(current_bytes.decode("utf-8"))
        sep = "" if (not base_text or base_text.endswith("\n")) else "\n"
        desired_bytes = (base_text + sep + render_managed_hosts_block(self.target_hosts)).encode("utf-8")

        _atomic_write(self.hosts_file, desired_bytes, mode=0o644)
        _atomic_write(self.pf_anchor_file, plan.pf_anchor_content.encode("utf-8"), mode=0o644)

        self._write_journal(
            {
                "state": "active",
                "timestamp": int(time.time()),
                "hosts_file": str(self.hosts_file),
                "pf_anchor_file": str(self.pf_anchor_file),
                "original_hosts_sha256": original_sha,
                "applied_hosts_sha256": sha256_bytes(desired_bytes),
                "target_hosts": list(self.target_hosts),
                "split_tls_port": self.split_tls_port,
            }
        )
        return {"status": "applied", "plan": plan.to_dict(), "original_hosts_sha256": original_sha}

    def rollback(self, *, dry_run: bool = True) -> dict[str, Any]:
        journal = self._read_journal()
        if dry_run:
            return {
                "status": "dry_run",
                "action": "rollback",
                "has_journal": journal is not None,
                "journal_state": journal.get("state") if journal else None,
            }

        restored_from_snapshot = False
        if self.backup_hosts_path.is_file():
            snap_bytes = self.backup_hosts_path.read_bytes()
            expected_sha = journal.get("original_hosts_sha256") if journal else None
            if expected_sha is None or sha256_bytes(snap_bytes) == expected_sha:
                _atomic_write(self.hosts_file, snap_bytes, mode=0o644)
                restored_from_snapshot = True
        if not restored_from_snapshot and self.hosts_file.is_file():
            cleaned = strip_managed_hosts_block(self.hosts_file.read_text(encoding="utf-8"))
            _atomic_write(self.hosts_file, cleaned.encode("utf-8"), mode=0o644)

        if self.pf_anchor_file.is_file():
            self.pf_anchor_file.unlink(missing_ok=True)

        if self.state_dir.exists():
            self._write_journal(
                {
                    "state": "rolled_back",
                    "timestamp": int(time.time()),
                    "hosts_file": str(self.hosts_file),
                    "pf_anchor_file": str(self.pf_anchor_file),
                    "restored_from_snapshot": restored_from_snapshot,
                }
            )
        return {
            "status": "rolled_back",
            "restored_from_snapshot": restored_from_snapshot,
            "hosts_sha256": sha256_bytes(self.hosts_file.read_bytes()) if self.hosts_file.is_file() else "",
        }

    def recover(self) -> dict[str, Any]:
        """Recover cleanly if a previous transaction crashed in 'applying' or dirty state."""
        journal = self._read_journal()
        if not journal:
            return {"status": "clean", "recovered": False}
        if journal.get("state") == "applying":
            res = self.rollback(dry_run=False)
            return {"status": "recovered", "recovered": True, "previous_state": "applying", "rollback": res}
        return {"status": journal.get("state", "unknown"), "recovered": False}

    def status(self) -> dict[str, Any]:
        journal = self._read_journal()
        has_managed_block = False
        if self.hosts_file.is_file():
            text = self.hosts_file.read_text(encoding="utf-8", errors="replace")
            has_managed_block = HOSTS_START_MARKER in text
        return {
            "hosts_file": str(self.hosts_file),
            "has_managed_block": has_managed_block,
            "pf_anchor_file": str(self.pf_anchor_file),
            "pf_anchor_exists": self.pf_anchor_file.is_file(),
            "journal_path": str(self.journal_path),
            "journal_state": journal.get("state") if journal else "none",
            "snapshot_exists": self.backup_hosts_path.is_file(),
        }
