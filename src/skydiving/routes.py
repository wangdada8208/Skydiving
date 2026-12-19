"""Transactional cross-platform route & hosts manager (macOS & Windows)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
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
    restore_user_ownership,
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
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def _decode_hosts(data: bytes) -> tuple[str, bool]:
    bom = data.startswith(UTF8_BOM)
    return (data[len(UTF8_BOM):] if bom else data).decode("utf-8"), bom


def _encode_hosts(text: str, bom: bool) -> bytes:
    enc = text.encode("utf-8")
    return UTF8_BOM + enc if bom else enc


def _is_path_writable(path: Path) -> bool:
    """Return True if path can be atomically replaced (parent dir is writable)."""
    parent = path.parent
    while not parent.exists() and parent != parent.parent:
        parent = parent.parent
    if os.name == "nt":
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".skydiving_probe_", dir=str(parent))
            os.close(fd)
            Path(tmp_name).unlink(missing_ok=True)
            return True
        except OSError:
            return False
    return os.access(parent, os.W_OK)


def strip_managed_hosts_block(content: str) -> str:
    """Remove balanced Skydiving-managed blocks without eating lines after orphan BEGIN."""
    lines = content.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        if lines[i].strip() == HOSTS_START_MARKER:
            end_idx = next((j for j in range(i + 1, len(lines)) if lines[j].strip() == HOSTS_END_MARKER), None)
            if end_idx is not None:
                i = end_idx + 1
                continue
            i += 1  # Drop orphan BEGIN marker, preserve user lines after it
            continue
        if lines[i].strip() == HOSTS_END_MARKER:
            i += 1  # Drop orphan END marker
            continue
        out.append(lines[i])
        i += 1
    return "".join(out)


def render_managed_hosts_block(target_hosts: tuple[str, ...], line_ending: str = "\n") -> str:
    rows = [f"{HOSTS_START_MARKER}{line_ending}"]
    for h in target_hosts:
        if s := h.strip():
            rows.extend((f"127.0.0.1 {s}{line_ending}", f"::1 {s}{line_ending}"))
    rows.append(f"{HOSTS_END_MARKER}{line_ending}")
    return "".join(rows)


def render_pf_anchor(anchor_name: str, split_tls_port: int, intercept_user: str | None = None) -> str:
    uc = f" user {intercept_user}" if intercept_user else ""
    return (
        f"# Skydiving managed pf anchor: {anchor_name}\n"
        f"rdr on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 443{uc} -> 127.0.0.1 port {split_tls_port}\n"
        f"rdr on lo0 inet6 proto tcp from ::1 to ::1 port 443{uc} -> ::1 port {split_tls_port}\n"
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
        d: dict[str, Any] = {
            "os_platform": self.os_platform, "hosts_file": self.hosts_file, "pf_anchor_file": self.pf_anchor_file,
            "target_hosts": self.target_hosts, "split_tls_port": self.split_tls_port, "already_applied": self.already_applied,
            "line_ending": self.line_ending, "hosts_before_sha256": self.hosts_before_sha256,
            "hosts_after_sha256": self.hosts_after_sha256, "pf_anchor_content": self.pf_anchor_content,
            "post_apply_commands": self.post_apply_commands, "rollback_commands": self.rollback_commands,
        }
        if self.windows_proxy_plan is not None:
            d["windows_proxy_plan"] = self.windows_proxy_plan
        if self.ca_trust_plan is not None:
            d["ca_trust_plan"] = self.ca_trust_plan
        return d


class TransactionalRouteManager:
    """Safe, journaled cross-platform route transaction manager."""

    def __init__(
        self, *, state_dir: str | Path, hosts_file: str | Path, pf_anchor: str = "com.skydiving.local",
        pf_anchor_file: str | Path | None = None, target_hosts: tuple[str, ...] = ("chatgpt.com",),
        split_tls_port: int = 8443, socks5_port: int = 1086, ca_cert_path: str = "", target_platform: str | None = None,
    ) -> None:
        self.state_dir = Path(state_dir).expanduser()
        self.hosts_file = Path(hosts_file).expanduser()
        self.pf_anchor = pf_anchor
        self.pf_anchor_file = Path(pf_anchor_file).expanduser() if pf_anchor_file is not None else self.state_dir / f"{pf_anchor}.pf"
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
            data = json.loads(self.journal_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _write_journal(self, state: str, **extra: Any) -> None:
        payload = {"state": state, "os_platform": self.os_platform, "timestamp": int(time.time()), "hosts_file": str(self.hosts_file), "pf_anchor_file": str(self.pf_anchor_file) if self.os_platform == "darwin" else "", **extra}
        # Journal stores non-secret route metadata; 0644 lets non-root UI/doctor read status after root apply.
        _atomic_write(self.journal_path, json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"), mode=0o644)

    def _platform_plans(self) -> tuple[list[list[str]], list[list[str]], dict[str, Any] | None, dict[str, Any] | None]:
        dns = build_dns_flush_command(self.os_platform)
        ca = build_ca_trust_commands(self.ca_cert_path, platform_name=self.os_platform) if self.ca_cert_path else None
        if self.os_platform == "win32":
            wp = build_windows_proxy_plan(split_tls_port=self.split_tls_port, socks5_port=self.socks5_port)
            return (
                [dns, wp["portproxy_apply"], wp["portproxy_v6_apply"], wp["firewall"]["apply"]],
                [wp["portproxy_rollback"], wp["portproxy_v6_rollback"], wp["firewall"]["rollback"], dns],
                wp,
                ca,
            )
        if self.os_platform == "darwin":
            return [["pfctl", "-a", self.pf_anchor, "-f", str(self.pf_anchor_file)], dns], [["pfctl", "-a", self.pf_anchor, "-F", "all"], dns], None, ca
        return [dns], [dns], None, ca

    def _desired_hosts(self, current: bytes) -> tuple[bytes, str]:
        text, bom = _decode_hosts(current)
        eol = detect_line_ending(current, platform_name=self.os_platform)
        base = strip_managed_hosts_block(text)
        sep = "" if (not base or base.endswith(("\n", "\r\n"))) else eol
        return _encode_hosts(base + sep + render_managed_hosts_block(self.target_hosts, eol), bom), eol

    def plan(self) -> RoutePlan:
        cur = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
        des, eol = self._desired_hosts(cur)
        post, rb, wp, ca = self._platform_plans()
        return RoutePlan(
            str(self.hosts_file), str(self.pf_anchor_file) if self.os_platform == "darwin" else "",
            list(self.target_hosts), self.split_tls_port, cur == des, sha256_bytes(cur), sha256_bytes(des),
            render_pf_anchor(self.pf_anchor, self.split_tls_port) if self.os_platform == "darwin" else "",
            self.os_platform, "crlf" if eol == "\r\n" else "lf", post, rb, wp, ca,
        )

    def _should_exec_win_commands(self, execute_platform_commands: bool | None) -> bool:
        if execute_platform_commands is not None:
            return bool(execute_platform_commands and self.os_platform == "win32")
        return self.os_platform == "win32" and normalize_platform(sys.platform) == "win32"

    @staticmethod
    def _exec_commands(
        commands: list[list[str]],
        *,
        stop_on_error: bool = True,
    ) -> tuple[bool, list[dict[str, Any]]]:
        results: list[dict[str, Any]] = []
        all_ok = True
        for cmd in commands:
            if not cmd:
                continue
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=15.0)
                ok = res.returncode == 0
                entry: dict[str, Any] = {
                    "command": cmd,
                    "returncode": res.returncode,
                    "ok": ok,
                    "status": "ok" if ok else "failed",
                }
                err = (res.stderr or res.stdout or "").strip()
                if err and not ok:
                    entry["error"] = err[:400]
                results.append(entry)
                if not ok:
                    all_ok = False
                    if stop_on_error:
                        break
            except Exception as exc:
                results.append({"command": cmd, "ok": False, "status": "error", "error": str(exc)})
                all_ok = False
                if stop_on_error:
                    break
        return all_ok, results

    def apply(
        self,
        *,
        dry_run: bool = True,
        execute_platform_commands: bool | None = None,
    ) -> dict[str, Any]:
        p = self.plan()
        if dry_run:
            return {"status": "dry_run", "plan": p.to_dict()}
        if not _is_path_writable(self.hosts_file):
            raise PermissionError(
                f"Cannot modify {self.hosts_file}: administrator/root privileges are required."
            )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        cur = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
        prev_j = self._read_journal()
        if not prev_j or prev_j.get("state") in ("rolled_back", "clean"):
            _atomic_write(self.backup_hosts_path, cur, mode=0o600)
            orig_sha = sha256_bytes(cur)
        else:
            orig_sha = str(prev_j.get("original_hosts_sha256", sha256_bytes(cur)))
        self._write_journal("applying", original_hosts_sha256=orig_sha, target_hosts=list(self.target_hosts), split_tls_port=self.split_tls_port)
        des, _ = self._desired_hosts(cur)
        hosts_written = False
        cmd_results: list[dict[str, Any]] = []
        try:
            _atomic_write(self.hosts_file, des, mode=0o644)
            hosts_written = True
            if self.os_platform == "darwin":
                _atomic_write(self.pf_anchor_file, p.pf_anchor_content.encode("utf-8"), mode=0o644)
            if self._should_exec_win_commands(execute_platform_commands) and p.post_apply_commands:
                cmds_ok, cmd_results = self._exec_commands(p.post_apply_commands, stop_on_error=True)
                if not cmds_ok:
                    self._exec_commands(p.rollback_commands, stop_on_error=False)
                    failed = next((r for r in cmd_results if not r.get("ok")), {})
                    raise RuntimeError(
                        f"Windows route apply command failed: {failed.get('command')} ({failed.get('error', failed.get('status'))})"
                    )
        except (OSError, RuntimeError):
            if hosts_written:
                try:
                    _atomic_write(self.hosts_file, cur, mode=0o644)
                except OSError:
                    pass
            if prev_j is None:
                self.journal_path.unlink(missing_ok=True)
            else:
                _atomic_write(self.journal_path, json.dumps(prev_j, indent=2, sort_keys=True).encode("utf-8"), mode=0o644)
            raise
        self._write_journal("active", original_hosts_sha256=orig_sha, applied_hosts_sha256=sha256_bytes(des), target_hosts=list(self.target_hosts), split_tls_port=self.split_tls_port)
        restore_user_ownership(self.state_dir, recursive=True)
        result: dict[str, Any] = {"status": "applied", "os_platform": self.os_platform, "plan": p.to_dict(), "original_hosts_sha256": orig_sha}
        if cmd_results:
            result["post_apply_command_results"] = cmd_results
        return result

    def rollback(
        self,
        *,
        dry_run: bool = True,
        execute_platform_commands: bool | None = None,
    ) -> dict[str, Any]:
        j = self._read_journal()
        _, rb, _, _ = self._platform_plans()
        if dry_run:
            return {"status": "dry_run", "action": "rollback", "os_platform": self.os_platform, "has_journal": j is not None, "journal_state": j.get("state") if j else None, "rollback_commands": rb}
        already_clean = j is not None and j.get("state") in ("rolled_back", "clean")
        restored = False
        if not already_clean and self.backup_hosts_path.is_file():
            snap = self.backup_hosts_path.read_bytes()
            exp = j.get("original_hosts_sha256") if j else None
            if exp is None or sha256_bytes(snap) == exp:
                _atomic_write(self.hosts_file, snap, mode=0o644)
                restored = True
        if not restored and self.hosts_file.is_file():
            txt, bom = _decode_hosts(self.hosts_file.read_bytes())
            stripped = strip_managed_hosts_block(txt)
            if stripped != txt:
                _atomic_write(self.hosts_file, _encode_hosts(stripped, bom), mode=0o644)
        self.backup_hosts_path.unlink(missing_ok=True)
        if self.os_platform == "darwin" and self.pf_anchor_file.is_file():
            self.pf_anchor_file.unlink(missing_ok=True)
        rb_cmd_results: list[dict[str, Any]] = []
        if self._should_exec_win_commands(execute_platform_commands) and rb:
            _, rb_cmd_results = self._exec_commands(rb, stop_on_error=False)
        if self.state_dir.exists():
            self._write_journal("rolled_back", restored_from_snapshot=restored)
            restore_user_ownership(self.state_dir, recursive=True)
        out: dict[str, Any] = {"status": "rolled_back", "os_platform": self.os_platform, "restored_from_snapshot": restored, "hosts_sha256": sha256_bytes(self.hosts_file.read_bytes()) if self.hosts_file.is_file() else "", "rollback_commands": rb}
        if rb_cmd_results:
            out["rollback_command_results"] = rb_cmd_results
        return out

    def _hosts_has_managed_block(self) -> bool:
        if not self.hosts_file.is_file():
            return False
        return HOSTS_START_MARKER in self.hosts_file.read_text(encoding="utf-8", errors="replace")

    def recover(self) -> dict[str, Any]:
        if not self.journal_path.is_file():
            return {"status": "clean", "recovered": False}
        j = self._read_journal()
        if j is None:  # Corrupted/partial journal from mid-write crash
            if not self._hosts_has_managed_block() and not _is_path_writable(self.hosts_file):
                self.journal_path.unlink(missing_ok=True)
                return {"status": "recovered_clean", "recovered": True, "previous_state": "corrupted", "hosts_modified": False}
            if not _is_path_writable(self.hosts_file):
                return {
                    "status": "elevation_required", "recovered": False, "previous_state": "corrupted",
                    "hosts_modified": self._hosts_has_managed_block(), "hosts_file": str(self.hosts_file),
                    "error": f"Administrator/root privileges required to recover {self.hosts_file}.",
                }
            return {"status": "recovered", "recovered": True, "previous_state": "corrupted", "rollback": self.rollback(dry_run=False)}
        if j.get("state") == "applying":
            cur_bytes = self.hosts_file.read_bytes() if self.hosts_file.is_file() else b""
            orig_sha = j.get("original_hosts_sha256")
            has_block = self._hosts_has_managed_block()
            hosts_unchanged = (not has_block) and (orig_sha is None or sha256_bytes(cur_bytes) == str(orig_sha))
            if hosts_unchanged:
                self.backup_hosts_path.unlink(missing_ok=True)
                if self.state_dir.exists():
                    self._write_journal("rolled_back", restored_from_snapshot=False, hosts_modified=False)
                    restore_user_ownership(self.state_dir, recursive=True)
                return {"status": "recovered_clean", "recovered": True, "previous_state": "applying", "hosts_modified": False}
            if not _is_path_writable(self.hosts_file):
                return {
                    "status": "elevation_required", "recovered": False, "previous_state": "applying",
                    "hosts_modified": True, "hosts_file": str(self.hosts_file),
                    "error": f"Administrator/root privileges required to roll back {self.hosts_file}.",
                }
            return {"status": "recovered", "recovered": True, "previous_state": "applying", "rollback": self.rollback(dry_run=False)}
        return {"status": j.get("state", "unknown"), "recovered": False}

    def status(self) -> dict[str, Any]:
        j = self._read_journal()
        has_block = HOSTS_START_MARKER in self.hosts_file.read_text(encoding="utf-8", errors="replace") if self.hosts_file.is_file() else False
        return {
            "os_platform": self.os_platform, "hosts_file": str(self.hosts_file), "has_managed_block": has_block,
            "pf_anchor_file": str(self.pf_anchor_file) if self.os_platform == "darwin" else "",
            "pf_anchor_exists": self.pf_anchor_file.is_file() if self.os_platform == "darwin" else False,
            "journal_path": str(self.journal_path), "journal_state": j.get("state") if j else ("corrupted" if self.journal_path.is_file() else "none"),
            "snapshot_exists": self.backup_hosts_path.is_file(),
        }
