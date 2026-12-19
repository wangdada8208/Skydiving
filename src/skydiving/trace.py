"""Structured Schema v2 session/trajectory logger with automatic secret redaction."""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .redaction import redact_object

TRACE_SCHEMA_VERSION = 2


@dataclass(slots=True)
class TraceSessionInfo:
    session_id: str
    path: str
    event_count: int
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "path": self.path,
            "event_count": self.event_count,
            "created_at": self.created_at,
        }


class TrajectoryRecorder:
    """Append-only JSONL trajectory recorder with automatic retention and redaction."""

    def __init__(
        self,
        trace_dir: str | Path,
        *,
        max_sessions: int = 50,
        redact: bool = True,
        extra_secrets: Iterable[str] = (),
    ) -> None:
        self.trace_dir = Path(trace_dir).expanduser()
        self.max_sessions = max(1, max_sessions)
        self.redact = redact
        self.extra_secrets = tuple(extra_secrets)
        self.trace_dir.mkdir(parents=True, exist_ok=True)

    def start_session(self, session_id: str, meta: dict[str, Any] | None = None) -> Path:
        session_path = self.trace_dir / session_id
        session_path.mkdir(parents=True, exist_ok=True)
        header = {
            "schema_version": TRACE_SCHEMA_VERSION,
            "session_id": session_id,
            "created_at": time.time(),
            "meta": meta or {},
        }
        if self.redact:
            header = redact_object(header, self.extra_secrets)
        (session_path / "session_meta.json").write_text(
            json.dumps(header, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        self.prune_old_sessions()
        return session_path

    def record_event(self, session_id: str, event: dict[str, Any]) -> None:
        session_path = self.trace_dir / session_id
        session_path.mkdir(parents=True, exist_ok=True)
        entry = {"ts": time.time(), **event}
        if self.redact:
            entry = redact_object(entry, self.extra_secrets)
        events_file = session_path / "events.jsonl"
        with events_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def list_sessions(self) -> list[TraceSessionInfo]:
        if not self.trace_dir.is_dir():
            return []
        sessions: list[TraceSessionInfo] = []
        for child in self.trace_dir.iterdir():
            if not child.is_dir():
                continue
            events_file = child / "events.jsonl"
            event_count = 0
            if events_file.is_file():
                with events_file.open("r", encoding="utf-8") as fh:
                    event_count = sum(1 for line in fh if line.strip())
            created_at = child.stat().st_mtime
            meta_file = child / "session_meta.json"
            if meta_file.is_file():
                try:
                    meta = json.loads(meta_file.read_text(encoding="utf-8"))
                    created_at = float(meta.get("created_at", created_at))
                except Exception:
                    pass
            sessions.append(
                TraceSessionInfo(
                    session_id=child.name,
                    path=str(child),
                    event_count=event_count,
                    created_at=created_at,
                )
            )
        sessions.sort(key=lambda s: s.created_at, reverse=True)
        return sessions

    def read_events(self, session_id: str) -> list[dict[str, Any]]:
        events_file = self.trace_dir / session_id / "events.jsonl"
        if not events_file.is_file():
            return []
        rows: list[dict[str, Any]] = []
        with events_file.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        return rows

    def prune_old_sessions(self) -> int:
        sessions = self.list_sessions()
        removed = 0
        for stale in sessions[self.max_sessions :]:
            shutil.rmtree(stale.path, ignore_errors=True)
            removed += 1
        return removed
