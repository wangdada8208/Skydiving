"""Structured Schema v2 session/trajectory logger with async secret redaction."""

from __future__ import annotations

import atexit
import json
import queue
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .redaction import redact_object

TRACE_SCHEMA_VERSION = 2
_SENTINEL_FLUSH = object()
_SENTINEL_CLOSE = object()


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
    """Append-only JSONL trajectory recorder with non-blocking async writes & redaction."""

    def __init__(
        self,
        trace_dir: str | Path,
        *,
        max_sessions: int = 50,
        redact: bool = True,
        extra_secrets: Iterable[str] = (),
        async_mode: bool = True,
        queue_size: int = 4096,
    ) -> None:
        self.trace_dir = Path(trace_dir).expanduser()
        self.max_sessions = max(1, max_sessions)
        self.redact = redact
        self.extra_secrets = tuple(extra_secrets)
        self.async_mode = async_mode
        self.dropped_events = 0
        self._closed = False
        self._ensured_sessions: set[str] = set()
        self._file_handles: dict[str, Any] = {}
        self.trace_dir.mkdir(parents=True, exist_ok=True)

        self._queue: queue.Queue[Any] | None = None
        self._flush_done = threading.Event()
        self._worker: threading.Thread | None = None
        if self.async_mode:
            self._queue = queue.Queue(maxsize=max(16, queue_size))
            self._worker = threading.Thread(target=self._writer_loop, name="skydiving-trace", daemon=True)
            self._worker.start()
            atexit.register(self.close)

    def _write_event_sync(self, session_id: str, entry: dict[str, Any]) -> None:
        if session_id not in self._ensured_sessions:
            (self.trace_dir / session_id).mkdir(parents=True, exist_ok=True)
            self._ensured_sessions.add(session_id)
        if self.redact:
            entry = redact_object(entry, self.extra_secrets)
        fh = self._file_handles.get(session_id)
        if fh is None or fh.closed:
            events_file = self.trace_dir / session_id / "events.jsonl"
            fh = events_file.open("a", encoding="utf-8")
            self._file_handles[session_id] = fh
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        fh.flush()

    def _close_handles(self) -> None:
        for fh in list(self._file_handles.values()):
            try:
                fh.flush()
                fh.close()
            except Exception:
                pass
        self._file_handles.clear()

    def _writer_loop(self) -> None:
        assert self._queue is not None
        while True:
            item = self._queue.get()
            if item is _SENTINEL_CLOSE:
                self._close_handles()
                self._flush_done.set()
                self._queue.task_done()
                return
            if item is _SENTINEL_FLUSH:
                for fh in list(self._file_handles.values()):
                    try:
                        fh.flush()
                    except Exception:
                        pass
                self._flush_done.set()
                self._queue.task_done()
                continue
            session_id, entry = item
            try:
                self._write_event_sync(session_id, entry)
            except Exception:
                pass
            finally:
                self._queue.task_done()

    def start_session(self, session_id: str, meta: dict[str, Any] | None = None) -> Path:
        self.flush()
        session_path = self.trace_dir / session_id
        session_path.mkdir(parents=True, exist_ok=True)
        self._ensured_sessions.add(session_id)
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
        entry = {"ts": time.time(), **event}
        if self.async_mode and self._queue is not None and not self._closed:
            try:
                self._queue.put_nowait((session_id, entry))
            except queue.Full:
                self.dropped_events += 1
            return
        self._write_event_sync(session_id, entry)

    def flush(self, timeout: float = 2.0) -> bool:
        if not self.async_mode or self._queue is None or self._closed:
            return True
        self._flush_done.clear()
        try:
            self._queue.put(_SENTINEL_FLUSH, timeout=timeout)
        except queue.Full:
            return False
        return self._flush_done.wait(timeout=timeout)

    def close(self, timeout: float = 2.0) -> None:
        if self._closed:
            return
        self._closed = True
        if self.async_mode and self._queue is not None and self._worker is not None:
            self._flush_done.clear()
            try:
                self._queue.put(_SENTINEL_CLOSE, timeout=timeout)
            except queue.Full:
                pass
            self._worker.join(timeout=timeout)
        else:
            self._close_handles()

    def stats(self) -> dict[str, Any]:
        return {
            "async_mode": self.async_mode,
            "dropped_events": self.dropped_events,
            "queue_depth": self._queue.qsize() if self._queue is not None else 0,
        }

    def list_sessions(self) -> list[TraceSessionInfo]:
        self.flush()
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
        self.flush()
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
            self._ensured_sessions.discard(stale.session_id)
            old_fh = self._file_handles.pop(stale.session_id, None)
            if old_fh is not None:
                try:
                    old_fh.close()
                except Exception:
                    pass
            shutil.rmtree(stale.path, ignore_errors=True)
            removed += 1
        return removed
