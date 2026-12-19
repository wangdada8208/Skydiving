"""Async Schema v2 JSONL trajectory recorder with automatic secret redaction."""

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
_FLUSH = object()
_CLOSE = object()


@dataclass(slots=True)
class TraceSessionInfo:
    session_id: str
    path: str
    event_count: int
    created_at: float

    def to_dict(self) -> dict[str, Any]:
        return {"session_id": self.session_id, "path": self.path, "event_count": self.event_count, "created_at": self.created_at}


class TrajectoryRecorder:
    """Non-blocking append-only JSONL recorder with bounded queue and background redaction."""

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
        self._ensured: set[str] = set()
        self._handles: dict[str, Any] = {}
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self._queue: queue.Queue[Any] | None = None
        self._flush_ev = threading.Event()
        self._worker: threading.Thread | None = None
        if async_mode:
            self._queue = queue.Queue(maxsize=max(16, queue_size))
            self._worker = threading.Thread(target=self._loop, name="skydiving-trace", daemon=True)
            self._worker.start()
            atexit.register(self.close)

    def _write_sync(self, sid: str, entry: dict[str, Any]) -> None:
        if sid not in self._ensured:
            (self.trace_dir / sid).mkdir(parents=True, exist_ok=True)
            self._ensured.add(sid)
        if self.redact:
            entry = redact_object(entry, self.extra_secrets)
        fh = self._handles.get(sid)
        if fh is None or fh.closed:
            fh = (self.trace_dir / sid / "events.jsonl").open("a", encoding="utf-8")
            self._handles[sid] = fh
        fh.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")

    def _close_handles(self) -> None:
        for fh in list(self._handles.values()):
            try:
                fh.flush()
                fh.close()
            except Exception:
                pass
        self._handles.clear()

    def _loop(self) -> None:
        assert self._queue is not None
        while True:
            item = self._queue.get()
            if item is _CLOSE:
                self._close_handles()
                self._flush_ev.set()
                self._queue.task_done()
                return
            if item is _FLUSH:
                for fh in list(self._handles.values()):
                    try:
                        fh.flush()
                    except Exception:
                        pass
                self._flush_ev.set()
                self._queue.task_done()
                continue
            try:
                self._write_sync(item[0], item[1])
            except Exception:
                pass
            finally:
                self._queue.task_done()

    def start_session(self, session_id: str, meta: dict[str, Any] | None = None) -> Path:
        self.flush()
        sp = self.trace_dir / session_id
        sp.mkdir(parents=True, exist_ok=True)
        self._ensured.add(session_id)
        header = {"schema_version": TRACE_SCHEMA_VERSION, "session_id": session_id, "created_at": time.time(), "meta": meta or {}}
        if self.redact:
            header = redact_object(header, self.extra_secrets)
        (sp / "session_meta.json").write_text(json.dumps(header, indent=2, ensure_ascii=False), encoding="utf-8")
        self.prune_old_sessions()
        return sp

    def record_event(self, session_id: str, event: dict[str, Any]) -> None:
        entry = {"ts": time.time(), **event}
        if self.async_mode and self._queue is not None and not self._closed:
            try:
                self._queue.put_nowait((session_id, entry))
            except queue.Full:
                self.dropped_events += 1
            return
        self._write_sync(session_id, entry)
        if fh := self._handles.get(session_id):
            fh.flush()

    def flush(self, timeout: float = 2.0) -> bool:
        if not self.async_mode or self._queue is None or self._closed:
            return True
        self._flush_ev.clear()
        try:
            self._queue.put(_FLUSH, timeout=timeout)
        except queue.Full:
            return False
        return self._flush_ev.wait(timeout=timeout)

    def close(self, timeout: float = 2.0) -> None:
        if self._closed:
            return
        self._closed = True
        if self.async_mode and self._queue is not None and self._worker is not None:
            self._flush_ev.clear()
            try:
                self._queue.put(_CLOSE, timeout=timeout)
            except queue.Full:
                pass
            self._worker.join(timeout=timeout)
        else:
            self._close_handles()

    def stats(self) -> dict[str, Any]:
        return {"async_mode": self.async_mode, "dropped_events": self.dropped_events, "queue_depth": self._queue.qsize() if self._queue else 0}

    def list_sessions(self) -> list[TraceSessionInfo]:
        self.flush()
        if not self.trace_dir.is_dir():
            return []
        sessions: list[TraceSessionInfo] = []
        for child in self.trace_dir.iterdir():
            if not child.is_dir():
                continue
            ev = child / "events.jsonl"
            cnt = 0
            if ev.is_file():
                with ev.open("r", encoding="utf-8") as fh:
                    cnt = sum(1 for ln in fh if ln.strip())
            created = child.stat().st_mtime
            mf = child / "session_meta.json"
            if mf.is_file():
                try:
                    created = float(json.loads(mf.read_text(encoding="utf-8")).get("created_at", created))
                except Exception:
                    pass
            sessions.append(TraceSessionInfo(child.name, str(child), cnt, created))
        sessions.sort(key=lambda s: (s.created_at, s.session_id), reverse=True)
        return sessions

    def read_events(self, session_id: str) -> list[dict[str, Any]]:
        self.flush()
        ev = self.trace_dir / session_id / "events.jsonl"
        if not ev.is_file():
            return []
        with ev.open("r", encoding="utf-8") as fh:
            return [json.loads(ln) for ln in fh if ln.strip()]

    def prune_old_sessions(self) -> int:
        removed = 0
        for stale in self.list_sessions()[self.max_sessions:]:
            self._ensured.discard(stale.session_id)
            if old := self._handles.pop(stale.session_id, None):
                try:
                    old.close()
                except Exception:
                    pass
            shutil.rmtree(stale.path, ignore_errors=True)
            removed += 1
        return removed
