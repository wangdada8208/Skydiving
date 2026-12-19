"""Pluggable multi-provider adapters with thread-safe HTTP/1.1 keep-alive pool."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .config import MODEL_THINKING_RULES, ModelSlotConfig, ProviderConfig

_STALE_EXC = (http.client.RemoteDisconnected, http.client.BadStatusLine, BrokenPipeError, ConnectionResetError, ConnectionAbortedError)


@dataclass(slots=True)
class PreparedRequest:
    provider: str
    kind: str
    model: str
    url: str
    headers: dict[str, str]
    payload: dict[str, Any]
    timeout_seconds: int


class ProviderAdapterError(RuntimeError):
    """Raised when building or executing a provider request fails."""


class HTTPConnectionPool:
    """Thread-safe HTTP/1.1 keep-alive pool keyed by (scheme, host, port)."""

    def __init__(self, *, max_idle_per_host: int = 16, idle_ttl_seconds: float = 60.0) -> None:
        self.max_idle_per_host = max(1, max_idle_per_host)
        self.idle_ttl_seconds = max(1.0, idle_ttl_seconds)
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int], deque[tuple[http.client.HTTPConnection, float]]] = {}
        self.hits = self.misses = self.retries = 0

    def _new(self, key: tuple[str, str, int], timeout: int) -> http.client.HTTPConnection:
        scheme, host, port = key
        conn: http.client.HTTPConnection = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(host, port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return conn

    def acquire(self, key: tuple[str, str, int], timeout: int) -> tuple[http.client.HTTPConnection, bool]:
        now = time.monotonic()
        stale: list[http.client.HTTPConnection] = []
        chosen: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._idle.get(key)
            while bucket:
                c, ts = bucket.pop()
                if (now - ts) <= self.idle_ttl_seconds and c.sock is not None:
                    chosen, self.hits = c, self.hits + 1
                    break
                stale.append(c)
            if chosen is None:
                self.misses += 1
        for c in stale:
            try:
                c.close()
            except Exception:
                pass
        if chosen is not None:
            chosen.timeout = timeout
            return chosen, True
        return self._new(key, timeout), False

    def release(self, key: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        if conn.sock is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        evict: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._idle.setdefault(key, deque())
            if len(bucket) >= self.max_idle_per_host:
                evict, _ = bucket.popleft()
            bucket.append((conn, time.monotonic()))
        if evict is not None:
            try:
                evict.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for b in buckets:
            for c, _ in b:
                try:
                    c.close()
                except Exception:
                    pass

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {"idle_connections": sum(len(b) for b in self._idle.values()), "pool_hits": self.hits, "pool_misses": self.misses, "stale_retries": self.retries}


DEFAULT_CONNECTION_POOL = HTTPConnectionPool()


def build_provider_request(
    provider: ProviderConfig, slot: ModelSlotConfig, prompt: str, *, system_instruction: str | None = None,
    previous_interaction_id: str | None = None, tools: list[dict[str, Any]] | None = None, api_key: str = "",
    temperature: float | None = None, top_p: float | None = None, top_k: int | None = None,
    thinking_budget: int | None = None, stream: bool = False,
) -> PreparedRequest:
    base = (slot.base_url_override or provider.base_url).rstrip("/")
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    model_key = slot.model.strip().lower()

    if provider.kind == "gemini_interactions":
        allowed = MODEL_THINKING_RULES.get(model_key)
        if thinking_budget is not None and allowed is not None:
            raise ProviderAdapterError(f"model '{slot.model}' rejects legacy 'thinking_budget' (HTTP 400); use 'thinking_level'")
        if slot.thinking_level is not None and allowed and slot.thinking_level not in allowed:
            raise ProviderAdapterError(f"model '{slot.model}' does not support thinking_level='{slot.thinking_level}'; allowed={allowed}")
        gen: dict[str, Any] = {"max_output_tokens": slot.max_output_tokens}
        if slot.thinking_level is not None:
            gen["thinking_level"] = slot.thinking_level
        if allowed is None:
            for k, v in (("temperature", temperature), ("top_p", top_p), ("top_k", top_k)):
                if v is not None:
                    gen[k] = v
        payload: dict[str, Any] = {"model": slot.model, "input": prompt, "generation_config": gen, "store": bool(previous_interaction_id)}
        if system_instruction:
            payload["system_instruction"] = system_instruction
        if previous_interaction_id:
            payload["previous_interaction_id"] = previous_interaction_id
        if tools:
            payload["tools"] = tools
        if api_key:
            headers["x-goog-api-key"] = api_key
        return PreparedRequest(provider.name, provider.kind, slot.model, f"{base}/interactions", headers, payload, slot.timeout_seconds)

    msgs = ([{"role": "system", "content": system_instruction}] if system_instruction else []) + [{"role": "user", "content": prompt}]
    if provider.kind == "openai_compatible":
        payload = {"model": slot.model, "messages": msgs, "max_tokens": min(slot.max_output_tokens, 16384)}
        if stream:
            payload["stream"] = True
        if slot.thinking_level:
            payload["reasoning_effort"] = slot.thinking_level
        for k, v in (("temperature", temperature), ("top_p", top_p), ("tools", tools)):
            if v is not None:
                payload[k] = v
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return PreparedRequest(provider.name, provider.kind, slot.model, f"{base}/chat/completions", headers, payload, slot.timeout_seconds)

    if provider.kind == "ollama":
        return PreparedRequest(provider.name, provider.kind, slot.model, f"{base}/api/chat", headers, {"model": slot.model, "messages": msgs, "stream": stream}, slot.timeout_seconds)

    raise ProviderAdapterError(f"unsupported provider kind: {provider.kind}")


def _send_with_retry(req: PreparedRequest, pool: HTTPConnectionPool) -> tuple[tuple[str, str, int], http.client.HTTPConnection, http.client.HTTPResponse]:
    parts = urlsplit(req.url)
    scheme = parts.scheme.lower() or "http"
    key = (scheme, parts.hostname or "", parts.port or (443 if scheme == "https" else 80))
    target = f"{parts.path or '/'}{f'?{parts.query}' if parts.query else ''}"
    body = json.dumps(req.payload, separators=(",", ":")).encode("utf-8")
    headers = {**req.headers, "Content-Length": str(len(body)), "Connection": "keep-alive"}
    for attempt in range(2):
        conn: http.client.HTTPConnection | None = None
        reused = False
        try:
            conn, reused = pool.acquire(key, req.timeout_seconds)
            conn.request("POST", target, body=body, headers=headers)
            return key, conn, conn.getresponse()
        except _STALE_EXC as exc:
            if conn is not None:
                conn.close()
            if reused and attempt == 0:
                with pool._lock:
                    pool.retries += 1
                continue
            raise ProviderAdapterError(f"provider '{req.provider}' connection error: {exc}") from exc
        except (OSError, http.client.HTTPException) as exc:
            if conn is not None:
                conn.close()
            raise ProviderAdapterError(f"provider '{req.provider}' network error: {exc}") from exc
    raise ProviderAdapterError(f"provider '{req.provider}' exhausted retries")


def _release_or_close(pool: HTTPConnectionPool, key: tuple[str, str, int], conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> None:
    if resp.will_close:
        conn.close()
    else:
        pool.release(key, conn)


def execute_prepared_request(req: PreparedRequest, *, pool: HTTPConnectionPool | None = None) -> dict[str, Any]:
    active = pool or DEFAULT_CONNECTION_POOL
    key, conn, resp = _send_with_retry(req, active)
    raw = resp.read()
    status = resp.status
    _release_or_close(active, key, conn, resp)
    if status >= 400:
        raise ProviderAdapterError(f"provider '{req.provider}' HTTP {status}: {raw.decode('utf-8', errors='replace')[:500]}")
    if status == 204 or not raw.strip():
        return {}
    return json.loads(raw.decode("utf-8", errors="replace"))


def stream_prepared_request(req: PreparedRequest, *, pool: HTTPConnectionPool | None = None, chunk_size: int = 4096) -> Iterator[bytes]:
    active = pool or DEFAULT_CONNECTION_POOL
    key, conn, resp = _send_with_retry(req, active)
    released = False
    try:
        if resp.status >= 400:
            detail = resp.read().decode("utf-8", errors="replace")[:500]
            _release_or_close(active, key, conn, resp)
            released = True
            raise ProviderAdapterError(f"provider '{req.provider}' HTTP {resp.status}: {detail}")
        while chunk := resp.read(chunk_size):
            yield chunk
        _release_or_close(active, key, conn, resp)
        released = True
    finally:
        if not released:
            conn.close()
