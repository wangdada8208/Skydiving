"""Pluggable multi-provider request builders, keep-alive pool, and adapters.

Supports OpenAI-compatible Chat Completions (custom, OpenAI, DeepSeek, Qwen/DashScope, Kimi/Moonshot),
Gemini Interactions API, and local Ollama endpoints using a thread-safe stdlib HTTP/1.1
keep-alive connection pool with TCP_NODELAY and zero-buffer streaming pass-through.
"""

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

_STALE_EXC = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)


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


def _set_tcp_nodelay(conn: http.client.HTTPConnection) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass


class HTTPConnectionPool:
    """Thread-safe HTTP/1.1 keep-alive connection pool keyed by (scheme, host, port)."""

    def __init__(self, *, max_idle_per_host: int = 16, idle_ttl_seconds: float = 60.0) -> None:
        self.max_idle_per_host = max(1, max_idle_per_host)
        self.idle_ttl_seconds = max(1.0, idle_ttl_seconds)
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int], deque[tuple[http.client.HTTPConnection, float]]] = {}
        self.hits = 0
        self.misses = 0
        self.retries = 0

    def _create_conn(self, key: tuple[str, str, int], timeout: int) -> http.client.HTTPConnection:
        scheme, host, port = key
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.connect()
        _set_tcp_nodelay(conn)
        return conn

    def acquire(self, key: tuple[str, str, int], timeout: int) -> tuple[http.client.HTTPConnection, bool]:
        now = time.monotonic()
        stale: list[http.client.HTTPConnection] = []
        chosen: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._idle.get(key)
            while bucket:
                conn, last_used = bucket.pop()
                if (now - last_used) <= self.idle_ttl_seconds and conn.sock is not None:
                    chosen = conn
                    self.hits += 1
                    break
                stale.append(conn)
            if chosen is None:
                self.misses += 1
        for conn in stale:
            try:
                conn.close()
            except Exception:
                pass
        if chosen is not None:
            chosen.timeout = timeout
            return chosen, True
        return self._create_conn(key, timeout), False

    def release(self, key: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        if conn.sock is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        to_close: http.client.HTTPConnection | None = None
        with self._lock:
            bucket = self._idle.setdefault(key, deque())
            if len(bucket) >= self.max_idle_per_host:
                to_close, _ = bucket.popleft()
            bucket.append((conn, time.monotonic()))
        if to_close is not None:
            try:
                to_close.close()
            except Exception:
                pass

    def close_all(self) -> None:
        with self._lock:
            all_buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in all_buckets:
            for conn, _ in bucket:
                try:
                    conn.close()
                except Exception:
                    pass

    def stats(self) -> dict[str, int]:
        with self._lock:
            idle_count = sum(len(b) for b in self._idle.values())
            return {
                "idle_connections": idle_count,
                "pool_hits": self.hits,
                "pool_misses": self.misses,
                "stale_retries": self.retries,
            }


DEFAULT_CONNECTION_POOL = HTTPConnectionPool()


def build_provider_request(
    provider: ProviderConfig,
    slot: ModelSlotConfig,
    prompt: str,
    *,
    system_instruction: str | None = None,
    previous_interaction_id: str | None = None,
    tools: list[dict[str, Any]] | None = None,
    api_key: str = "",
    temperature: float | None = None,
    top_p: float | None = None,
    top_k: int | None = None,
    thinking_budget: int | None = None,
    stream: bool = False,
) -> PreparedRequest:
    """Build a provider-compliant HTTP request payload without hardcoded vendor lock-in."""
    base_url = (slot.base_url_override or provider.base_url).rstrip("/")

    if provider.kind == "gemini_interactions":
        if thinking_budget is not None and slot.model in MODEL_THINKING_RULES:
            raise ProviderAdapterError(
                f"model '{slot.model}' rejects legacy 'thinking_budget' (HTTP 400); use 'thinking_level'"
            )
        level = slot.thinking_level
        if level is not None:
            allowed = MODEL_THINKING_RULES.get(slot.model)
            if allowed and level not in allowed:
                raise ProviderAdapterError(
                    f"model '{slot.model}' does not support thinking_level='{level}'; allowed={allowed}"
                )

        gen_cfg: dict[str, Any] = {
            "max_output_tokens": slot.max_output_tokens,
        }
        if level is not None:
            gen_cfg["thinking_level"] = level
        if slot.model not in MODEL_THINKING_RULES:
            if temperature is not None:
                gen_cfg["temperature"] = temperature
            if top_p is not None:
                gen_cfg["top_p"] = top_p
            if top_k is not None:
                gen_cfg["top_k"] = top_k

        payload: dict[str, Any] = {
            "model": slot.model,
            "input": prompt,
            "generation_config": gen_cfg,
            "store": bool(previous_interaction_id),
        }
        if system_instruction:
            payload["system_instruction"] = system_instruction
        if previous_interaction_id:
            payload["previous_interaction_id"] = previous_interaction_id
        if tools:
            payload["tools"] = tools

        headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
        if api_key:
            headers["x-goog-api-key"] = api_key
        return PreparedRequest(
            provider=provider.name,
            kind=provider.kind,
            model=slot.model,
            url=f"{base_url}/interactions",
            headers=headers,
            payload=payload,
            timeout_seconds=slot.timeout_seconds,
        )

    if provider.kind == "openai_compatible":
        messages: list[dict[str, str]] = []
        if system_instruction:
            messages.append({"role": "system", "content": system_instruction})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": slot.model,
            "messages": messages,
            "max_tokens": min(slot.max_output_tokens, 16384),
        }
        if stream:
            payload["stream"] = True
        if slot.thinking_level:
            payload["reasoning_effort"] = slot.thinking_level
        if temperature is not None:
            payload["temperature"] = temperature
        if top_p is not None:
            payload["top_p"] = top_p
        if tools:
            payload["tools"] = tools

        headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return PreparedRequest(
            provider=provider.name,
            kind=provider.kind,
            model=slot.model,
            url=f"{base_url}/chat/completions",
            headers=headers,
            payload=payload,
            timeout_seconds=slot.timeout_seconds,
        )

    if provider.kind == "ollama":
        messages = []
        if system_instruction:
            messages.append({"role": "system", "content": system_instruction})
        messages.append({"role": "user", "content": prompt})
        payload = {
            "model": slot.model,
            "messages": messages,
            "stream": stream,
        }
        return PreparedRequest(
            provider=provider.name,
            kind=provider.kind,
            model=slot.model,
            url=f"{base_url}/api/chat",
            headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            payload=payload,
            timeout_seconds=slot.timeout_seconds,
        )

    raise ProviderAdapterError(f"unsupported provider kind: {provider.kind}")


def _parse_url(url: str) -> tuple[tuple[str, str, int], str]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower() or "http"
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return (scheme, host, port), target


def execute_prepared_request(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
) -> dict[str, Any]:
    """Execute a prepared JSON HTTP request via the keep-alive connection pool."""
    active_pool = pool or DEFAULT_CONNECTION_POOL
    key, target = _parse_url(req.url)
    body = json.dumps(req.payload).encode("utf-8")
    headers = {**req.headers, "Content-Length": str(len(body)), "Connection": "keep-alive"}

    for attempt in range(2):
        conn: http.client.HTTPConnection | None = None
        reused = False
        try:
            conn, reused = active_pool.acquire(key, req.timeout_seconds)
            conn.request("POST", target, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
            will_close = resp.will_close
            if will_close:
                conn.close()
            else:
                active_pool.release(key, conn)
            conn = None

            if status >= 400:
                detail = raw.decode("utf-8", errors="replace")[:500]
                raise ProviderAdapterError(f"provider '{req.provider}' HTTP {status}: {detail}")
            return json.loads(raw.decode("utf-8", errors="replace"))
        except _STALE_EXC as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            if reused and attempt == 0:
                with active_pool._lock:
                    active_pool.retries += 1
                continue
            raise ProviderAdapterError(f"provider '{req.provider}' connection error: {exc}") from exc
        except (OSError, http.client.HTTPException) as exc:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            raise ProviderAdapterError(f"provider '{req.provider}' network error: {exc}") from exc

    raise ProviderAdapterError(f"provider '{req.provider}' exhausted retries")


def stream_prepared_request(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
    chunk_size: int = 4096,
) -> Iterator[bytes]:
    """Yield upstream response chunks immediately without buffering the entire body."""
    active_pool = pool or DEFAULT_CONNECTION_POOL
    key, target = _parse_url(req.url)
    body = json.dumps(req.payload).encode("utf-8")
    headers = {**req.headers, "Content-Length": str(len(body)), "Connection": "keep-alive"}

    conn: http.client.HTTPConnection | None = None
    reused = False
    try:
        for attempt in range(2):
            try:
                conn, reused = active_pool.acquire(key, req.timeout_seconds)
                conn.request("POST", target, body=body, headers=headers)
                resp = conn.getresponse()
                break
            except _STALE_EXC as exc:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                if reused and attempt == 0:
                    with active_pool._lock:
                        active_pool.retries += 1
                    continue
                raise ProviderAdapterError(f"provider '{req.provider}' connection error: {exc}") from exc
        else:
            raise ProviderAdapterError(f"provider '{req.provider}' exhausted retries")

        if resp.status >= 400:
            detail = resp.read().decode("utf-8", errors="replace")[:500]
            if resp.will_close:
                conn.close()
            else:
                active_pool.release(key, conn)
            conn = None
            raise ProviderAdapterError(f"provider '{req.provider}' HTTP {resp.status}: {detail}")

        while True:
            chunk = resp.read(chunk_size)
            if not chunk:
                break
            yield chunk

        if resp.will_close:
            conn.close()
        else:
            active_pool.release(key, conn)
        conn = None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
