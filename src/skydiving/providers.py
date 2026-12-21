"""Pluggable multi-provider adapters, online model discovery, and connectivity probes."""

from __future__ import annotations

import base64
import http.client
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from .config import (
    MODEL_THINKING_RULES,
    ModelSlotConfig,
    ProviderConfig,
    SkydivingConfig,
    clean_url_input,
    resolve_realtime_dialect,
    slot_api_key_env,
)
from .redaction import redact_text

_STALE_EXC = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    BrokenPipeError,
    ConnectionResetError,
    ConnectionAbortedError,
)

_VOICE_MODEL_KEYWORDS = (
    "realtime",
    "native-audio",
    "live-",
    "-live",
    "omni",
    "audio",
    "tts",
    "whisper",
    "asr",
    "transcribe",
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
    method: str = "POST"
    secret_values: tuple[str, ...] = ()


class ProviderAdapterError(RuntimeError):
    """Raised when building or executing a provider request fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str = "provider_error",
        hint: str = "",
        source_url: str = "",
        raw_detail: str = "",
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.hint = hint
        self.source_url = source_url
        self.raw_detail = raw_detail


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _resolve_proxy(scheme: str, host: str) -> tuple[str, int] | None:
    """Resolve HTTP(S) proxy from env/system settings while bypassing loopback & NO_PROXY."""
    if not host or _is_loopback_host(host):
        return None
    if urllib.request.proxy_bypass(host):
        return None
    proxies = urllib.request.getproxies()
    raw = (
        proxies.get(scheme)
        or (proxies.get("https") if scheme == "wss" else proxies.get("http") if scheme == "ws" else "")
        or proxies.get("all")
        or ""
    ).strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = f"http://{raw}"
    sp = urlsplit(raw)
    if sp.scheme.lower() not in ("http", "https") or not sp.hostname:
        return None
    return sp.hostname, sp.port or (443 if sp.scheme.lower() == "https" else 80)


def normalize_base_url(raw_url: str, kind: str) -> str:
    """Normalize provider base URL, stripping pasted endpoint paths and filling default version prefix."""
    raw = clean_url_input(raw_url).rstrip("/")
    if not raw:
        raise ProviderAdapterError(
            "API Base URL 不能为空。",
            error_code="invalid_base_url",
            hint="请填写服务商的 HTTP(S) 地址，例如 https://api.openai.com/v1 或 http://127.0.0.1:11434。",
        )
    sp = urlsplit(raw)
    scheme = sp.scheme.lower()
    if scheme not in ("http", "https") or not sp.hostname:
        raise ProviderAdapterError(
            f"无效的 API Base URL：{raw}",
            error_code="invalid_base_url",
            hint="Base URL 必须以 http:// 或 https:// 开头并包含有效主机名。",
            source_url=raw,
        )
    path = sp.path.rstrip("/")
    suffix_map: dict[str, tuple[str, ...]] = {
        "openai_compatible": ("/chat/completions", "/completions", "/responses", "/models"),
        "anthropic": ("/messages", "/models"),
        "gemini_interactions": ("/interactions", "/models"),
        "ollama": ("/api/chat", "/api/generate", "/api/tags", "/v1/chat/completions", "/v1/models", "/v1"),
    }
    for sfx in suffix_map.get(kind, ()):
        if path.lower().endswith(sfx):
            path = path[: -len(sfx)].rstrip("/")
            break
    if not path:
        if kind in ("openai_compatible", "anthropic"):
            path = "/v1"
        elif kind == "gemini_interactions":
            path = "/v1beta"
    return urlunsplit((scheme, sp.netloc, path, "", ""))


_REALTIME_QUERY_ALLOWLIST: dict[str, frozenset[str]] = {
    "openai_webrtc": frozenset({"model"}),
    "bailian_webrtc": frozenset({"model", "voice"}),
}


def resolve_realtime_endpoint(
    upstream_url: str,
    req_path: str = "/realtime/sd",
    req_query: str = "",
    *,
    default_model: str = "",
    dialect: str = "",
    preset: str = "",
) -> str:
    """Resolve final Realtime endpoint URL with dialect-aware query allowlisting."""
    raw = clean_url_input(upstream_url)
    if not raw:
        return ""
    sp = urlsplit(raw)
    path = sp.path
    eff_dialect = resolve_realtime_dialect(raw, preset=preset, dialect=dialect)

    # Bare origin (e.g. http://127.0.0.1:19999 or https://rt.example.com/) -> append incoming Skydive path
    if path in ("", "/") and not sp.query:
        clean_path = req_path if req_path.startswith("/") else f"/{req_path}"
        return urlunsplit((sp.scheme, sp.netloc, clean_path, req_query, ""))

    # Explicit endpoint path or query already configured (e.g. Bailian ?model=... or OpenAI /v1/realtime?model=...)
    merged_pairs = parse_qsl(sp.query, keep_blank_values=True)
    existing_keys = {k.lower() for k, _ in merged_pairs}
    clean_model = clean_url_input(default_model)
    if clean_model and "model" not in existing_keys:
        merged_pairs.append(("model", clean_model))
        existing_keys.add("model")
    if req_query:
        allowlist = _REALTIME_QUERY_ALLOWLIST.get(eff_dialect)
        for k, v in parse_qsl(req_query, keep_blank_values=True):
            kl = k.lower()
            if allowlist is not None and kl not in allowlist:
                continue
            if kl not in existing_keys:
                merged_pairs.append((k, v))
                existing_keys.add(kl)
    final_query = urlencode(merged_pairs, safe="-_.")
    return urlunsplit((sp.scheme, sp.netloc, path.rstrip("/") or "/", final_query, ""))


def _classify_http_error(status: int, detail: str, *, kind: str, url: str) -> tuple[str, str, str]:
    d = detail.strip()
    low = d.lower()
    if status == 401:
        hint = "密钥无效、已过期、或粘贴时多了空格/前缀。请核对 API Key 是否与当前服务商和 Base URL 匹配。"
        if kind == "gemini_interactions":
            hint = "Gemini 密钥无效或未启用 Generative Language API；请确认使用 x-goog-api-key 对应的有效 AIza... 密钥。"
        elif kind == "anthropic":
            hint = "Anthropic 密钥无效；请确认使用 x-api-key 对应的 sk-ant-... 密钥。"
        return "auth_failed", f"鉴权失败（HTTP 401）：密钥被上游拒绝。", hint
    if status == 403:
        return "permission_denied", "无访问权限（HTTP 403）：账号/密钥无权访问该模型或接口。", "请检查 API Key 的模型权限、余额/额度、IP 限制或区域限制。"
    if status == 404:
        if "/models" in url or "/api/tags" in url:
            return "endpoint_not_found", "模型列表接口不存在（HTTP 404）。", "该服务商或中转站可能未开放 /models 接口，或 Base URL 缺少版本路径（如 /v1、/v1beta）。可直接在输入框手填模型 ID。"
        return "endpoint_not_found", "接口路径或模型不存在（HTTP 404）。", "请检查 Base URL 是否正确（如是否漏掉 /v1），以及模型 ID 是否拼写准确。"
    if status == 400:
        if "model" in low and ("not found" in low or "does not exist" in low or "unknown" in low):
            return "model_not_found", "模型 ID 不存在或当前密钥无权调用（HTTP 400）。", "请先点击「拉取模型」选择上游真实存在的模型 ID。"
        if "thinking_budget" in low or "thinking_level" in low:
            return "thinking_param_error", "思考档位参数不兼容（HTTP 400）。", "请把思考档位改回「自动（不指定）」，或选择该模型支持的档位。"
        return "bad_request", "请求参数被上游拒绝（HTTP 400）。", "请核对模型 ID、Base URL 以及上游协议类型（OpenAI 兼容 / Anthropic / Gemini / Ollama）。"
    if status == 429:
        return "rate_limited", "请求受限或额度不足（HTTP 429）。", "上游触发了限流或账户余额不足，请稍后重试或检查账单额度。"
    if status >= 500:
        return "upstream_server_error", f"上游服务异常（HTTP {status}）。", "通常是上游服务商/中转站故障或临时不可用，请稍后重试或切换节点。"
    return "http_error", f"上游返回错误（HTTP {status}）。", "请展开详情核对上游报错信息。"


def _classify_network_error(exc: Exception, url: str) -> tuple[str, str, str]:
    msg = str(exc)
    low = msg.lower()
    if isinstance(exc, ssl.SSLCertVerificationError) or "certificate verify failed" in low:
        return (
            "tls_error",
            f"TLS 证书校验失败：{exc}",
            "常见于公司代理/抓包软件自签证书、系统时间不准，或本机开启了 HTTPS 拦截代理。请检查系统 CA 证书或代理设置。",
        )
    if isinstance(exc, ssl.SSLError):
        return (
            "tls_error",
            f"TLS 握手失败：{exc}",
            "请确认 URL 协议是否正确（本地端口一般用 http:// 或 ws://，公网一般用 https:// 或 wss://），以及代理是否支持 TLS。",
        )
    if isinstance(exc, socket.gaierror):
        return (
            "dns_error",
            f"域名解析失败：{exc}",
            "无法解析该域名，请检查 URL 拼写、网络连接或 DNS/代理配置。",
        )
    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in low:
        return (
            "timeout",
            f"连接或响应超时：{exc}",
            "请检查目标地址是否可达；若连接海外接口（OpenAI / Gemini），请确认终端/系统已配置 HTTP_PROXY / HTTPS_PROXY。",
        )
    if isinstance(exc, ConnectionRefusedError) or "connection refused" in low:
        return (
            "connection_refused",
            f"连接被拒绝：{url}",
            "目标主机端口未启动服务（如本地 Ollama 未运行，或代理端口填错）。",
        )
    return (
        "network_error",
        f"网络连接失败：{exc}",
        "请检查 Base URL 是否正确、服务是否在线以及网络/代理连通性。",
    )


def _redact_detail(text: str, secrets: tuple[str, ...] = (), limit: int = 500) -> str:
    cleaned = redact_text(text or "", extra_secrets=secrets)
    return cleaned[:limit]


class HTTPConnectionPool:
    """Thread-safe HTTP/1.1 keep-alive pool keyed by (scheme, host, port, proxy_host, proxy_port)."""

    def __init__(self, *, max_idle_per_host: int = 16, idle_ttl_seconds: float = 60.0) -> None:
        self.max_idle_per_host = max(1, max_idle_per_host)
        self.idle_ttl_seconds = max(1.0, idle_ttl_seconds)
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int, str, int], deque[tuple[http.client.HTTPConnection, float]]] = {}
        self.hits = self.misses = self.retries = 0

    def _new(self, key: tuple[str, str, int, str, int], timeout: int) -> http.client.HTTPConnection:
        scheme, host, port, proxy_host, proxy_port = key
        if proxy_host:
            if scheme == "https":
                conn: http.client.HTTPConnection = http.client.HTTPSConnection(proxy_host, proxy_port, timeout=timeout)
                conn.set_tunnel(host, port)
            else:
                conn = http.client.HTTPConnection(proxy_host, proxy_port, timeout=timeout)
        else:
            conn = (http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection)(host, port, timeout=timeout)
        conn.connect()
        if conn.sock is not None:
            try:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        return conn

    def acquire(self, key: tuple[str, str, int, str, int], timeout: int) -> tuple[http.client.HTTPConnection, bool]:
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

    def release(self, key: tuple[str, str, int, str, int], conn: http.client.HTTPConnection) -> None:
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
            return {
                "idle_connections": sum(len(b) for b in self._idle.values()),
                "pool_hits": self.hits,
                "pool_misses": self.misses,
                "stale_retries": self.retries,
            }


DEFAULT_CONNECTION_POOL = HTTPConnectionPool()


def _extract_text_from_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text" or "text" in item:
                    t = str(item.get("text", ""))
                    if t:
                        parts.append(t)
            elif isinstance(item, str) and item:
                parts.append(item)
        return "\n".join(parts)
    return "" if content is None else str(content)


def _extract_system_and_turns(
    messages: list[dict[str, Any]],
    system_instruction: str | None = None,
) -> tuple[str | None, list[dict[str, Any]]]:
    sys_parts: list[str] = []
    if system_instruction and system_instruction.strip():
        sys_parts.append(system_instruction.strip())
    turns: list[dict[str, Any]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role", "user")).strip().lower()
        if role in ("system", "developer"):
            txt = _extract_text_from_content(msg.get("content", "")).strip()
            if txt and txt not in sys_parts:
                sys_parts.append(txt)
        else:
            turns.append(msg)
    return ("\n\n".join(sys_parts) if sys_parts else None), turns


def _convert_tools_to_anthropic(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    converted: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        if "input_schema" in tool and "name" in tool:
            converted.append(tool)
            continue
        if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            fn = tool["function"]
            entry: dict[str, Any] = {
                "name": str(fn.get("name", "")),
                "input_schema": fn.get("parameters") or {"type": "object", "properties": {}},
            }
            if fn.get("description"):
                entry["description"] = str(fn["description"])
            converted.append(entry)
        else:
            converted.append(tool)
    return converted


def _build_anthropic_messages(turns: list[dict[str, Any]], fallback_prompt: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def _append(role: str, content: str | list[dict[str, Any]]) -> None:
        if out and out[-1]["role"] == role:
            prev = out[-1]["content"]
            if isinstance(prev, str) and isinstance(content, str):
                out[-1]["content"] = f"{prev}\n{content}" if (prev and content) else (prev or content)
                return
            prev_blocks = [{"type": "text", "text": prev}] if isinstance(prev, str) else list(prev)
            new_blocks = [{"type": "text", "text": content}] if isinstance(content, str) else list(content)
            out[-1]["content"] = prev_blocks + new_blocks
            return
        out.append({"role": role, "content": content})

    for msg in turns:
        raw_role = str(msg.get("role", "user")).strip().lower()
        if raw_role == "tool":
            tool_block: dict[str, Any] = {
                "type": "tool_result",
                "tool_use_id": str(msg.get("tool_call_id") or ""),
                "content": _extract_text_from_content(msg.get("content", "")),
            }
            _append("user", [tool_block])
            continue

        role = "assistant" if raw_role == "assistant" else "user"
        tool_calls = msg.get("tool_calls") if role == "assistant" else None
        text = _extract_text_from_content(msg.get("content", ""))
        if isinstance(tool_calls, list) and tool_calls:
            blocks: list[dict[str, Any]] = []
            if text:
                blocks.append({"type": "text", "text": text})
            for tc in tool_calls:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                raw_args = fn.get("arguments", {})
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args) if raw_args.strip() else {}
                    except json.JSONDecodeError:
                        parsed_args = {"raw": raw_args}
                elif isinstance(raw_args, dict):
                    parsed_args = raw_args
                else:
                    parsed_args = {}
                blocks.append({
                    "type": "tool_use",
                    "id": str(tc.get("id") or ""),
                    "name": str(fn.get("name") or ""),
                    "input": parsed_args,
                })
            _append(role, blocks)
        else:
            _append(role, text)

    if not out:
        return [{"role": "user", "content": fallback_prompt}]
    return out


def _build_gemini_interactions_input(turns: list[dict[str, Any]], fallback_prompt: str) -> str | list[dict[str, Any]]:
    if not turns:
        return fallback_prompt
    if len(turns) == 1 and str(turns[0].get("role", "user")).strip().lower() == "user":
        return _extract_text_from_content(turns[0].get("content", ""))
    structured: list[dict[str, Any]] = []
    for msg in turns:
        raw_role = str(msg.get("role", "user")).strip().lower()
        role = "model" if raw_role in ("assistant", "model") else "user"
        text = _extract_text_from_content(msg.get("content", ""))
        if raw_role == "tool":
            call_id = str(msg.get("tool_call_id") or "").strip()
            text = f"[tool_result:{call_id}] {text}".strip() if call_id else text
        structured.append({"role": role, "content": text})
    return structured or fallback_prompt


def build_provider_request(
    provider: ProviderConfig,
    slot: ModelSlotConfig,
    prompt: str,
    *,
    messages: list[dict[str, Any]] | None = None,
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
    base = normalize_base_url(slot.base_url_override or provider.base_url, provider.kind)
    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    if stream:
        headers["Accept"] = "text/event-stream"
    secrets = (api_key,) if api_key else ()
    model_key = slot.model.strip().lower()

    eff_system = system_instruction
    turns: list[dict[str, Any]] = []
    if messages:
        eff_system, turns = _extract_system_and_turns(messages, system_instruction)

    if provider.kind == "gemini_interactions":
        allowed = MODEL_THINKING_RULES.get(model_key)
        if thinking_budget is not None and allowed is not None:
            raise ProviderAdapterError(
                f"model '{slot.model}' rejects legacy 'thinking_budget' (HTTP 400); use 'thinking_level'",
                error_code="thinking_param_error",
            )
        if slot.thinking_level is not None and allowed and slot.thinking_level not in allowed:
            raise ProviderAdapterError(
                f"model '{slot.model}' does not support thinking_level='{slot.thinking_level}'; allowed={allowed}",
                error_code="thinking_param_error",
            )
        gen: dict[str, Any] = {"max_output_tokens": slot.max_output_tokens}
        if slot.thinking_level is not None:
            gen["thinking_level"] = slot.thinking_level
        if allowed is None:
            for k, v in (("temperature", temperature), ("top_p", top_p), ("top_k", top_k)):
                if v is not None:
                    gen[k] = v
        gem_input: str | list[dict[str, Any]] = (
            _build_gemini_interactions_input(turns, prompt) if messages else prompt
        )
        payload: dict[str, Any] = {
            "model": slot.model,
            "input": gem_input,
            "generation_config": gen,
            "store": bool(previous_interaction_id),
        }
        if stream:
            payload["stream"] = True
        if eff_system:
            payload["system_instruction"] = eff_system
        if previous_interaction_id:
            payload["previous_interaction_id"] = previous_interaction_id
        if tools:
            payload["tools"] = tools
        if api_key:
            headers["x-goog-api-key"] = api_key
        return PreparedRequest(
            provider.name, provider.kind, slot.model, f"{base}/interactions", headers, payload, slot.timeout_seconds,
            secret_values=secrets,
        )

    if provider.kind == "anthropic":
        anth_msgs = _build_anthropic_messages(turns, prompt) if messages else [{"role": "user", "content": prompt}]
        payload = {
            "model": slot.model,
            "max_tokens": min(slot.max_output_tokens, 16384),
            "messages": anth_msgs,
        }
        if eff_system:
            payload["system"] = eff_system
        if stream:
            payload["stream"] = True
        for k, v in (("temperature", temperature), ("top_p", top_p)):
            if v is not None:
                payload[k] = v
        if tools is not None:
            payload["tools"] = _convert_tools_to_anthropic(tools)
        headers["anthropic-version"] = "2023-06-01"
        if api_key:
            headers["x-api-key"] = api_key
        return PreparedRequest(
            provider.name, provider.kind, slot.model, f"{base}/messages", headers, payload, slot.timeout_seconds,
            secret_values=secrets,
        )

    msgs = (
        list(messages)
        if messages
        else ([{"role": "system", "content": system_instruction}] if system_instruction else []) + [{"role": "user", "content": prompt}]
    )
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
        return PreparedRequest(
            provider.name, provider.kind, slot.model, f"{base}/chat/completions", headers, payload, slot.timeout_seconds,
            secret_values=secrets,
        )

    if provider.kind == "ollama":
        return PreparedRequest(
            provider.name,
            provider.kind,
            slot.model,
            f"{base}/api/chat",
            headers,
            {"model": slot.model, "messages": msgs, "stream": stream},
            slot.timeout_seconds,
            secret_values=secrets,
        )

    raise ProviderAdapterError(f"unsupported provider kind: {provider.kind}", error_code="unsupported_kind")


def _send_with_retry(
    req: PreparedRequest,
    pool: HTTPConnectionPool,
) -> tuple[tuple[str, str, int, str, int], http.client.HTTPConnection, http.client.HTTPResponse]:
    parts = urlsplit(req.url)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if scheme not in ("http", "https") or not host:
        raise ProviderAdapterError(
            f"provider '{req.provider}' invalid URL: {req.url}",
            error_code="invalid_base_url",
            source_url=req.url,
        )
    port = parts.port or (443 if scheme == "https" else 80)
    proxy = _resolve_proxy(scheme, host)
    proxy_host, proxy_port = proxy if proxy else ("", 0)
    key = (scheme, host, port, proxy_host, proxy_port)

    method = req.method.upper()
    if proxy and scheme == "http":
        target = req.url
    else:
        target = f"{parts.path or '/'}{f'?{parts.query}' if parts.query else ''}"

    if method == "GET":
        body: bytes | None = None
        headers = {**req.headers, "Connection": "keep-alive"}
        headers.pop("Content-Length", None)
    else:
        body = json.dumps(req.payload, separators=(",", ":")).encode("utf-8")
        headers = {**req.headers, "Content-Length": str(len(body)), "Connection": "keep-alive"}

    for attempt in range(2):
        conn: http.client.HTTPConnection | None = None
        reused = False
        try:
            conn, reused = pool.acquire(key, req.timeout_seconds)
            conn.request(method, target, body=body, headers=headers)
            return key, conn, conn.getresponse()
        except _STALE_EXC as exc:
            if conn is not None:
                conn.close()
            if reused and attempt == 0:
                with pool._lock:
                    pool.retries += 1
                continue
            code, msg, hint = _classify_network_error(exc, req.url)
            raise ProviderAdapterError(
                f"provider '{req.provider}' {msg}",
                error_code=code, hint=hint, source_url=req.url, raw_detail=_redact_detail(str(exc), req.secret_values),
            ) from exc
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            if conn is not None:
                conn.close()
            code, msg, hint = _classify_network_error(exc, req.url)
            raise ProviderAdapterError(
                f"provider '{req.provider}' {msg}",
                error_code=code, hint=hint, source_url=req.url, raw_detail=_redact_detail(str(exc), req.secret_values),
            ) from exc
    raise ProviderAdapterError(f"provider '{req.provider}' exhausted retries", error_code="network_error", source_url=req.url)


def _release_or_close(
    pool: HTTPConnectionPool,
    key: tuple[str, str, int, str, int],
    conn: http.client.HTTPConnection,
    resp: http.client.HTTPResponse,
) -> None:
    if resp.will_close:
        conn.close()
    else:
        pool.release(key, conn)


def execute_prepared_request(req: PreparedRequest, *, pool: HTTPConnectionPool | None = None) -> dict[str, Any]:
    active = pool or DEFAULT_CONNECTION_POOL
    key, conn, resp = _send_with_retry(req, active)
    raw = resp.read()
    status = resp.status
    ct = resp.getheader("Content-Type", "")
    _release_or_close(active, key, conn, resp)
    text = raw.decode("utf-8", errors="replace")
    if status >= 400:
        detail = _redact_detail(text, req.secret_values)
        code, msg, hint = _classify_http_error(status, detail, kind=req.kind, url=req.url)
        raise ProviderAdapterError(
            f"provider '{req.provider}' HTTP {status}: {detail}",
            status_code=status, error_code=code, hint=hint, source_url=req.url, raw_detail=detail,
        )
    if status == 204 or not text.strip():
        return {}
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        detail = _redact_detail(text, req.secret_values, limit=300)
        raise ProviderAdapterError(
            f"上游返回了非 JSON 内容（HTTP {status}, Content-Type: {ct or 'unknown'}）：{detail}",
            status_code=status,
            error_code="non_json_response",
            hint="常见于 Base URL 填错（漏掉 /v1 或指向了网页登录页）、中转站报错或遇到拦截页。",
            source_url=req.url,
            raw_detail=detail,
        ) from exc
    if not isinstance(parsed, dict):
        return {"data": parsed}
    return parsed


def _build_openai_max_completion_tokens_fallback(req: PreparedRequest) -> PreparedRequest | None:
    if req.kind != "openai_compatible" or "max_tokens" not in req.payload:
        return None
    new_payload = dict(req.payload)
    max_tok = new_payload.pop("max_tokens")
    new_payload["max_completion_tokens"] = max_tok
    return PreparedRequest(
        req.provider,
        req.kind,
        req.model,
        req.url,
        dict(req.headers),
        new_payload,
        req.timeout_seconds,
        method=req.method,
        secret_values=req.secret_values,
    )


def _build_gemini_generate_content_fallback(req: PreparedRequest, *, stream: bool = False) -> PreparedRequest | None:
    if req.kind != "gemini_interactions":
        return None
    sp = urlsplit(req.url)
    path = sp.path.rstrip("/")
    if not path.endswith("/interactions"):
        return None
    base_path = path[: -len("/interactions")]
    base = urlunsplit((sp.scheme, sp.netloc, base_path, "", ""))
    model_quoted = quote(req.model, safe="-_.")
    if stream:
        gc_url = f"{base}/models/{model_quoted}:streamGenerateContent?alt=sse"
    else:
        gc_url = f"{base}/models/{model_quoted}:generateContent"

    gc_headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    if stream:
        gc_headers["Accept"] = "text/event-stream"
    if "x-goog-api-key" in req.headers:
        gc_headers["x-goog-api-key"] = req.headers["x-goog-api-key"]

    raw_input = req.payload.get("input", "")
    contents: list[dict[str, Any]] = []
    if isinstance(raw_input, list):
        for turn in raw_input:
            if not isinstance(turn, dict):
                continue
            raw_role = str(turn.get("role", "user")).strip().lower()
            role = "model" if raw_role in ("assistant", "model") else "user"
            txt = _extract_text_from_content(turn.get("content", ""))
            contents.append({"role": role, "parts": [{"text": txt}]})
    else:
        contents.append({"role": "user", "parts": [{"text": str(raw_input)}]})
    if not contents:
        contents = [{"role": "user", "parts": [{"text": ""}]}]

    gc_payload: dict[str, Any] = {"contents": contents}
    sys_inst = req.payload.get("system_instruction")
    if isinstance(sys_inst, str) and sys_inst.strip():
        gc_payload["systemInstruction"] = {"parts": [{"text": sys_inst}]}

    gen_cfg = req.payload.get("generation_config")
    if isinstance(gen_cfg, dict):
        mapped_gen: dict[str, Any] = {}
        if "max_output_tokens" in gen_cfg and gen_cfg["max_output_tokens"] is not None:
            mapped_gen["maxOutputTokens"] = gen_cfg["max_output_tokens"]
        if "temperature" in gen_cfg and gen_cfg["temperature"] is not None:
            mapped_gen["temperature"] = gen_cfg["temperature"]
        if "top_p" in gen_cfg and gen_cfg["top_p"] is not None:
            mapped_gen["topP"] = gen_cfg["top_p"]
        if "top_k" in gen_cfg and gen_cfg["top_k"] is not None:
            mapped_gen["topK"] = gen_cfg["top_k"]
        if mapped_gen:
            gc_payload["generationConfig"] = mapped_gen

    return PreparedRequest(
        req.provider,
        req.kind,
        req.model,
        gc_url,
        gc_headers,
        gc_payload,
        req.timeout_seconds,
        method="POST",
        secret_values=req.secret_values,
    )


def _build_openai_drop_reasoning_effort_fallback(req: PreparedRequest) -> PreparedRequest | None:
    if req.kind != "openai_compatible" or "reasoning_effort" not in req.payload:
        return None
    new_payload = dict(req.payload)
    new_payload.pop("reasoning_effort", None)
    return PreparedRequest(
        req.provider,
        req.kind,
        req.model,
        req.url,
        dict(req.headers),
        new_payload,
        req.timeout_seconds,
        method=req.method,
        secret_values=req.secret_values,
    )


def _select_fallback_request(
    req: PreparedRequest,
    exc: ProviderAdapterError,
    *,
    stream: bool = False,
) -> tuple[PreparedRequest, str] | None:
    detail_low = (exc.raw_detail or str(exc)).lower()
    if (
        req.kind == "openai_compatible"
        and exc.status_code == 400
        and "max_completion_tokens" in detail_low
    ):
        fb = _build_openai_max_completion_tokens_fallback(req)
        if fb is not None:
            return fb, "上游要求使用 max_completion_tokens 参数，已自动兼容重试通过。"
    if (
        req.kind == "openai_compatible"
        and exc.status_code == 400
        and "reasoning_effort" in req.payload
        and ("reasoning_effort" in detail_low or "reasoning effort" in detail_low)
    ):
        fb = _build_openai_drop_reasoning_effort_fallback(req)
        if fb is not None:
            return fb, "上游不支持 reasoning_effort 参数，已保留原模型并移除该参数后重试。"
    if req.kind == "gemini_interactions" and exc.status_code == 404:
        fb = _build_gemini_generate_content_fallback(req, stream=stream)
        if fb is not None:
            return fb, "当前 Gemini 接口不支持 /interactions，已自动探测标准 :generateContent 成功！"
    return None


def execute_prepared_request_with_fallback(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
) -> tuple[dict[str, Any], PreparedRequest, str]:
    """Execute a prepared request, applying one-shot OpenAI 400 or Gemini 404 compatibility fallback."""
    active = pool or DEFAULT_CONNECTION_POOL
    try:
        return execute_prepared_request(req, pool=active), req, ""
    except ProviderAdapterError as exc:
        fb = _select_fallback_request(req, exc, stream=False)
        if fb is None:
            raise
        fb_req, note = fb
        return execute_prepared_request(fb_req, pool=active), fb_req, note


class OpenedUpstreamStream:
    """Eagerly opened upstream HTTP stream with safe connection pool lifecycle."""

    def __init__(
        self,
        *,
        req: PreparedRequest,
        pool: HTTPConnectionPool,
        key: tuple[str, str, int, str, int],
        conn: http.client.HTTPConnection,
        resp: http.client.HTTPResponse,
        chunk_size: int = 4096,
    ) -> None:
        self.req = req
        self._pool = pool
        self._key = key
        self._conn = conn
        self._resp = resp
        self.status = resp.status
        self.content_type = resp.getheader("Content-Type", "") or ""
        self.chunk_size = chunk_size
        self._closed = False
        self._completed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._completed:
                _release_or_close(self._pool, self._key, self._conn, self._resp)
            else:
                self._conn.close()
        except Exception:
            try:
                self._conn.close()
            except Exception:
                pass

    def iter_chunks(self) -> Iterator[bytes]:
        read_fn = getattr(self._resp, "read1", self._resp.read)
        try:
            while True:
                chunk = read_fn(self.chunk_size)
                if not chunk:
                    break
                yield chunk
            self._completed = True
        finally:
            self.close()


def open_prepared_stream(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
    chunk_size: int = 4096,
) -> OpenedUpstreamStream:
    """Eagerly connect and validate HTTP status before streaming response chunks."""
    active = pool or DEFAULT_CONNECTION_POOL
    key, conn, resp = _send_with_retry(req, active)
    if resp.status >= 400:
        try:
            detail = _redact_detail(resp.read().decode("utf-8", errors="replace"), req.secret_values)
            status = resp.status
        finally:
            _release_or_close(active, key, conn, resp)
        code, _, hint = _classify_http_error(status, detail, kind=req.kind, url=req.url)
        raise ProviderAdapterError(
            f"provider '{req.provider}' HTTP {status}: {detail}",
            status_code=status,
            error_code=code,
            hint=hint,
            source_url=req.url,
            raw_detail=detail,
        )
    return OpenedUpstreamStream(
        req=req,
        pool=active,
        key=key,
        conn=conn,
        resp=resp,
        chunk_size=chunk_size,
    )


def open_stream_with_fallback(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
    chunk_size: int = 4096,
) -> tuple[OpenedUpstreamStream, PreparedRequest, str]:
    """Eagerly open a streaming request with one-shot OpenAI 400 / Gemini 404 compatibility fallback."""
    active = pool or DEFAULT_CONNECTION_POOL
    try:
        return open_prepared_stream(req, pool=active, chunk_size=chunk_size), req, ""
    except ProviderAdapterError as exc:
        fb = _select_fallback_request(req, exc, stream=True)
        if fb is None:
            raise
        fb_req, note = fb
        return open_prepared_stream(fb_req, pool=active, chunk_size=chunk_size), fb_req, note


def stream_prepared_request(
    req: PreparedRequest,
    *,
    pool: HTTPConnectionPool | None = None,
    chunk_size: int = 4096,
) -> Iterator[bytes]:
    opened = open_prepared_stream(req, pool=pool, chunk_size=chunk_size)
    return opened.iter_chunks()


def _format_openai_sse_chunk(
    completion_id: str,
    created: int,
    model: str,
    delta: dict[str, Any],
    finish_reason: str | None = None,
) -> bytes:
    frame = {
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason,
        }],
    }
    return f"data: {json.dumps(frame, ensure_ascii=False, separators=(',', ':'))}\n\n".encode("utf-8")


def _iter_sse_events(chunks: Iterator[bytes]) -> Iterator[tuple[str, str]]:
    """Incrementally parse text/event-stream bytes into (event_name, data_str) tuples."""
    buf = ""
    event_name = ""
    data_lines: list[str] = []
    for raw in chunks:
        buf += raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            if line == "":
                if data_lines:
                    yield event_name, "\n".join(data_lines)
                    data_lines = []
                event_name = ""
                continue
            if line.startswith(":"):
                continue
            if line.startswith("event:"):
                event_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
    if buf.strip():
        line = buf.strip()
        if line.startswith("data:"):
            data_lines.append(line[5:].lstrip(" "))
    if data_lines:
        yield event_name, "\n".join(data_lines)


def _iter_ndjson_lines(chunks: Iterator[bytes]) -> Iterator[str]:
    buf = ""
    for raw in chunks:
        buf += raw.decode("utf-8", errors="replace")
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            stripped = line.strip()
            if stripped:
                yield stripped
    if buf.strip():
        yield buf.strip()


def _map_anthropic_stop_reason(reason: str | None) -> str:
    if reason == "max_tokens":
        return "length"
    if reason == "tool_use":
        return "tool_calls"
    return "stop"


def _map_gemini_finish_reason(reason: str | None) -> str:
    low = (reason or "").strip().lower()
    if low in ("max_tokens", "length"):
        return "length"
    return "stop"


def _extract_gemini_sse_delta(obj: dict[str, Any]) -> tuple[str, str | None]:
    """Extract incremental text and optional finish_reason from Gemini Interactions or streamGenerateContent SSE."""
    finish: str | None = None
    # Gemini Interactions SSE: {"event_type": "content.delta", "delta": {"type": "text", "text": "..."}}
    delta = obj.get("delta")
    if isinstance(delta, dict):
        if isinstance(delta.get("text"), str) and delta["text"]:
            return delta["text"], None
        if isinstance(delta.get("content"), str) and delta["content"]:
            return delta["content"], None

    if obj.get("event_type") in ("interaction.complete", "response.completed"):
        finish = "stop"

    # Gemini :streamGenerateContent?alt=sse: {"candidates": [{"content": {"parts": [{"text": "..."}]}, "finishReason": "STOP"}]}
    cands = obj.get("candidates")
    if isinstance(cands, list) and cands and isinstance(cands[0], dict):
        cand = cands[0]
        parts = ((cand.get("content") or {}).get("parts")) or []
        texts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")]
        if cand.get("finishReason"):
            finish = _map_gemini_finish_reason(str(cand["finishReason"]))
        return "".join(texts), finish

    # Fallback: Interactions outputs/output in SSE event
    for key in ("outputs", "output"):
        out = obj.get(key)
        if isinstance(out, list):
            texts = [str(x.get("text", "")) for x in out if isinstance(x, dict) and x.get("text")]
            if texts:
                return "".join(texts), finish
        elif isinstance(out, dict) and out.get("text"):
            return str(out["text"]), finish

    return "", finish


def iter_openai_sse_chunks(
    stream: OpenedUpstreamStream,
    *,
    model: str,
    completion_id: str | None = None,
) -> Iterator[bytes]:
    """Translate an opened upstream stream incrementally into OpenAI chat.completion.chunk SSE frames."""
    kind = stream.req.kind
    cid = completion_id or f"chatcmpl-skydiving-{int(time.time() * 1000)}"
    created = int(time.time())
    ct_low = stream.content_type.lower()

    if kind == "openai_compatible":
        if "application/json" in ct_low and "text/event-stream" not in ct_low:
            raw = b"".join(stream.iter_chunks()).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                text = extract_reply_text("openai_compatible", data) if isinstance(data, dict) else ""
            except json.JSONDecodeError:
                text = ""
            if text:
                yield _format_openai_sse_chunk(cid, created, model, {"role": "assistant", "content": text})
            yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason="stop")
            yield b"data: [DONE]\n\n"
            return
        yield from stream.iter_chunks()
        return

    # Non-streaming JSON fallback for providers whose endpoint ignored stream=True
    if "application/json" in ct_low and "text/event-stream" not in ct_low and kind in ("anthropic", "gemini_interactions"):
        raw = b"".join(stream.iter_chunks()).decode("utf-8", errors="replace")
        text = ""
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                text = extract_reply_text(kind, data)
        except json.JSONDecodeError:
            text = ""
        if text:
            yield _format_openai_sse_chunk(cid, created, model, {"role": "assistant", "content": text})
        yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason="stop")
        yield b"data: [DONE]\n\n"
        return

    sent_role = False
    emitted_finish = False

    if kind == "anthropic":
        stop_reason = "stop"
        for ev_name, data_str in _iter_sse_events(stream.iter_chunks()):
            if not data_str or data_str == "[DONE]":
                continue
            try:
                obj = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            ev_type = str(obj.get("type") or ev_name or "")
            if ev_type == "content_block_delta":
                delta = obj.get("delta")
                if isinstance(delta, dict) and delta.get("type") == "text_delta":
                    text = str(delta.get("text") or "")
                    if text:
                        d: dict[str, Any] = {"content": text}
                        if not sent_role:
                            d["role"] = "assistant"
                            sent_role = True
                        yield _format_openai_sse_chunk(cid, created, model, d)
            elif ev_type == "message_delta":
                delta = obj.get("delta")
                if isinstance(delta, dict) and delta.get("stop_reason"):
                    stop_reason = _map_anthropic_stop_reason(str(delta["stop_reason"]))
            elif ev_type == "message_stop":
                yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason=stop_reason)
                emitted_finish = True
                break
        if not emitted_finish:
            yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason=stop_reason)
        yield b"data: [DONE]\n\n"
        return

    if kind == "ollama":
        for line in _iter_ndjson_lines(stream.iter_chunks()):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            msg = obj.get("message")
            text = ""
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                text = msg["content"]
            elif isinstance(obj.get("response"), str):
                text = obj["response"]
            if text:
                d = {"content": text}
                if not sent_role:
                    d["role"] = "assistant"
                    sent_role = True
                yield _format_openai_sse_chunk(cid, created, model, d)
            if obj.get("done") is True:
                done_reason = "length" if str(obj.get("done_reason") or "").lower() == "length" else "stop"
                yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason=done_reason)
                emitted_finish = True
                break
        if not emitted_finish:
            yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason="stop")
        yield b"data: [DONE]\n\n"
        return

    if kind == "gemini_interactions":
        finish_reason = "stop"
        for _, data_str in _iter_sse_events(stream.iter_chunks()):
            if not data_str or data_str == "[DONE]":
                continue
            try:
                obj = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            text, maybe_finish = _extract_gemini_sse_delta(obj)
            if text:
                d = {"content": text}
                if not sent_role:
                    d["role"] = "assistant"
                    sent_role = True
                yield _format_openai_sse_chunk(cid, created, model, d)
            if maybe_finish:
                finish_reason = maybe_finish
        yield _format_openai_sse_chunk(cid, created, model, {}, finish_reason=finish_reason)
        yield b"data: [DONE]\n\n"
        return

    yield from stream.iter_chunks()


def _is_voice_model(model_id: str, methods: list[str] | None = None) -> bool:
    low = (model_id or "").lower()
    if methods:
        if any("bidigeneratecontent" in m.lower() or "realtime" in m.lower() for m in methods):
            return True
    return any(tok in low for tok in _VOICE_MODEL_KEYWORDS)


def _parse_models_payload(kind: str, payload: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(mid: str, label: str = "", owned_by: str = "", methods: list[str] | None = None) -> None:
        clean = (mid or "").strip()
        if not clean or clean in seen:
            return
        seen.add(clean)
        voice = _is_voice_model(clean, methods)
        items.append({
            "id": clean,
            "label": (label or clean).strip(),
            "owned_by": owned_by.strip(),
            "category": "voice" if voice else "text",
        })

    if kind == "gemini_interactions":
        for entry in payload.get("models") or []:
            if isinstance(entry, dict):
                raw_name = str(entry.get("name", "")).strip()
                mid = raw_name[7:] if raw_name.startswith("models/") else raw_name
                methods = [str(m) for m in (entry.get("supportedGenerationMethods") or [])]
                _add(mid, str(entry.get("displayName") or mid), "google", methods)
            elif isinstance(entry, str):
                _add(entry)
    elif kind == "ollama":
        for entry in payload.get("models") or []:
            if isinstance(entry, dict):
                mid = str(entry.get("name") or entry.get("model") or "").strip()
                _add(mid, mid, "ollama")
            elif isinstance(entry, str):
                _add(entry)
        for entry in payload.get("data") or []:
            if isinstance(entry, dict):
                _add(str(entry.get("id", "")), str(entry.get("id", "")), str(entry.get("owned_by", "ollama")))
    else:
        entries = payload.get("data")
        if not isinstance(entries, list):
            entries = payload.get("models") if isinstance(payload.get("models"), list) else []
        for entry in entries:
            if isinstance(entry, dict):
                mid = str(entry.get("id") or entry.get("name") or "").strip()
                label = str(entry.get("display_name") or entry.get("displayName") or mid)
                _add(mid, label, str(entry.get("owned_by", "")))
            elif isinstance(entry, str):
                _add(entry)

    items.sort(key=lambda x: (0 if x["category"] == "voice" else 1, x["id"].lower()))
    return items


def fetch_provider_models(
    provider: ProviderConfig,
    *,
    base_url_override: str = "",
    api_key: str = "",
    timeout_seconds: int = 15,
    pool: HTTPConnectionPool | None = None,
) -> dict[str, Any]:
    """Fetch live model list from OpenAI-compatible / Gemini / Anthropic / Ollama upstream."""
    t0 = time.monotonic()
    base = normalize_base_url(base_url_override or provider.base_url, provider.kind)
    secrets = (api_key,) if api_key else ()
    headers: dict[str, str] = {"Accept": "application/json"}
    url = f"{base}/models"
    if provider.kind == "gemini_interactions":
        if api_key:
            headers["x-goog-api-key"] = api_key
        url = f"{base}/models?pageSize=200"
    elif provider.kind == "anthropic":
        headers["anthropic-version"] = "2023-06-01"
        if api_key:
            headers["x-api-key"] = api_key
    elif provider.kind == "ollama":
        url = f"{base}/api/tags"
    else:
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

    active = pool or DEFAULT_CONNECTION_POOL
    all_models: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    used_url = url
    try:
        if provider.kind == "ollama":
            try:
                req = PreparedRequest(provider.name, provider.kind, "", url, headers, {}, timeout_seconds, method="GET", secret_values=secrets)
                data = execute_prepared_request(req, pool=active)
            except ProviderAdapterError as exc:
                if exc.status_code != 404:
                    raise
                used_url = f"{base}/v1/models"
                req2 = PreparedRequest(provider.name, "openai_compatible", "", used_url, headers, {}, timeout_seconds, method="GET", secret_values=secrets)
                data = execute_prepared_request(req2, pool=active)
            parsed = _parse_models_payload(provider.kind, data)
            all_models.extend(parsed)
        elif provider.kind == "gemini_interactions":
            next_token = ""
            for _ in range(3):
                page_url = f"{url}&pageToken={quote(next_token)}" if next_token else url
                req = PreparedRequest(provider.name, provider.kind, "", page_url, headers, {}, timeout_seconds, method="GET", secret_values=secrets)
                data = execute_prepared_request(req, pool=active)
                for item in _parse_models_payload(provider.kind, data):
                    if item["id"] not in seen_ids:
                        seen_ids.add(item["id"])
                        all_models.append(item)
                next_token = str(data.get("nextPageToken") or "").strip()
                if not next_token:
                    break
        else:
            req = PreparedRequest(provider.name, provider.kind, "", url, headers, {}, timeout_seconds, method="GET", secret_values=secrets)
            data = execute_prepared_request(req, pool=active)
            all_models.extend(_parse_models_payload(provider.kind, data))
    except ProviderAdapterError:
        raise

    all_models.sort(key=lambda x: (0 if x["category"] == "voice" else 1, x["id"].lower()))
    latency_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": True,
        "provider": provider.name,
        "kind": provider.kind,
        "source_url": used_url,
        "count": len(all_models),
        "voice_count": sum(1 for m in all_models if m["category"] == "voice"),
        "latency_ms": latency_ms,
        "models": all_models,
    }


def extract_reply_text(kind: str, data: dict[str, Any]) -> str:
    """Extract complete, untruncated assistant reply text from provider response JSON."""
    if not isinstance(data, dict):
        return ""
    if kind == "openai_compatible":
        choices = data.get("choices") or []
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = msg.get("content")
            if isinstance(content, str):
                return content
            delta = choices[0].get("text")
            if isinstance(delta, str):
                return delta
    if kind == "anthropic":
        parts = data.get("content") or []
        texts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("type") == "text"]
        if texts:
            return "".join(texts)
    if kind == "gemini_interactions":
        for key in ("outputs", "output"):
            out = data.get(key)
            if isinstance(out, list):
                texts = [str(x.get("text", "")) for x in out if isinstance(x, dict) and x.get("text")]
                if texts:
                    return "".join(texts)
            elif isinstance(out, dict) and out.get("text"):
                return str(out["text"])
        cands = data.get("candidates") or []
        if cands and isinstance(cands[0], dict):
            parts = ((cands[0].get("content") or {}).get("parts")) or []
            texts = [str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")]
            if texts:
                return "".join(texts)
    if kind == "ollama":
        msg = data.get("message") or {}
        if isinstance(msg, dict) and msg.get("content"):
            return str(msg["content"])
        if data.get("response"):
            return str(data["response"])
    return ""


def extract_reply_preview(kind: str, data: dict[str, Any]) -> str:
    """Extract short human-readable reply text (max 200 chars) from provider response JSON."""
    return extract_reply_text(kind, data).strip()[:200]


def _auth_header_label(kind: str, has_key: bool) -> str:
    if not has_key:
        return "none"
    if kind == "gemini_interactions":
        return "x-goog-api-key"
    if kind == "anthropic":
        return "x-api-key"
    if kind == "ollama":
        return "none"
    return "Authorization: Bearer"


def test_model_connection(
    provider: ProviderConfig,
    slot: ModelSlotConfig,
    *,
    api_key: str = "",
    timeout_seconds: int = 20,
    pool: HTTPConnectionPool | None = None,
) -> dict[str, Any]:
    """Run a real lightweight connectivity test against the configured text model."""
    t0 = time.monotonic()
    auth_label = _auth_header_label(provider.kind, bool(api_key))
    if not slot.model.strip():
        return {
            "ok": False,
            "test_type": "text_model",
            "provider": provider.name,
            "kind": provider.kind,
            "model": slot.model,
            "auth_header": auth_label,
            "error_code": "missing_model",
            "message": "尚未选择或填写模型 ID。",
            "hint": "请先点击「拉取模型」选择具体模型，或在模型框中手动输入模型 ID。",
            "latency_ms": 0,
        }
    if provider.api_key_env and not api_key and provider.kind != "ollama":
        target_env = slot.api_key_env_override or provider.api_key_env
        return {
            "ok": False,
            "test_type": "text_model",
            "provider": provider.name,
            "kind": provider.kind,
            "model": slot.model,
            "auth_header": auth_label,
            "error_code": "missing_api_key",
            "message": f"未检测到有效密钥（{target_env} 未配置或仍是占位符）。",
            "hint": "请先在「API Key」输入框粘贴真实密钥（可先不保存直接测，或点「保存并热生效」）。",
            "latency_ms": 0,
        }

    test_slot = ModelSlotConfig(
        role=slot.role,
        provider=slot.provider,
        model=slot.model.strip(),
        thinking_level=slot.thinking_level,
        max_output_tokens=min(slot.max_output_tokens, 64),
        timeout_seconds=max(1, timeout_seconds),
        base_url_override=slot.base_url_override,
        api_key_env_override=slot.api_key_env_override,
    )
    active = pool or DEFAULT_CONNECTION_POOL
    secrets = (api_key,) if api_key else ()
    try:
        req = build_provider_request(provider, test_slot, "Reply with OK only.", api_key=api_key)
    except ProviderAdapterError as exc:
        return {
            "ok": False,
            "test_type": "text_model",
            "provider": provider.name,
            "kind": provider.kind,
            "model": test_slot.model,
            "endpoint": exc.source_url,
            "auth_header": auth_label,
            "error_code": exc.error_code,
            "message": str(exc),
            "hint": exc.hint or "请检查 Base URL 和模型配置。",
            "latency_ms": int((time.monotonic() - t0) * 1000),
        }

    used_endpoint = req.url
    note = ""
    try:
        data, used_req, note = execute_prepared_request_with_fallback(req, pool=active)
        used_endpoint = used_req.url
    except ProviderAdapterError as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        eff_endpoint = exc.source_url or used_endpoint
        code, msg, hint = (
            _classify_http_error(exc.status_code, exc.raw_detail, kind=provider.kind, url=eff_endpoint)
            if (exc.status_code and exc.status_code >= 400)
            else (exc.error_code, str(exc), exc.hint)
        )
        return {
            "ok": False,
            "test_type": "text_model",
            "provider": provider.name,
            "kind": provider.kind,
            "model": test_slot.model,
            "endpoint": eff_endpoint,
            "auth_header": auth_label,
            "status_code": exc.status_code,
            "error_code": code,
            "message": msg,
            "hint": exc.hint or hint,
            "raw_detail": _redact_detail(exc.raw_detail or str(exc), secrets),
            "latency_ms": latency_ms,
        }

    latency_ms = int((time.monotonic() - t0) * 1000)
    preview = extract_reply_preview(provider.kind, data)
    return {
        "ok": True,
        "test_type": "text_model",
        "provider": provider.name,
        "kind": provider.kind,
        "model": test_slot.model,
        "endpoint": used_endpoint,
        "auth_header": auth_label,
        "status_code": 200,
        "reply_preview": preview,
        "note": note,
        "message": f"文本模型连通成功（{latency_ms} ms）" + (f" · {note}" if note else ""),
        "latency_ms": latency_ms,
    }


def _probe_websocket_handshake(
    ws_url: str,
    headers: dict[str, str],
    *,
    timeout_seconds: float,
    secrets: tuple[str, ...],
) -> dict[str, Any]:
    """Perform a pure-stdlib RFC 6455 HTTP/1.1 Upgrade handshake probe."""
    sp = urlsplit(ws_url)
    scheme = sp.scheme.lower()
    host = sp.hostname or ""
    port = sp.port or (443 if scheme == "wss" else 80)
    path = f"{sp.path or '/'}{f'?{sp.query}' if sp.query else ''}"
    host_header = f"{host}:{port}" if (sp.port and ((scheme == "wss" and port != 443) or (scheme == "ws" and port != 80))) else host
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")

    proxy = _resolve_proxy(scheme, host)
    raw_sock: socket.socket | None = None
    sock: socket.socket | None = None
    try:
        if proxy:
            ph, pp = proxy
            raw_sock = socket.create_connection((ph, pp), timeout=timeout_seconds)
            if scheme == "wss":
                connect_req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n"
                raw_sock.sendall(connect_req.encode("ascii"))
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = raw_sock.recv(4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                status_line = bytes(buf).split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
                if " 200 " not in status_line:
                    raise OSError(f"HTTP proxy CONNECT failed: {status_line}")
        else:
            raw_sock = socket.create_connection((host, port), timeout=timeout_seconds)

        if scheme == "wss":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            raw_sock = None
        else:
            sock = raw_sock
            raw_sock = None

        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_header}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {ws_key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in headers.items():
            req_lines.append(f"{k}: {v}")
        req_lines.append("")
        req_lines.append("")
        sock.sendall("\r\n".join(req_lines).encode("iso-8859-1"))

        resp_buf = bytearray()
        while b"\r\n\r\n" not in resp_buf and len(resp_buf) < 65536:
            chunk = sock.recv(4096)
            if not chunk:
                break
            resp_buf.extend(chunk)
        head_raw, _, body_rest = bytes(resp_buf).partition(b"\r\n\r\n")
        lines = head_raw.decode("iso-8859-1", errors="replace").split("\r\n")
        first = lines[0] if lines else ""
        parts = first.split(" ", 2)
        status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        reason = parts[2] if len(parts) >= 3 else ""

        if status_code == 101:
            try:
                # Send polite masked empty Close frame (0x88, len=0, masked)
                sock.sendall(b"\x88\x80\x00\x00\x00\x00")
            except OSError:
                pass
            return {"status_code": 101, "reason": reason or "Switching Protocols", "detail": ""}

        detail_bytes = bytearray(body_rest)
        if len(detail_bytes) < 512:
            sock.settimeout(0.6)
            try:
                extra = sock.recv(512)
                if extra:
                    detail_bytes.extend(extra)
            except OSError:
                pass
        return {
            "status_code": status_code,
            "reason": reason,
            "detail": _redact_detail(bytes(detail_bytes).decode("utf-8", errors="replace"), secrets),
        }
    finally:
        for s in (sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def test_realtime_connection(
    config: SkydivingConfig,
    *,
    env: Mapping[str, str] | None = None,
    override_url: str | None = None,
    override_key: str | None = None,
    override_model: str | None = None,
    override_key_source: str | None = None,
    override_voice_mode: str | None = None,
    timeout_seconds: float = 12.0,
) -> dict[str, Any]:
    """Run a dedicated Realtime / Voice connectivity probe (distinct from text model test)."""
    t0 = time.monotonic()
    voice_mode = (override_voice_mode if override_voice_mode is not None else config.realtime.voice_mode).strip().lower()
    raw_url = (override_url if override_url is not None else config.realtime.upstream_url).strip()
    model = (override_model if override_model is not None else config.realtime.model).strip()
    key_source = (override_key_source if override_key_source is not None else config.realtime.key_source).strip().lower()

    if voice_mode == "off":
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "voice_mode": voice_mode,
            "error_code": "voice_mode_off",
            "message": "当前语音模式为「关闭（仅文本）」。",
            "hint": "请先将语音模式切换为「自动 (auto)」或「强制直连 (webrtc_upstream)」后再测试。",
            "latency_ms": 0,
        }
    if not raw_url:
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "voice_mode": voice_mode,
            "error_code": "missing_realtime_url",
            "message": "尚未配置实时语音端点 URL。",
            "hint": "请在上方选择一种语音服务预设（OpenAI Realtime / 兼容中转 / Gemini Live / 阿里云百炼），或直接粘贴自定义端点 URL。",
            "latency_ms": 0,
        }

    sp = urlsplit(raw_url)
    scheme = sp.scheme.lower()
    if scheme not in ("http", "https", "ws", "wss") or not sp.hostname:
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "endpoint": raw_url,
            "error_code": "invalid_realtime_url",
            "message": f"无效的语音端点 URL：{raw_url}",
            "hint": "语音端点必须以 https://、http://、wss:// 或 ws:// 开头。",
            "latency_ms": 0,
        }

    primary_env = slot_api_key_env(config, config.dual_model.primary)
    tmp_rt = type(config.realtime)(
        upstream_url=raw_url,
        voice_mode=voice_mode,
        api_key_env=config.realtime.api_key_env,
        model=model,
        preset=config.realtime.preset,
        transport=config.realtime.transport,
        key_source=key_source,
        host=config.realtime.host,
    )
    src_kind, src_env, env_token = tmp_rt.active_key_info(primary_key_env=primary_env, env=env)
    token = (override_key or "").strip() or env_token
    auth_desc = "输入框临时密钥" if (override_key or "").strip() else (
        f"主服务商密钥 ({src_env})" if src_kind == "primary" and src_env
        else f"独立语音密钥 ({src_env})" if src_kind == "custom" and src_env
        else "未配置密钥"
    )
    secrets = (token,) if token else ()
    is_gemini_host = "generativelanguage.googleapis.com" in (sp.hostname or "").lower()
    protocol = "WebSocket" if scheme in ("ws", "wss") else "HTTP WebRTC"

    if not token and not _is_loopback_host(sp.hostname or ""):
        missing_hint = (
            f"当前选择「复用主服务商密钥」，但主密钥 {src_env or '(未设置)'} 为空；请先在「文本模型」填密钥，或改用「独立配置语音密钥」。"
            if src_kind == "primary"
            else f"当前选择「独立配置语音密钥」，但 {src_env or 'SKYDIVING_REALTIME_API_KEY'} 尚未填写。"
        )
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "endpoint": raw_url,
            "model": model,
            "auth_source": auth_desc,
            "error_code": "missing_realtime_key",
            "message": f"未检测到有效的语音 API Key（{auth_desc}）。",
            "hint": missing_hint,
            "latency_ms": 0,
        }

    headers: dict[str, str] = {}
    if token:
        if is_gemini_host:
            headers["x-goog-api-key"] = token
        else:
            headers["Authorization"] = f"Bearer {token}"

    if scheme in ("ws", "wss"):
        try:
            ws_res = _probe_websocket_handshake(raw_url, headers, timeout_seconds=timeout_seconds, secrets=secrets)
        except (OSError, ssl.SSLError, ValueError) as exc:
            latency_ms = int((time.monotonic() - t0) * 1000)
            code, msg, hint = _classify_network_error(exc, raw_url)
            return {
                "ok": False,
                "test_type": "voice_realtime",
                "protocol": protocol,
                "endpoint": raw_url,
                "model": model,
                "auth_source": auth_desc,
                "error_code": code,
                "message": msg,
                "hint": hint,
                "raw_detail": _redact_detail(str(exc), secrets),
                "latency_ms": latency_ms,
            }
        latency_ms = int((time.monotonic() - t0) * 1000)
        st = int(ws_res["status_code"])
        detail = str(ws_res.get("detail") or "")
        if st == 101:
            return {
                "ok": True,
                "test_type": "voice_realtime",
                "protocol": protocol,
                "reachability": "connected",
                "endpoint": raw_url,
                "model": model,
                "auth_source": auth_desc,
                "status_code": 101,
                "message": f"语音 WebSocket 握手成功（HTTP 101，{latency_ms} ms）。",
                "hint": "提醒：Skydive 桌面端默认发 HTTP WebRTC (/realtime/sd)，若用于桌面端语音通话需配合 WebRTC 网关；WS 直连已验证可用。",
                "latency_ms": latency_ms,
            }
        code, msg, hint = _classify_http_error(st, detail, kind="gemini_interactions" if is_gemini_host else "openai_compatible", url=raw_url)
        if st == 404:
            hint = "该地址未响应 WebSocket Realtime 升级；很多文本中转站不支持语音 WS，请确认中转是否开放 Realtime 接口或检查路径/模型名。"
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "reachability": "unreachable" if st == 0 else "rejected",
            "endpoint": raw_url,
            "model": model,
            "auth_source": auth_desc,
            "status_code": st,
            "error_code": code,
            "message": msg if st else f"WebSocket 握手未返回有效 HTTP 状态码：{ws_res.get('reason') or 'EOF'}",
            "hint": hint,
            "raw_detail": detail,
            "latency_ms": latency_ms,
        }

    # HTTP / HTTPS WebRTC probe
    endpoint = resolve_realtime_endpoint(raw_url, "/realtime/sd")
    probe_sdp = b"v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=skydiving-probe\r\nt=0 0\r\n"
    http_headers = {**headers, "Content-Type": "application/sdp", "Accept": "application/sdp, application/json"}
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    proxy = _resolve_proxy(parts.scheme.lower(), host)
    target = endpoint if (proxy and parts.scheme.lower() == "http") else f"{parts.path or '/'}{f'?{parts.query}' if parts.query else ''}"
    conn: http.client.HTTPConnection | None = None
    try:
        if proxy:
            ph, pp = proxy
            if parts.scheme.lower() == "https":
                conn = http.client.HTTPSConnection(ph, pp, timeout=timeout_seconds)
                conn.set_tunnel(host, port)
            else:
                conn = http.client.HTTPConnection(ph, pp, timeout=timeout_seconds)
        else:
            conn = (http.client.HTTPSConnection if parts.scheme.lower() == "https" else http.client.HTTPConnection)(host, port, timeout=timeout_seconds)
        conn.request("POST", target, body=probe_sdp, headers={**http_headers, "Content-Length": str(len(probe_sdp))})
        resp = conn.getresponse()
        status = int(resp.status)
        allow = resp.getheader("Allow", "")
        raw_body = resp.read(2048).decode("utf-8", errors="replace")
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        code, msg, hint = _classify_network_error(exc, endpoint)
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "endpoint": endpoint,
            "model": model,
            "auth_source": auth_desc,
            "error_code": code,
            "message": msg,
            "hint": hint,
            "raw_detail": _redact_detail(str(exc), secrets),
            "latency_ms": latency_ms,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    latency_ms = int((time.monotonic() - t0) * 1000)
    detail = _redact_detail(raw_body, secrets)
    if 200 <= status < 300:
        return {
            "ok": True,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "reachability": "connected",
            "endpoint": endpoint,
            "model": model,
            "auth_source": auth_desc,
            "status_code": status,
            "message": f"语音 WebRTC 端点连通成功（HTTP {status}，{latency_ms} ms）。",
            "hint": "配置有效，保存后 Skydive 的 /realtime/sd 与 /v1/connect 信令将自动转发至此端点。",
            "raw_detail": detail,
            "latency_ms": latency_ms,
        }

    low = detail.lower()
    if status == 400 and any(tok in low for tok in ("sdp", "offer", "webrtc", "media", "session", "ice", "dtls")):
        return {
            "ok": True,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "reachability": "reachable_auth_ok",
            "endpoint": endpoint,
            "model": model,
            "auth_source": auth_desc,
            "status_code": 400,
            "message": f"端点可达且鉴权已通过（{latency_ms} ms）。",
            "hint": "探测包不含真实麦克风音轨 SDP，因此上游返回了 HTTP 400（预期内）。实际发起语音通话时会发送真实 SDP 完成连接。",
            "raw_detail": detail,
            "latency_ms": latency_ms,
        }

    if status == 405:
        hint = f"该 URL 不接受 POST 请求（Allow: {allow or '未知'}）；它可能是 WebSocket 接口（请改用 wss://）或路径填错。"
        return {
            "ok": False,
            "test_type": "voice_realtime",
            "protocol": protocol,
            "reachability": "method_mismatch",
            "endpoint": endpoint,
            "model": model,
            "auth_source": auth_desc,
            "status_code": 405,
            "error_code": "method_not_allowed",
            "message": "请求方法不被允许（HTTP 405）。",
            "hint": hint,
            "raw_detail": detail,
            "latency_ms": latency_ms,
        }

    code, msg, hint = _classify_http_error(status, detail, kind="openai_compatible", url=endpoint)
    if status == 404:
        hint = "语音端点不存在（HTTP 404）。请确认业务空间 ID / 域名是否正确，或中转站是否真的提供 WebRTC / Realtime 接口（只支持 /v1/chat/completions 的文本中转无法用于实时语音）。"
    return {
        "ok": False,
        "test_type": "voice_realtime",
        "protocol": protocol,
        "reachability": "rejected",
        "endpoint": endpoint,
        "model": model,
        "auth_source": auth_desc,
        "status_code": status,
        "error_code": code,
        "message": msg,
        "hint": hint,
        "raw_detail": detail,
        "latency_ms": latency_ms,
    }
