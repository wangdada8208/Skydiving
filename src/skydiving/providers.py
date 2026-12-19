"""Pluggable multi-provider request builders & adapters.

Supports Gemini Interactions API (`gemini-4-neon`, `gemini-helium`),
OpenAI-compatible Chat Completions (OpenAI, DeepSeek, Qwen/DashScope, Kimi/Moonshot),
and local Ollama endpoints.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import MODEL_THINKING_RULES, ModelSlotConfig, ProviderConfig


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
        # Gemini 4 Neon / Helium ignore or reject temperature/top_p/top_k and cached_content.
        # Intentionally omit sampling overrides for Gemini 4 family models.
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

        headers = {"Content-Type": "application/json"}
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
        if slot.thinking_level:
            payload["reasoning_effort"] = slot.thinking_level
        if temperature is not None:
            payload["temperature"] = temperature
        if top_p is not None:
            payload["top_p"] = top_p
        if tools:
            payload["tools"] = tools

        headers = {"Content-Type": "application/json"}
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
            "stream": False,
        }
        return PreparedRequest(
            provider=provider.name,
            kind=provider.kind,
            model=slot.model,
            url=f"{base_url}/api/chat",
            headers={"Content-Type": "application/json"},
            payload=payload,
            timeout_seconds=slot.timeout_seconds,
        )

    raise ProviderAdapterError(f"unsupported provider kind: {provider.kind}")


def execute_prepared_request(req: PreparedRequest) -> dict[str, Any]:
    """Execute a prepared JSON HTTP request using Python stdlib urllib."""
    body = json.dumps(req.payload).encode("utf-8")
    http_req = urllib.request.Request(req.url, data=body, headers=req.headers, method="POST")
    try:
        with urllib.request.urlopen(http_req, timeout=req.timeout_seconds) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:500]
        raise ProviderAdapterError(
            f"provider '{req.provider}' HTTP {exc.code}: {detail}"
        ) from exc
    except urllib.error.URLError as exc:
        raise ProviderAdapterError(f"provider '{req.provider}' network error: {exc.reason}") from exc
