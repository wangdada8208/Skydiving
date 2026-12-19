"""Global secret redaction utilities for logs, traces, and diagnostics.

Improves on SkyBridge's single-pass `find("Bearer ")` redactor by scrubbing
all occurrences across strings and nested JSON-like structures.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

REDACTED = "[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # All Authorization: Bearer / Basic tokens
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/=]{6,}"), r"\1" + REDACTED),
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1" + REDACTED),
    # Google AI / Cloud API keys
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}"), REDACTED),
    # OpenAI / DeepSeek / DashScope / Moonshot style sk- keys
    (re.compile(r"\bsk-[A-Za-z0-9\-_]{10,}"), REDACTED),
    # GitHub classic & fine-grained PATs
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    # Slack tokens
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), REDACTED),
    # Inline key=value secret assignments
    (
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?token|secret|password|authorization)"
            r"\s*[:=]\s*['\"]?)([^'\"\s,;}{]{6,})"
        ),
        r"\1" + REDACTED,
    ),
)

_SENSITIVE_KEY_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "access_token",
        "refresh_token",
        "token",
        "secret",
        "password",
        "x-api-key",
        "x-goog-api-key",
        "client_secret",
    }
)


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub all known credential patterns and explicit secret strings from text."""
    out = text
    for secret in extra_secrets:
        cleaned = (secret or "").strip()
        if len(cleaned) >= 4 and cleaned in out:
            out = out.replace(cleaned, REDACTED)
    for pattern, replacement in _PATTERNS:
        out = pattern.sub(replacement, out)
    return out


def redact_object(value: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive keys and token strings inside dicts/lists."""
    secrets = tuple(s for s in extra_secrets if s and len(s.strip()) >= 4)
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, dict):
        result: dict[Any, Any] = {}
        for k, v in value.items():
            key_lower = str(k).strip().lower()
            if key_lower in _SENSITIVE_KEY_NAMES and v not in (None, ""):
                result[k] = REDACTED
            else:
                result[k] = redact_object(v, secrets)
        return result
    if isinstance(value, list):
        return [redact_object(item, secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_object(item, secrets) for item in value)
    return value
