"""Global secret redaction with pre-compiled fast-path (stdlib only)."""

from __future__ import annotations

import re
from typing import Any, Iterable

REDACTED = "[REDACTED]"
_BOUND = r"(?<![A-Za-z0-9])"

_FAST_MARKER_RE = re.compile(
    r"(?i)(?:bearer\s|basic\s|aiza|sk-|gh[pousr]_|github_pat_|xox[abprs]-|"
    r"api[_-]?key|access[_-]?token|secret|password|authorization)"
)
_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/=]{6,}"), r"\1" + REDACTED),
    (re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1" + REDACTED),
    (re.compile(_BOUND + r"AIza[0-9A-Za-z\-_]{20,}"), REDACTED),
    (re.compile(_BOUND + r"sk-[A-Za-z0-9\-_]{10,}"), REDACTED),
    (re.compile(_BOUND + r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"), REDACTED),
    (re.compile(_BOUND + r"github_pat_[A-Za-z0-9_]{20,}"), REDACTED),
    (re.compile(_BOUND + r"xox[abprs]-[A-Za-z0-9\-]{10,}"), REDACTED),
    (
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?token|secret|password|authorization)"
            r"\s*[:=]\s*['\"]?)([^'\"\s,;}{]{6,})"
        ),
        r"\1" + REDACTED,
    ),
)
_SENSITIVE_KEYS = frozenset({
    "api_key", "apikey", "authorization", "access_token", "refresh_token",
    "token", "secret", "password", "x-api-key", "x-goog-api-key", "client_secret",
})


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub all known credential patterns and explicit secrets from text."""
    out = text
    for secret in extra_secrets:
        cleaned = (secret or "").strip()
        if len(cleaned) >= 4 and cleaned in out:
            out = out.replace(cleaned, REDACTED)
    if _FAST_MARKER_RE.search(out) is None:
        return out
    for pattern, repl in _PATTERNS:
        out = pattern.sub(repl, out)
    return out


def _redact_inner(value: Any, secrets: tuple[str, ...]) -> Any:
    if isinstance(value, str):
        return redact_text(value, secrets)
    if isinstance(value, dict):
        return {
            k: (REDACTED if (str(k).strip().lower() in _SENSITIVE_KEYS and v not in (None, "")) else _redact_inner(v, secrets))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact_inner(x, secrets) for x in value]
    if isinstance(value, tuple):
        return tuple(_redact_inner(x, secrets) for x in value)
    return value


def redact_object(value: Any, extra_secrets: Iterable[str] = ()) -> Any:
    """Recursively redact sensitive keys and token strings inside dicts/lists."""
    secrets = tuple(s for s in extra_secrets if s and len(s.strip()) >= 4) if extra_secrets else ()
    return _redact_inner(value, secrets)
