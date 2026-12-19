"""Typed, provider-agnostic configuration loading and validation for Skydiving.

Skydiving leaves the official unmodified Skydive.app shell intact and lets users
plug in any custom backend model/provider via TOML config or SKYDIVING_* env vars.
Dual-model routing (primary + optional secondary) is disabled by default and can
be enabled explicitly in configuration.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ALL_THINKING_LEVELS: tuple[str, ...] = ("minimal", "low", "medium", "high", "xhigh")

# Optional compatibility rules applied ONLY when a user explicitly configures
# a matching Gemini model ID.
MODEL_THINKING_RULES: dict[str, tuple[str, ...]] = {
    "gemini-4-neon": ("low", "medium", "high", "xhigh"),
    "gemini-4-neon-cyber-permissive": ("low", "medium", "high", "xhigh"),
    "gemini-4-hydrogen": ("low", "medium", "high", "xhigh"),
    "gemini-4-carbon": ("low", "medium", "high"),
    "gemini-4-argon": ("low", "medium", "high"),
    "gemini-helium": ("minimal", "low", "medium", "high", "xhigh"),
}

DEFAULT_PROVIDER = "custom"
DEFAULT_PRIMARY_MODEL = "your-primary-model"
DEFAULT_SECONDARY_MODEL = "your-secondary-model"
DEFAULT_THINKING_LEVEL: str | None = None

UNIFIED_1M_CONTEXT_TOKENS = 1_048_576
DEFAULT_MAX_OUTPUT_TOKENS = 16_384


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


@dataclass(slots=True)
class ProviderConfig:
    name: str
    kind: str  # "openai_compatible" | "gemini_interactions" | "ollama"
    base_url: str
    api_key_env: str = ""
    default_model: str = ""
    supports_thought_signatures: bool = False

    def resolve_api_key(self, env: dict[str, str] | None = None) -> str:
        if not self.api_key_env:
            return ""
        source = os.environ if env is None else env
        return source.get(self.api_key_env, "").strip()

    def has_api_key(self, env: dict[str, str] | None = None) -> bool:
        if not self.api_key_env:
            return True  # e.g. local Ollama requires no API key
        return bool(self.resolve_api_key(env))


@dataclass(slots=True)
class ModelSlotConfig:
    role: str  # "primary" | "secondary"
    provider: str = DEFAULT_PROVIDER
    model: str = DEFAULT_PRIMARY_MODEL
    thinking_level: str | None = DEFAULT_THINKING_LEVEL
    max_output_tokens: int = DEFAULT_MAX_OUTPUT_TOKENS
    timeout_seconds: int = 300
    base_url_override: str = ""
    api_key_env_override: str = ""


@dataclass(slots=True)
class DualModelConfig:
    enabled: bool = False
    escalate_on_error: bool = True
    escalate_on_low_confidence: float = 0.65
    max_secondary_retries: int = 1
    primary: ModelSlotConfig = field(
        default_factory=lambda: ModelSlotConfig(
            role="primary",
            provider=DEFAULT_PROVIDER,
            model=DEFAULT_PRIMARY_MODEL,
            thinking_level=DEFAULT_THINKING_LEVEL,
            max_output_tokens=DEFAULT_MAX_OUTPUT_TOKENS,
            timeout_seconds=300,
        )
    )
    secondary: ModelSlotConfig = field(
        default_factory=lambda: ModelSlotConfig(
            role="secondary",
            provider=DEFAULT_PROVIDER,
            model=DEFAULT_SECONDARY_MODEL,
            thinking_level=DEFAULT_THINKING_LEVEL,
            max_output_tokens=DEFAULT_MAX_OUTPUT_TOKENS,
            timeout_seconds=120,
        )
    )


@dataclass(slots=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    split_tls_port: int = 8443
    socks5_port: int = 1086
    intercept_process: str = "Skydive"
    target_hosts: tuple[str, ...] = ("chatgpt.com",)
    request_timeout_seconds: int = 120
    json_logs: bool = False


@dataclass(slots=True)
class RoutingConfig:
    state_dir: str = "./state"
    hosts_file: str = "/etc/hosts"
    pf_anchor: str = "com.skydiving.local"
    pf_anchor_file: str = "/etc/pf.anchors/com.skydiving.local"
    ca_cert_path: str = "~/.local/share/skydiving-certs/skydiving-ca.pem"
    dry_run_default: bool = True


@dataclass(slots=True)
class TraceConfig:
    enabled: bool = True
    dir: str = "./logs/traces"
    max_sessions: int = 50
    redact_secrets: bool = True


def default_providers() -> dict[str, ProviderConfig]:
    return {
        "custom": ProviderConfig(
            name="custom",
            kind="openai_compatible",
            base_url="https://api.example.com/v1",
            api_key_env="SKYDIVING_API_KEY",
            default_model=DEFAULT_PRIMARY_MODEL,
        ),
        "openai": ProviderConfig(
            name="openai",
            kind="openai_compatible",
            base_url="https://api.openai.com/v1",
            api_key_env="OPENAI_API_KEY",
            default_model="",
        ),
        "gemini": ProviderConfig(
            name="gemini",
            kind="gemini_interactions",
            base_url="https://generativelanguage.googleapis.com/v1beta",
            api_key_env="GEMINI_API_KEY",
            default_model="",
            supports_thought_signatures=True,
        ),
        "deepseek": ProviderConfig(
            name="deepseek",
            kind="openai_compatible",
            base_url="https://api.deepseek.com/v1",
            api_key_env="DEEPSEEK_API_KEY",
            default_model="",
        ),
        "qwen": ProviderConfig(
            name="qwen",
            kind="openai_compatible",
            base_url="https://dashscope.aliyuncs.com/compatible-mode/v1",
            api_key_env="DASHSCOPE_API_KEY",
            default_model="",
        ),
        "kimi": ProviderConfig(
            name="kimi",
            kind="openai_compatible",
            base_url="https://api.moonshot.cn/v1",
            api_key_env="MOONSHOT_API_KEY",
            default_model="",
        ),
        "ollama": ProviderConfig(
            name="ollama",
            kind="ollama",
            base_url="http://127.0.0.1:11434",
            api_key_env="",
            default_model="",
        ),
    }


@dataclass(slots=True)
class SkydivingConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    dual_model: DualModelConfig = field(default_factory=DualModelConfig)
    routing: RoutingConfig = field(default_factory=RoutingConfig)
    trace: TraceConfig = field(default_factory=TraceConfig)
    providers: dict[str, ProviderConfig] = field(default_factory=default_providers)

    def validate(self) -> list[str]:
        """Validate all settings; raise ConfigError on hard failures, return warnings."""
        warnings: list[str] = []

        if not (1 <= self.server.port <= 65535):
            raise ConfigError(f"server.port out of range: {self.server.port}")
        if not (1 <= self.server.split_tls_port <= 65535):
            raise ConfigError(f"server.split_tls_port out of range: {self.server.split_tls_port}")
        if not (1 <= self.server.socks5_port <= 65535):
            raise ConfigError(f"server.socks5_port out of range: {self.server.socks5_port}")
        if not self.server.target_hosts:
            raise ConfigError("server.target_hosts must contain at least one hostname")

        if not self.providers:
            raise ConfigError("providers registry cannot be empty")
        for pname, pcfg in self.providers.items():
            if pcfg.kind not in ("gemini_interactions", "openai_compatible", "ollama"):
                raise ConfigError(f"provider {pname} has unsupported kind {pcfg.kind}")
            parsed = urlparse(pcfg.base_url)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ConfigError(f"provider {pname} has invalid base_url: {pcfg.base_url}")

        if not (0.0 <= self.dual_model.escalate_on_low_confidence <= 1.0):
            raise ConfigError(
                "dual_model.escalate_on_low_confidence must be between 0.0 and 1.0"
            )
        if self.dual_model.max_secondary_retries < 0:
            raise ConfigError("dual_model.max_secondary_retries must be >= 0")

        slots = (
            (self.dual_model.primary, self.dual_model.secondary)
            if self.dual_model.enabled
            else (self.dual_model.primary,)
        )
        for slot in slots:
            self._validate_slot(slot, warnings)

        if self.trace.max_sessions < 1:
            raise ConfigError("trace.max_sessions must be >= 1")

        return warnings

    def _validate_slot(self, slot: ModelSlotConfig, warnings: list[str]) -> None:
        if slot.provider not in self.providers:
            raise ConfigError(
                f"dual_model.{slot.role}.provider {slot.provider} is not registered in providers"
            )
        if not slot.model.strip():
            raise ConfigError(f"dual_model.{slot.role}.model must not be empty")
        if not (1 <= slot.max_output_tokens <= UNIFIED_1M_CONTEXT_TOKENS):
            raise ConfigError(
                f"dual_model.{slot.role}.max_output_tokens must be between 1 and {UNIFIED_1M_CONTEXT_TOKENS}"
            )
        if slot.timeout_seconds < 1:
            raise ConfigError(f"dual_model.{slot.role}.timeout_seconds must be >= 1")
        if slot.base_url_override:
            parsed = urlparse(slot.base_url_override)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ConfigError(
                    f"dual_model.{slot.role}.base_url_override is invalid: {slot.base_url_override}"
                )

        if slot.thinking_level is not None:
            level = slot.thinking_level.strip().lower()
            if level not in ALL_THINKING_LEVELS:
                raise ConfigError(
                    f"dual_model.{slot.role}.thinking_level {slot.thinking_level} must be one of {ALL_THINKING_LEVELS}"
                )
            allowed = MODEL_THINKING_RULES.get(slot.model)
            if allowed and level not in allowed:
                raise ConfigError(
                    f"model {slot.model} (role={slot.role}) does not support thinking_level={level}; "
                    f"supported levels: {allowed}"
                )
            if slot.thinking_level != level:
                slot.thinking_level = level
        elif slot.model in MODEL_THINKING_RULES:
            warnings.append(
                f"dual_model.{slot.role}.thinking_level unset; API server default will apply for {slot.model}"
            )

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize configuration with zero secrets exposed."""
        return {
            "server": {
                "host": self.server.host,
                "port": self.server.port,
                "split_tls_port": self.server.split_tls_port,
                "socks5_port": self.server.socks5_port,
                "intercept_process": self.server.intercept_process,
                "target_hosts": list(self.server.target_hosts),
                "request_timeout_seconds": self.server.request_timeout_seconds,
                "json_logs": self.server.json_logs,
            },
            "dual_model": {
                "enabled": self.dual_model.enabled,
                "escalate_on_error": self.dual_model.escalate_on_error,
                "escalate_on_low_confidence": self.dual_model.escalate_on_low_confidence,
                "max_secondary_retries": self.dual_model.max_secondary_retries,
                "primary": _slot_dict(self.dual_model.primary),
                "secondary": _slot_dict(self.dual_model.secondary),
            },
            "routing": {
                "state_dir": self.routing.state_dir,
                "hosts_file": self.routing.hosts_file,
                "pf_anchor": self.routing.pf_anchor,
                "pf_anchor_file": self.routing.pf_anchor_file,
                "ca_cert_path": self.routing.ca_cert_path,
                "dry_run_default": self.routing.dry_run_default,
            },
            "trace": {
                "enabled": self.trace.enabled,
                "dir": self.trace.dir,
                "max_sessions": self.trace.max_sessions,
                "redact_secrets": self.trace.redact_secrets,
            },
            "providers": {
                name: {
                    "kind": p.kind,
                    "base_url": p.base_url,
                    "api_key_env": p.api_key_env,
                    "api_key_configured": p.has_api_key(),
                    "default_model": p.default_model,
                    "supports_thought_signatures": p.supports_thought_signatures,
                }
                for name, p in self.providers.items()
            },
        }


def _slot_dict(slot: ModelSlotConfig) -> dict[str, Any]:
    return {
        "role": slot.role,
        "provider": slot.provider,
        "model": slot.model,
        "thinking_level": slot.thinking_level,
        "max_output_tokens": slot.max_output_tokens,
        "timeout_seconds": slot.timeout_seconds,
        "base_url_override": slot.base_url_override,
        "api_key_env_override": slot.api_key_env_override,
    }


def load_config(path: str | Path | None = None, env: dict[str, str] | None = None) -> SkydivingConfig:
    """Load configuration from optional TOML file and apply SKYDIVING_* env overrides."""
    cfg = SkydivingConfig()
    if path is not None:
        cfg_path = Path(path).expanduser()
        if not cfg_path.is_file():
            raise ConfigError(f"config file not found: {cfg_path}")
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
        _apply_toml(cfg, raw)

    source_env = os.environ if env is None else env
    _apply_env_overrides(cfg, source_env)
    cfg.validate()
    return cfg


def _apply_toml(cfg: SkydivingConfig, raw: dict[str, Any]) -> None:
    if srv := raw.get("server"):
        cfg.server.host = str(srv.get("host", cfg.server.host))
        cfg.server.port = int(srv.get("port", cfg.server.port))
        cfg.server.split_tls_port = int(srv.get("split_tls_port", cfg.server.split_tls_port))
        cfg.server.socks5_port = int(srv.get("socks5_port", cfg.server.socks5_port))
        cfg.server.intercept_process = str(srv.get("intercept_process", cfg.server.intercept_process))
        if "target_hosts" in srv:
            cfg.server.target_hosts = tuple(str(h).strip() for h in srv["target_hosts"] if str(h).strip())
        cfg.server.request_timeout_seconds = int(
            srv.get("request_timeout_seconds", cfg.server.request_timeout_seconds)
        )
        cfg.server.json_logs = bool(srv.get("json_logs", cfg.server.json_logs))

    if dm := raw.get("dual_model"):
        cfg.dual_model.enabled = bool(dm.get("enabled", cfg.dual_model.enabled))
        cfg.dual_model.escalate_on_error = bool(
            dm.get("escalate_on_error", cfg.dual_model.escalate_on_error)
        )
        cfg.dual_model.escalate_on_low_confidence = float(
            dm.get("escalate_on_low_confidence", cfg.dual_model.escalate_on_low_confidence)
        )
        cfg.dual_model.max_secondary_retries = int(
            dm.get("max_secondary_retries", cfg.dual_model.max_secondary_retries)
        )
        for role_name in ("primary", "secondary"):
            if slot_raw := dm.get(role_name):
                slot = getattr(cfg.dual_model, role_name)
                slot.provider = str(slot_raw.get("provider", slot.provider))
                slot.model = str(slot_raw.get("model", slot.model))
                if "thinking_level" in slot_raw:
                    tl = slot_raw["thinking_level"]
                    slot.thinking_level = None if tl is None or str(tl).strip() == "" else str(tl).strip().lower()
                slot.max_output_tokens = int(slot_raw.get("max_output_tokens", slot.max_output_tokens))
                slot.timeout_seconds = int(slot_raw.get("timeout_seconds", slot.timeout_seconds))
                slot.base_url_override = str(slot_raw.get("base_url_override", slot.base_url_override))
                slot.api_key_env_override = str(
                    slot_raw.get("api_key_env_override", slot.api_key_env_override)
                )

    if rt := raw.get("routing"):
        cfg.routing.state_dir = str(rt.get("state_dir", cfg.routing.state_dir))
        cfg.routing.hosts_file = str(rt.get("hosts_file", cfg.routing.hosts_file))
        cfg.routing.pf_anchor = str(rt.get("pf_anchor", cfg.routing.pf_anchor))
        cfg.routing.pf_anchor_file = str(rt.get("pf_anchor_file", cfg.routing.pf_anchor_file))
        cfg.routing.ca_cert_path = str(rt.get("ca_cert_path", cfg.routing.ca_cert_path))
        cfg.routing.dry_run_default = bool(rt.get("dry_run_default", cfg.routing.dry_run_default))

    if tr := raw.get("trace"):
        cfg.trace.enabled = bool(tr.get("enabled", cfg.trace.enabled))
        cfg.trace.dir = str(tr.get("dir", cfg.trace.dir))
        cfg.trace.max_sessions = int(tr.get("max_sessions", cfg.trace.max_sessions))
        cfg.trace.redact_secrets = bool(tr.get("redact_secrets", cfg.trace.redact_secrets))

    if provs := raw.get("providers"):
        for name, praw in provs.items():
            existing = cfg.providers.get(name)
            cfg.providers[name] = ProviderConfig(
                name=name,
                kind=str(praw.get("kind", existing.kind if existing else "openai_compatible")),
                base_url=str(praw.get("base_url", existing.base_url if existing else "")),
                api_key_env=str(praw.get("api_key_env", existing.api_key_env if existing else "")),
                default_model=str(praw.get("default_model", existing.default_model if existing else "")),
                supports_thought_signatures=bool(
                    praw.get(
                        "supports_thought_signatures",
                        existing.supports_thought_signatures if existing else False,
                    )
                ),
            )


def _apply_env_overrides(cfg: SkydivingConfig, env: dict[str, str]) -> None:
    if v := env.get("SKYDIVING_HOST"):
        cfg.server.host = v.strip()
    if v := env.get("SKYDIVING_PORT"):
        cfg.server.port = int(v)
    if v := env.get("SKYDIVING_SPLIT_TLS_PORT"):
        cfg.server.split_tls_port = int(v)
    if v := env.get("SKYDIVING_SOCKS5_PORT"):
        cfg.server.socks5_port = int(v)
    if v := env.get("SKYDIVING_TRACE_DIR"):
        cfg.trace.dir = v.strip()
    if v := env.get("SKYDIVING_STATE_DIR"):
        cfg.routing.state_dir = v.strip()
    if v := env.get("SKYDIVING_PRIMARY_PROVIDER"):
        cfg.dual_model.primary.provider = v.strip()
    if v := env.get("SKYDIVING_PRIMARY_MODEL"):
        cfg.dual_model.primary.model = v.strip()
    if v := env.get("SKYDIVING_PRIMARY_THINKING_LEVEL"):
        cfg.dual_model.primary.thinking_level = v.strip().lower()
    if v := env.get("SKYDIVING_SECONDARY_PROVIDER"):
        cfg.dual_model.secondary.provider = v.strip()
    if v := env.get("SKYDIVING_SECONDARY_MODEL"):
        cfg.dual_model.secondary.model = v.strip()
    if v := env.get("SKYDIVING_SECONDARY_THINKING_LEVEL"):
        cfg.dual_model.secondary.thinking_level = v.strip().lower()
