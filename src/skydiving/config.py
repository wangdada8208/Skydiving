"""Typed, provider-agnostic configuration loading and validation for Skydiving."""

from __future__ import annotations

import os
import ast
try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.9 / 3.10 fallback (macOS system python3)
    tomllib = None  # type: ignore[assignment]
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ALL_THINKING_LEVELS: tuple[str, ...] = ("minimal", "low", "medium", "high", "xhigh")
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

_PROVIDER_SPECS: tuple[tuple[str, str, str, str, str, bool], ...] = (
    ("custom", "openai_compatible", "https://api.example.com/v1", "SKYDIVING_API_KEY", DEFAULT_PRIMARY_MODEL, False),
    ("openai", "openai_compatible", "https://api.openai.com/v1", "OPENAI_API_KEY", "", False),
    ("gemini", "gemini_interactions", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY", "", True),
    ("deepseek", "openai_compatible", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", "", False),
    ("qwen", "openai_compatible", "https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY", "", False),
    ("kimi", "openai_compatible", "https://api.moonshot.cn/v1", "MOONSHOT_API_KEY", "", False),
    ("ollama", "ollama", "http://127.0.0.1:11434", "", "", False),
)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


def _valid_http_url(url: str) -> bool:
    p = urlparse(url)
    return p.scheme in ("http", "https") and bool(p.netloc)


@dataclass(slots=True)
class ProviderConfig:
    name: str
    kind: str
    base_url: str
    api_key_env: str = ""
    default_model: str = ""
    supports_thought_signatures: bool = False

    def resolve_api_key(self, env: dict[str, str] | None = None) -> str:
        return (os.environ if env is None else env).get(self.api_key_env, "").strip() if self.api_key_env else ""

    def has_api_key(self, env: dict[str, str] | None = None) -> bool:
        return True if not self.api_key_env else bool(self.resolve_api_key(env))


@dataclass(slots=True)
class ModelSlotConfig:
    role: str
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
    primary: ModelSlotConfig = field(default_factory=lambda: ModelSlotConfig("primary", model=DEFAULT_PRIMARY_MODEL))
    secondary: ModelSlotConfig = field(
        default_factory=lambda: ModelSlotConfig("secondary", model=DEFAULT_SECONDARY_MODEL, timeout_seconds=120)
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


REALTIME_VOICE_MODEL_PRESETS = (
    "qwen3.8-omni-flash-realtime",
    "qwen3.5-omni-plus-realtime",
    "qwen-omni-turbo-realtime",
)


def build_realtime_url(
    preset: str,
    host_or_workspace: str,
    model: str,
    custom_url: str = "",
) -> str:
    """Build a WebRTC realtime upstream URL from preset + workspace/host + model."""
    from urllib.parse import quote

    p = (preset or "custom").strip().lower()
    if p == "custom":
        return (custom_url or "").strip()
    region = {"bailian_cn": "cn-beijing", "bailian_intl": "ap-southeast-1"}.get(p)
    if not region:
        return (custom_url or "").strip()
    raw = (host_or_workspace or "").strip()
    for prefix in ("https://", "http://", "wss://", "ws://"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):]
    raw = raw.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".")
    if not raw:
        return ""
    host = raw if ".maas.aliyuncs.com" in raw.lower() else f"{raw}.{region}.maas.aliyuncs.com"
    m = (model or "").strip()
    if m:
        return f"https://{host}/api/v1/webrtc/realtime?model={quote(m, safe='-_.')}"
    return f"https://{host}/api/v1/webrtc/realtime"


def parse_realtime_url(upstream_url: str) -> dict[str, str]:
    """Reverse-parse an existing Bailian WebRTC realtime URL into preset/host/model."""
    from urllib.parse import parse_qs, urlsplit

    raw = (upstream_url or "").strip()
    if not raw:
        return {"preset": "custom", "host": "", "model": ""}
    sp = urlsplit(raw)
    host = (sp.hostname or "").strip().lower()
    qs = parse_qs(sp.query)
    model = (qs.get("model", [""])[0] or "").strip()
    if sp.path.rstrip("/") == "/api/v1/webrtc/realtime":
        if host.endswith(".cn-beijing.maas.aliyuncs.com"):
            return {"preset": "bailian_cn", "host": host, "model": model}
        if host.endswith(".ap-southeast-1.maas.aliyuncs.com"):
            return {"preset": "bailian_intl", "host": host, "model": model}
    return {"preset": "custom", "host": "", "model": model}


@dataclass(slots=True)
class RealtimeConfig:
    upstream_url: str = ""
    voice_mode: str = "auto"  # off | auto | webrtc_upstream
    api_key_env: str = "SKYDIVING_REALTIME_API_KEY"
    model: str = ""

    def resolve_api_key(self, primary_key_env: str = "", env: Mapping[str, str] | None = None) -> str:
        source = os.environ if env is None else env
        if self.api_key_env:
            val = source.get(self.api_key_env, "").strip()
            if val:
                return val
        if primary_key_env:
            return source.get(primary_key_env, "").strip()
        return ""

    def has_api_key(self, primary_key_env: str = "", env: Mapping[str, str] | None = None) -> bool:
        return bool(self.resolve_api_key(primary_key_env=primary_key_env, env=env))


def default_providers() -> dict[str, ProviderConfig]:
    return {n: ProviderConfig(n, k, u, e, m, s) for n, k, u, e, m, s in _PROVIDER_SPECS}


@dataclass(slots=True)
class SkydivingConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    dual_model: DualModelConfig = field(default_factory=DualModelConfig)
    routing: RoutingConfig = field(default_factory=RoutingConfig)
    trace: TraceConfig = field(default_factory=TraceConfig)
    realtime: RealtimeConfig = field(default_factory=RealtimeConfig)
    providers: dict[str, ProviderConfig] = field(default_factory=default_providers)

    def validate(self) -> list[str]:
        warnings: list[str] = []
        for name, val in (("port", self.server.port), ("split_tls_port", self.server.split_tls_port), ("socks5_port", self.server.socks5_port)):
            if not (1 <= val <= 65535):
                raise ConfigError(f"server.{name} out of range: {val}")
        if not self.server.target_hosts:
            raise ConfigError("server.target_hosts must contain at least one hostname")
        if not self.providers:
            raise ConfigError("providers registry cannot be empty")
        for pname, pcfg in self.providers.items():
            if pcfg.kind not in ("gemini_interactions", "openai_compatible", "ollama"):
                raise ConfigError(f"provider '{pname}' has unsupported kind '{pcfg.kind}'")
            if not _valid_http_url(pcfg.base_url):
                raise ConfigError(f"provider '{pname}' has invalid base_url: {pcfg.base_url}")
        if not (0.0 <= self.dual_model.escalate_on_low_confidence <= 1.0):
            raise ConfigError("dual_model.escalate_on_low_confidence must be between 0.0 and 1.0")
        if self.dual_model.max_secondary_retries < 0:
            raise ConfigError("dual_model.max_secondary_retries must be >= 0")
        slots = (self.dual_model.primary, self.dual_model.secondary) if self.dual_model.enabled else (self.dual_model.primary,)
        for slot in slots:
            self._validate_slot(slot, warnings)
        if self.trace.max_sessions < 1:
            raise ConfigError("trace.max_sessions must be >= 1")
        return warnings

    def _validate_slot(self, slot: ModelSlotConfig, warnings: list[str]) -> None:
        if slot.provider not in self.providers:
            raise ConfigError(f"dual_model.{slot.role}.provider '{slot.provider}' is not registered in providers")
        if not slot.model.strip():
            raise ConfigError(f"dual_model.{slot.role}.model must not be empty")
        if not (1 <= slot.max_output_tokens <= UNIFIED_1M_CONTEXT_TOKENS):
            raise ConfigError(f"dual_model.{slot.role}.max_output_tokens out of range: {slot.max_output_tokens}")
        if slot.timeout_seconds < 1:
            raise ConfigError(f"dual_model.{slot.role}.timeout_seconds must be >= 1")
        if slot.base_url_override and not _valid_http_url(slot.base_url_override):
            raise ConfigError(f"dual_model.{slot.role}.base_url_override is invalid: {slot.base_url_override}")
        key = slot.model.strip().lower()
        allowed = MODEL_THINKING_RULES.get(key)
        if slot.thinking_level is not None:
            lvl = slot.thinking_level.strip().lower()
            if lvl not in ALL_THINKING_LEVELS:
                raise ConfigError(f"dual_model.{slot.role}.thinking_level '{slot.thinking_level}' must be one of {ALL_THINKING_LEVELS}")
            if allowed and lvl not in allowed:
                raise ConfigError(f"model '{slot.model}' (role={slot.role}) does not support thinking_level='{lvl}'; supported levels: {allowed}")
            slot.thinking_level = lvl
        elif allowed:
            warnings.append(f"dual_model.{slot.role}.thinking_level unset; API server default will apply for {slot.model}")

    def to_public_dict(self) -> dict[str, Any]:
        slot_d = lambda s: {
            "role": s.role, "provider": s.provider, "model": s.model, "thinking_level": s.thinking_level,
            "max_output_tokens": s.max_output_tokens, "timeout_seconds": s.timeout_seconds,
            "base_url_override": s.base_url_override, "api_key_env_override": s.api_key_env_override,
        }
        return {
            "server": {**self.server.__dict__, "target_hosts": list(self.server.target_hosts)} if hasattr(self.server, "__dict__") else {
                "host": self.server.host, "port": self.server.port, "split_tls_port": self.server.split_tls_port,
                "socks5_port": self.server.socks5_port, "intercept_process": self.server.intercept_process,
                "target_hosts": list(self.server.target_hosts), "request_timeout_seconds": self.server.request_timeout_seconds,
                "json_logs": self.server.json_logs,
            },
            "dual_model": {
                "enabled": self.dual_model.enabled, "escalate_on_error": self.dual_model.escalate_on_error,
                "escalate_on_low_confidence": self.dual_model.escalate_on_low_confidence,
                "max_secondary_retries": self.dual_model.max_secondary_retries,
                "primary": slot_d(self.dual_model.primary), "secondary": slot_d(self.dual_model.secondary),
            },
            "routing": {
                "state_dir": self.routing.state_dir, "hosts_file": self.routing.hosts_file,
                "pf_anchor": self.routing.pf_anchor, "pf_anchor_file": self.routing.pf_anchor_file,
                "ca_cert_path": self.routing.ca_cert_path, "dry_run_default": self.routing.dry_run_default,
            },
            "trace": {
                "enabled": self.trace.enabled, "dir": self.trace.dir,
                "max_sessions": self.trace.max_sessions, "redact_secrets": self.trace.redact_secrets,
            },
            "realtime": {
                "upstream_url": self.realtime.upstream_url,
                "voice_mode": self.realtime.voice_mode,
                "api_key_env": self.realtime.api_key_env,
                "model": self.realtime.model,
            },
            "providers": {
                n: {
                    "kind": p.kind, "base_url": p.base_url, "api_key_env": p.api_key_env,
                    "api_key_configured": p.has_api_key(), "default_model": p.default_model,
                    "supports_thought_signatures": p.supports_thought_signatures,
                }
                for n, p in self.providers.items()
            },
        }


def read_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE .env file without mutating os.environ."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        key = k.strip()
        if not key:
            continue
        out[key] = v.strip().strip('"').strip("'")
    return out


def resolve_env_candidates(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Path]:
    """Return ordered .env candidate paths matching Settings save locations."""
    from .platform_ops import default_config_dir

    source_env = os.environ if env is None else env
    candidates: list[Path] = []
    explicit = source_env.get("SKYDIVING_ENV_FILE", "").strip()
    if explicit:
        candidates.append(Path(explicit).expanduser())
    if config_path is not None:
        cp = Path(config_path).expanduser()
        candidates.append(cp.parent / ".env")
        if cp.parent.name == "config":
            candidates.append(cp.parent.parent / ".env")
    cfg_dir = Path(default_config_dir(platform_name, source_env)).expanduser()
    candidates.append(cfg_dir / ".env")
    candidates.append(Path.cwd() / ".env")

    seen: set[str] = set()
    uniq: list[Path] = []
    for p in candidates:
        key = str(p)
        if key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def load_effective_env(
    config_path: str | Path | None = None,
    *,
    base_env: Mapping[str, str] | None = None,
    platform_name: str | None = None,
) -> tuple[dict[str, str], list[str]]:
    """Merge base env with canonical .env files; explicit env vars always win."""
    merged = dict(os.environ if base_env is None else base_env)
    loaded_files: list[str] = []
    for cand in resolve_env_candidates(config_path, platform_name=platform_name, env=merged):
        if not cand.is_file():
            continue
        parsed = read_env_file(cand)
        if parsed:
            loaded_files.append(str(cand))
            for k, v in parsed.items():
                if k not in merged or not merged[k].strip():
                    merged[k] = v
    return merged, loaded_files


def resolve_user_data_root(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return writable user data root for relative runtime dirs (never '/')."""
    from .platform_ops import default_config_dir

    if config_path is not None:
        cp = Path(config_path).expanduser()
        return cp.parent.parent if cp.parent.name == "config" else cp.parent
    source_env = os.environ if env is None else env
    return Path(default_config_dir(platform_name, source_env)).expanduser()


def resolve_runtime_dir(
    raw_path: str,
    *,
    config_path: str | Path | None = None,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve a possibly-relative runtime directory to an absolute writable path."""
    if not raw_path:
        return raw_path
    p = Path(raw_path).expanduser()
    if p.is_absolute():
        return str(p)
    root = resolve_user_data_root(config_path, platform_name=platform_name, env=env)
    return str((root / p).resolve(strict=False))


def load_config(path: str | Path | None = None, env: dict[str, str] | None = None) -> SkydivingConfig:
    """Load optional TOML config and apply SKYDIVING_* environment overrides."""
    cfg = SkydivingConfig()
    cfg_path: Path | None = None
    if path is not None:
        cfg_path = Path(path).expanduser()
        if not cfg_path.is_file():
            raise ConfigError(f"config file not found: {cfg_path}")
        if tomllib is not None:
            with cfg_path.open("rb") as fh:
                _apply_toml(cfg, tomllib.load(fh))
        else:
            _apply_toml(cfg, _parse_toml_fallback(cfg_path.read_text(encoding="utf-8")))
    if env is None:
        effective_env, _ = load_effective_env(cfg_path, base_env=os.environ)
    else:
        effective_env = env
    _apply_env(cfg, effective_env)
    cfg.routing.state_dir = resolve_runtime_dir(cfg.routing.state_dir, config_path=cfg_path, env=effective_env)
    cfg.trace.dir = resolve_runtime_dir(cfg.trace.dir, config_path=cfg_path, env=effective_env)
    if cfg.routing.pf_anchor_file:
        cfg.routing.pf_anchor_file = resolve_runtime_dir(cfg.routing.pf_anchor_file, config_path=cfg_path, env=effective_env)
    cfg.validate()
    return cfg


def _copy_fields(obj: Any, raw: dict[str, Any], casts: dict[str, Any]) -> None:
    for key, caster in casts.items():
        if key in raw:
            setattr(obj, key, caster(raw[key]))


def _apply_toml(cfg: SkydivingConfig, raw: dict[str, Any]) -> None:
    if srv := raw.get("server"):
        _copy_fields(cfg.server, srv, {
            "host": str, "port": int, "split_tls_port": int, "socks5_port": int,
            "intercept_process": str, "request_timeout_seconds": int, "json_logs": bool,
        })
        if "target_hosts" in srv:
            cfg.server.target_hosts = tuple(str(h).strip() for h in srv["target_hosts"] if str(h).strip())
    if dm := raw.get("dual_model"):
        _copy_fields(cfg.dual_model, dm, {
            "enabled": bool, "escalate_on_error": bool,
            "escalate_on_low_confidence": float, "max_secondary_retries": int,
        })
        for role in ("primary", "secondary"):
            if sraw := dm.get(role):
                slot = getattr(cfg.dual_model, role)
                _copy_fields(slot, sraw, {
                    "provider": str, "model": str, "max_output_tokens": int,
                    "timeout_seconds": int, "base_url_override": str, "api_key_env_override": str,
                })
                if "thinking_level" in sraw:
                    tl = sraw["thinking_level"]
                    slot.thinking_level = None if tl is None or not str(tl).strip() else str(tl).strip().lower()
    if rt := raw.get("routing"):
        _copy_fields(cfg.routing, rt, {
            "state_dir": str, "hosts_file": str, "pf_anchor": str,
            "pf_anchor_file": str, "ca_cert_path": str, "dry_run_default": bool,
        })
    if tr := raw.get("trace"):
        _copy_fields(cfg.trace, tr, {"enabled": bool, "dir": str, "max_sessions": int, "redact_secrets": bool})
    if rt := raw.get("realtime"):
        _copy_fields(cfg.realtime, rt, {"upstream_url": str, "voice_mode": str, "api_key_env": str, "model": str})
    for name, praw in (raw.get("providers") or {}).items():
        ex = cfg.providers.get(name)
        cfg.providers[name] = ProviderConfig(
            name=name,
            kind=str(praw.get("kind", ex.kind if ex else "openai_compatible")),
            base_url=str(praw.get("base_url", ex.base_url if ex else "")),
            api_key_env=str(praw.get("api_key_env", ex.api_key_env if ex else "")),
            default_model=str(praw.get("default_model", ex.default_model if ex else "")),
            supports_thought_signatures=bool(praw.get("supports_thought_signatures", ex.supports_thought_signatures if ex else False)),
        )


def _apply_env(cfg: SkydivingConfig, env: dict[str, str]) -> None:
    if v := env.get("SKYDIVING_REALTIME_URL"):
        cfg.realtime.upstream_url = v.strip()
    if v := env.get("SKYDIVING_VOICE_MODE"):
        cfg.realtime.voice_mode = v.strip()
    if v := env.get("SKYDIVING_REALTIME_MODEL"):
        cfg.realtime.model = v.strip()
    mapping: tuple[tuple[str, Any, str, Any], ...] = (
        ("SKYDIVING_HOST", cfg.server, "host", str.strip),
        ("SKYDIVING_PORT", cfg.server, "port", int),
        ("SKYDIVING_SPLIT_TLS_PORT", cfg.server, "split_tls_port", int),
        ("SKYDIVING_SOCKS5_PORT", cfg.server, "socks5_port", int),
        ("SKYDIVING_TRACE_DIR", cfg.trace, "dir", str.strip),
        ("SKYDIVING_STATE_DIR", cfg.routing, "state_dir", str.strip),
        ("SKYDIVING_PRIMARY_PROVIDER", cfg.dual_model.primary, "provider", str.strip),
        ("SKYDIVING_PRIMARY_MODEL", cfg.dual_model.primary, "model", str.strip),
        ("SKYDIVING_PRIMARY_THINKING_LEVEL", cfg.dual_model.primary, "thinking_level", lambda v: v.strip().lower()),
        ("SKYDIVING_SECONDARY_PROVIDER", cfg.dual_model.secondary, "provider", str.strip),
        ("SKYDIVING_SECONDARY_MODEL", cfg.dual_model.secondary, "model", str.strip),
        ("SKYDIVING_SECONDARY_THINKING_LEVEL", cfg.dual_model.secondary, "thinking_level", lambda v: v.strip().lower()),
    )
    for var, obj, attr, fn in mapping:
        if v := env.get(var):
            setattr(obj, attr, fn(v))


def _strip_toml_comment(line: str) -> str:
    """Strip '#' comment outside single/double quoted strings."""
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_quote == '"' and ch == "\\":
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _parse_toml_value(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return ast.literal_eval(val)
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        items: list[Any] = []
        buf: list[str] = []
        in_quote: str | None = None
        escaped = False
        for ch in inner:
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if in_quote == '"' and ch == "\\":
                buf.append(ch)
                escaped = True
                continue
            if ch in ('"', "'"):
                if in_quote is None:
                    in_quote = ch
                elif in_quote == ch:
                    in_quote = None
                buf.append(ch)
                continue
            if ch == "," and in_quote is None:
                token = "".join(buf).strip()
                if token:
                    items.append(_parse_toml_value(token))
                buf = []
                continue
            buf.append(ch)
        token = "".join(buf).strip()
        if token:
            items.append(_parse_toml_value(token))
        return items
    clean_num = val.replace("_", "")
    try:
        return int(clean_num)
    except ValueError:
        pass
    try:
        return float(clean_num)
    except ValueError:
        pass
    raise ValueError(f"unsupported TOML value: {val!r}")


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Pure-stdlib TOML subset parser for Python 3.9/3.10 compatibility."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = _strip_toml_comment(lines[i]).strip()
        i += 1
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1].strip()
            current = root
            for part in sec.split("."):
                key = part.strip().strip('"').strip("'")
                nxt = current.get(key)
                if not isinstance(nxt, dict):
                    nxt = {}
                    current[key] = nxt
                current = nxt
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().strip('"').strip("'")
        val = v.strip()
        # Handle multiline arrays [...]
        if val.startswith("[") and "]" not in val:
            parts = [val]
            while i < len(lines):
                nxt_line = _strip_toml_comment(lines[i]).strip()
                i += 1
                if nxt_line:
                    parts.append(nxt_line)
                if "]" in nxt_line:
                    break
            val = " ".join(parts)
        current[key] = _parse_toml_value(val)
    return root
