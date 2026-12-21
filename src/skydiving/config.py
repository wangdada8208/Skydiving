"""Typed, provider-agnostic configuration loading and validation for Skydiving."""

from __future__ import annotations

import ast
import os
import re
try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.9 / 3.10 fallback (macOS system python3)
    tomllib = None  # type: ignore[assignment]
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, parse_qs, urlparse, urlsplit

ALL_THINKING_LEVELS: tuple[str, ...] = ("none", "minimal", "low", "medium", "high", "xhigh")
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
    ("openai", "openai_compatible", "https://api.openai.com/v1", "OPENAI_API_KEY", "gpt-5.4", False),
    ("anthropic", "anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY", "claude-sonnet-4-5", False),
    ("gemini", "gemini_interactions", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY", "gemini-2.5-pro", True),
    ("deepseek", "openai_compatible", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY", "deepseek-chat", False),
    ("qwen", "openai_compatible", "https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY", "qwen-plus", False),
    ("kimi", "openai_compatible", "https://api.moonshot.cn/v1", "MOONSHOT_API_KEY", "kimi-k2-0711-preview", False),
    ("ollama", "ollama", "http://127.0.0.1:11434", "", "qwen2.5:7b", False),
)

PROVIDER_MODEL_SUGGESTIONS: dict[str, tuple[str, ...]] = {
    "openai": ("gpt-5.4", "gpt-5.4-mini", "gpt-5-nano"),
    "anthropic": ("claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"),
    "gemini": ("gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.5-flash-lite"),
    "deepseek": ("deepseek-chat", "deepseek-reasoner"),
    "qwen": ("qwen-plus", "qwen-max", "qwen-turbo"),
    "kimi": ("kimi-k2-0711-preview", "moonshot-v1-8k", "moonshot-v1-32k"),
    "ollama": ("qwen2.5:7b", "llama3.2", "deepseek-r1:8b"),
    "custom": (),
}

SUPPORTED_PROVIDER_KINDS: tuple[str, ...] = ("gemini_interactions", "openai_compatible", "anthropic", "ollama")
SUPPORTED_VOICE_MODES: tuple[str, ...] = ("off", "auto", "webrtc_upstream")
SUPPORTED_REALTIME_TRANSPORTS: tuple[str, ...] = ("auto", "webrtc", "websocket", "http")
SUPPORTED_REALTIME_KEY_SOURCES: tuple[str, ...] = ("auto", "primary", "custom")
SUPPORTED_REALTIME_DIALECTS: tuple[str, ...] = ("auto", "openai_webrtc", "bailian_webrtc", "passthrough")

_PLACEHOLDER_SECRET_RE = re.compile(
    r"^(?:your_[a-z0-9_]+_here|your-[a-z0-9-]+|<[^>]+>|(?:sk-)?replace[-_]?me|changeme|sk-changeme[a-z0-9_-]*|(?:sk-)?placeholder[a-z0-9_-]*|sk-your-[a-z0-9_-]*|sk-x{4,})$",
    re.IGNORECASE,
)
_PLACEHOLDER_MODEL_RE = re.compile(
    r"^(?:your[-_](?:primary|secondary)?[-_]?model(?:[-_]id)?|<[^>]+>|replace[-_]?me|placeholder|changeme)$",
    re.IGNORECASE,
)
_PLACEHOLDER_HOSTS = frozenset({"api.example.com", "example.com", "example.org", "example.net"})
_MASKED_SECRET_RE = re.compile(r"(?:\*{3,}|•{3,}|\.{3,}\*{2,}|^\[REDACTED\]$)", re.IGNORECASE)


class ConfigError(ValueError):
    """Raised when configuration loading or validation fails."""


def is_placeholder_secret(value: str) -> bool:
    """Return True if value looks like an unfilled .env.example placeholder."""
    val = (value or "").strip()
    if not val:
        return True
    return _PLACEHOLDER_SECRET_RE.match(val) is not None


def is_placeholder_url(value: str) -> bool:
    """Return True if URL is empty or points to an example/placeholder host."""
    val = clean_url_input(value)
    if not val:
        return True
    host = (urlparse(val).hostname or "").strip().lower()
    if not host:
        return True
    if host in _PLACEHOLDER_HOSTS:
        return True
    if "replace-me" in host or "replace_me" in host or host.startswith("your-"):
        return True
    return False


def is_placeholder_model(value: str) -> bool:
    """Return True if model ID is empty or an unfilled template placeholder."""
    val = clean_model_input(value)
    if not val:
        return True
    return _PLACEHOLDER_MODEL_RE.match(val) is not None


def is_masked_secret(value: str) -> bool:
    """Return True if value is empty, masked (e.g. ****1234 / sk-...****), or redacted."""
    val = (value or "").strip()
    if not val:
        return True
    if _MASKED_SECRET_RE.search(val) is not None:
        return True
    return is_placeholder_secret(val)


def clean_secret_input(value: str) -> str:
    """Strip whitespace, matching outer quotes, and accidental leading 'Bearer '."""
    val = (value or "").strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
        val = val[1:-1].strip()
    if val.lower().startswith("bearer ") and " " not in val[7:].strip():
        val = val[7:].strip()
    return val


_URL_SCHEME_RE = re.compile(r"^(?:https?|wss?)://", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"^\[([^\]]*)\]\(([^)\s]+)\)?$")
_TRAILING_MD_CORRUPTION_RE = re.compile(
    r"(?:\]\(|%5[dD]%28)(?:https?|wss?)(?::|%3[aA])(?://|%2[fF]%2[fF]).*$"
)


def clean_url_input(value: str) -> str:
    """Sanitize pasted URLs: unwrap quotes/angle-brackets, Markdown links [label](url), and trailing ](url) corruption."""
    val = (value or "").strip()
    if not val:
        return ""
    for _ in range(4):
        prev = val
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'", "`"):
            val = val[1:-1].strip()
        if len(val) >= 2 and val[0] == "<" and val[-1] == ">":
            val = val[1:-1].strip()
        m = _MD_LINK_RE.match(val)
        if m:
            label, href = m.group(1).strip(), m.group(2).strip()
            if _URL_SCHEME_RE.match(href):
                val = href
            elif _URL_SCHEME_RE.match(label):
                val = label
            else:
                val = href or label
        else:
            cleaned = _TRAILING_MD_CORRUPTION_RE.sub("", val).strip()
            if cleaned != val:
                val = cleaned
            if val.startswith("[") and _URL_SCHEME_RE.match(val[1:]):
                val = val[1:].rstrip("]").strip()
        if val == prev:
            break
    return val


def clean_model_input(value: str) -> str:
    """Sanitize pasted model IDs: strip quotes, Markdown links [model](url), and trailing ](url) corruption."""
    val = (value or "").strip()
    if not val:
        return ""
    for _ in range(4):
        prev = val
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'", "`"):
            val = val[1:-1].strip()
        m = _MD_LINK_RE.match(val)
        if m:
            label, href = m.group(1).strip(), m.group(2).strip()
            val = label if label and not _URL_SCHEME_RE.match(label) else (href or label)
        else:
            val = _TRAILING_MD_CORRUPTION_RE.sub("", val).strip()
        if val == prev:
            break
    return val


def _valid_http_url(url: str) -> bool:
    p = urlparse(url)
    return p.scheme in ("http", "https") and bool(p.netloc)


def _valid_realtime_url(url: str) -> bool:
    p = urlparse(url)
    return p.scheme in ("http", "https", "ws", "wss") and bool(p.netloc)


@dataclass(slots=True)
class ProviderConfig:
    name: str
    kind: str
    base_url: str
    api_key_env: str = ""
    default_model: str = ""
    supports_thought_signatures: bool = False

    def resolve_api_key(self, env: Mapping[str, str] | None = None, *, override_env: str = "") -> str:
        key_env = (override_env or self.api_key_env).strip()
        if not key_env:
            return ""
        raw = (os.environ if env is None else env).get(key_env, "").strip()
        if not raw or is_placeholder_secret(raw):
            return ""
        return raw

    def has_api_key(self, env: Mapping[str, str] | None = None, *, override_env: str = "") -> bool:
        key_env = (override_env or self.api_key_env).strip()
        return True if not key_env else bool(self.resolve_api_key(env, override_env=override_env))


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
    per_process_passthrough: bool = True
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

REALTIME_PRESET_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "skybridge_agent",
        "label": "Skydive / SkyBridge Agent Server",
        "subtitle": "连接本地或自建语音代理（推荐 Skydive.app）",
        "default_transport": "webrtc",
        "transports": ["webrtc", "http"],
        "host_label": "Agent Server 地址（默认本机 8765）",
        "host_placeholder": "http://127.0.0.1:8765",
        "default_host": "http://127.0.0.1:8765",
        "models": ["omni-deepseek-cascade", "skydive-agent"],
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "",
        "skydive_compat": "直接连接本地或远端兼容语音服务，无需额外安装桥接组件。",
        "tech_detail": "采用 passthrough 方言完整透传 Skydive BootstrapOfferEnvelope JSON，原生支持 skydive-events 预协商 DataChannel (id=0) + session.created + H.264/Opus。",
        "steps": [
            "启动本地或远端语音代理服务（默认地址 http://127.0.0.1:8765）。",
            "保持默认地址或填写你的服务地址。",
            "点击「保存语音设置」与「测试语音连接」确认连接正常。",
        ],
    },
    {
        "id": "openai_realtime",
        "label": "OpenAI Realtime",
        "subtitle": "官方实时语音服务",
        "default_transport": "webrtc",
        "transports": ["webrtc", "websocket"],
        "host_label": "API Host（默认官方）",
        "host_placeholder": "api.openai.com",
        "default_host": "api.openai.com",
        "models": ["gpt-realtime", "gpt-4o-realtime-preview", "gpt-4o-mini-realtime-preview"],
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "https://api.openai.com/v1",
        "skydive_compat": "开启内置语音桥接后，可直接连接 Skydive 桌面端进行实时语音对话。",
        "tech_detail": "启用内置 Skydive WebRTC 桥接（aiortc）后，Skydiving 会自动将 Skydive 的 skydive-events（预协商 DataChannel id=0 + session.created + H.264/Opus）与 OpenAI Realtime oai-events 双向转换。",
        "steps": [
            "选择传输方式（推荐使用默认实时语音传输）。",
            "密钥可复用主服务商 OpenAI Key，或单独填写语音密钥。",
            "如需与 Skydive 桌面端联调，请先启用内置语音桥接，再保存并测试连接。",
        ],
    },
    {
        "id": "openai_compat",
        "label": "OpenAI 兼容中转",
        "subtitle": "支持实时语音的中转网关",
        "default_transport": "webrtc",
        "transports": ["webrtc", "websocket"],
        "host_label": "中转站地址（Base URL）",
        "host_placeholder": "https://relay.example.com/v1",
        "default_host": "",
        "models": ["gpt-realtime", "gpt-4o-realtime-preview", "qwen3.8-omni-flash-realtime"],
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "",
        "skydive_compat": "填写中转站地址后会自动补全实时语音路径；启用内置语音桥接即可对接 Skydive。",
        "tech_detail": "自动补全 /v1/realtime?model=...，启用内置 WebRTC 桥接（aiortc）后自动完成 skydive-events <-> oai-events 双向转换。",
        "steps": [
            "填写中转站地址（例如 https://你的中转域名/v1）。",
            "若与主文本模型同一服务商，可直接选择「复用主服务商密钥」。",
            "点击「拉取语音模型」或选择模型，再测试语音连接。",
        ],
    },
    {
        "id": "gemini_live",
        "label": "Gemini Live",
        "subtitle": "Google 实时双工语音服务",
        "default_transport": "websocket",
        "transports": ["websocket"],
        "host_label": "API Host（默认官方）",
        "host_placeholder": "generativelanguage.googleapis.com",
        "default_host": "generativelanguage.googleapis.com",
        "models": ["gemini-live-1", "gemini-2.5-flash-native-audio-preview-09-2025", "gemini-2.0-flash-live-001"],
        "models_fetch_kind": "gemini_interactions",
        "models_fetch_base": "https://generativelanguage.googleapis.com/v1beta",
        "skydive_compat": "使用安全请求头鉴权（密钥不会出现在网址中），启用内置语音桥接后可接入 Skydive。",
        "tech_detail": "Gemini Live 使用 WebSocket 协议（x-goog-api-key 鉴权），启用内置桥接（aiortc + websockets）后可将 Gemini Live 自动桥接为 Skydive WebRTC。",
        "steps": [
            "保持默认官方地址（或填写你的 Gemini 代理域名）。",
            "主服务商为 Gemini 时可直接复用密钥，否则填写独立语音密钥。",
            "启用内置语音桥接后，保存并测试语音连接即可使用。",
        ],
    },
    {
        "id": "bailian_cn",
        "label": "阿里云百炼 · 北京",
        "subtitle": "通义千问实时语音（中国北京）",
        "default_transport": "webrtc",
        "transports": ["webrtc"],
        "host_label": "业务空间 ID 或域名",
        "host_placeholder": "llm-xxx 或 llm-xxx.cn-beijing.maas.aliyuncs.com",
        "default_host": "",
        "models": list(REALTIME_VOICE_MODEL_PRESETS),
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "skydive_compat": "填写百炼北京业务空间 ID 即可自动生成接入地址，启用内置语音桥接后开箱即用。",
        "tech_detail": "启用内置 Skydive WebRTC 桥接（aiortc）后，Skydiving 自动在本地终结 Skydive.app（id=0 + session.created + H.264/Opus），并与阿里云百炼 Qwen Omni WebRTC（音频 + txt 数据通道）双向桥接。",
        "steps": [
            "在阿里云百炼控制台（北京地域）复制业务空间 ID（形如 llm-xxx）或完整域名。",
            "选择或输入 Qwen Omni Realtime 模型，并填写百炼 API Key。",
            "启用内置语音桥接后保存设置，启动 Skydiving 即可使用语音功能。",
        ],
    },
    {
        "id": "bailian_intl",
        "label": "阿里云百炼 · 新加坡",
        "subtitle": "通义千问实时语音（新加坡）",
        "default_transport": "webrtc",
        "transports": ["webrtc"],
        "host_label": "业务空间 ID 或域名",
        "host_placeholder": "llm-xxx 或 llm-xxx.ap-southeast-1.maas.aliyuncs.com",
        "default_host": "",
        "models": list(REALTIME_VOICE_MODEL_PRESETS),
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "skydive_compat": "填写百炼国际站业务空间 ID 即可自动生成接入地址，启用内置语音桥接后开箱即用。",
        "tech_detail": "启用内置 Skydive WebRTC 桥接（aiortc）后，Skydiving 自动在本地终结 Skydive.app（id=0 + session.created + H.264/Opus），并与阿里云百炼新加坡 Qwen Omni WebRTC 双向桥接。",
        "steps": [
            "在阿里云百炼国际站（新加坡地域）复制业务空间 ID（形如 llm-xxx）或完整域名。",
            "选择或输入 Qwen Omni Realtime 模型，填写国际站 API Key。",
            "启用内置语音桥接后保存设置，启动 Skydiving 即可使用语音功能。",
        ],
    },
    {
        "id": "custom",
        "label": "自定义端点",
        "subtitle": "手动填写任意实时语音服务地址",
        "default_transport": "auto",
        "transports": ["auto", "webrtc", "websocket", "http"],
        "host_label": "",
        "host_placeholder": "",
        "default_host": "",
        "models": ["gpt-realtime", "qwen3.8-omni-flash-realtime"],
        "models_fetch_kind": "openai_compatible",
        "models_fetch_base": "",
        "skydive_compat": "支持任意 https://、http://、wss://、ws:// 语音服务地址。",
        "tech_detail": "若填写根域名，转发时会自动补 /realtime/sd；已有完整路径与 ?model=... 参数会原样保留。",
        "steps": [
            "在下方「实时语音端点 URL」中粘贴完整的 https:// 或 wss:// 地址。",
            "按需选择或手填语音模型 ID。",
            "选择复用主密钥或填入独立语音密钥，点击「测试语音连接」。",
        ],
    },
)


def _strip_host_only(raw: str) -> str:
    val = clean_url_input(raw)
    for prefix in ("https://", "http://", "wss://", "ws://"):
        if val.lower().startswith(prefix):
            val = val[len(prefix):]
    return val.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".")


def build_realtime_url(
    preset: str,
    host_or_workspace: str,
    model: str,
    custom_url: str = "",
    transport: str = "",
) -> str:
    """Build a Realtime upstream URL from preset + host/workspace/base_url + model."""
    p = (preset or "custom").strip().lower()
    tr = (transport or "").strip().lower()
    m = clean_model_input(model)
    if p == "custom":
        return clean_url_input(custom_url)

    if p == "skybridge_agent":
        raw = clean_url_input(host_or_workspace).rstrip("/") or "http://127.0.0.1:8765"
        if "://" not in raw:
            raw = "http://" + raw
        return raw

    region = {"bailian_cn": "cn-beijing", "bailian_intl": "ap-southeast-1"}.get(p)
    if region:
        raw = _strip_host_only(host_or_workspace)
        if not raw:
            return ""
        host = raw if ".maas.aliyuncs.com" in raw.lower() else f"{raw}.{region}.maas.aliyuncs.com"
        if m:
            return f"https://{host}/api/v1/webrtc/realtime?model={quote(m, safe='-_.')}"
        return f"https://{host}/api/v1/webrtc/realtime"

    if p == "openai_realtime":
        host = _strip_host_only(host_or_workspace) or "api.openai.com"
        scheme = "wss" if tr == "websocket" else "https"
        if m:
            return f"{scheme}://{host}/v1/realtime?model={quote(m, safe='-_.')}"
        return f"{scheme}://{host}/v1/realtime"

    if p == "gemini_live":
        host = _strip_host_only(host_or_workspace) or "generativelanguage.googleapis.com"
        return f"wss://{host}/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"

    if p == "openai_compat":
        raw = clean_url_input(host_or_workspace).rstrip("/")
        if not raw:
            return ""
        if "://" not in raw:
            raw = ("wss://" if tr == "websocket" else "https://") + raw
        sp = urlsplit(raw)
        if not sp.netloc:
            return ""
        orig_scheme = sp.scheme.lower()
        if tr == "websocket":
            scheme = "ws" if orig_scheme in ("http", "ws") else "wss"
        elif tr in ("webrtc", "http"):
            scheme = "http" if orig_scheme in ("http", "ws") else "https"
        else:
            scheme = orig_scheme
        path = sp.path.rstrip("/")
        for suffix in ("/chat/completions", "/completions", "/responses", "/models", "/realtime/sd", "/realtime"):
            if path.lower().endswith(suffix):
                path = path[:-len(suffix)].rstrip("/")
                break
        if not path:
            path = "/v1"
        base_url = f"{scheme}://{sp.netloc}{path}/realtime"
        if m:
            return f"{base_url}?model={quote(m, safe='-_.')}"
        return base_url

    return clean_url_input(custom_url)


def parse_realtime_url(upstream_url: str) -> dict[str, str]:
    """Reverse-parse a Realtime upstream URL into preset/host/model (3-key contract)."""
    raw = clean_url_input(upstream_url)
    if not raw:
        return {"preset": "custom", "host": "", "model": ""}
    sp = urlsplit(raw)
    host = (sp.hostname or "").strip().lower()
    netloc = sp.netloc.strip() if sp.port else host
    path = sp.path.rstrip("/")
    qs = parse_qs(sp.query)
    model = clean_model_input(qs.get("model", [""])[0] or "")
    if path == "/api/v1/webrtc/realtime":
        if host.endswith(".cn-beijing.maas.aliyuncs.com"):
            return {"preset": "bailian_cn", "host": host, "model": model}
        if host.endswith(".ap-southeast-1.maas.aliyuncs.com"):
            return {"preset": "bailian_intl", "host": host, "model": model}
    if host == "api.openai.com" and path in ("/v1/realtime", "/v1/realtime/calls"):
        return {"preset": "openai_realtime", "host": host, "model": model}
    if "generativelanguage.googleapis.com" in host and "BidiGenerateContent" in path:
        return {"preset": "gemini_live", "host": host, "model": model}
    if path.endswith("/v1/realtime") and netloc:
        prefix_path = path[:-len("/realtime")]
        return {"preset": "openai_compat", "host": f"{sp.scheme}://{netloc}{prefix_path}", "model": model}
    if path.endswith("/v1/realtime/calls") and netloc:
        prefix_path = path[:-len("/realtime/calls")]
        return {"preset": "openai_compat", "host": f"{sp.scheme}://{netloc}{prefix_path}", "model": model}
    return {"preset": "custom", "host": "", "model": model}


def resolve_realtime_dialect(
    upstream_url: str,
    *,
    preset: str = "",
    dialect: str = "",
) -> str:
    """Resolve realtime signaling dialect: 'openai_webrtc', 'bailian_webrtc', or 'passthrough'."""
    explicit = (dialect or "").strip().lower()
    if explicit in ("openai_webrtc", "bailian_webrtc", "passthrough"):
        return explicit

    clean_url = clean_url_input(upstream_url)
    eff_preset = (preset or "").strip().lower()
    if not eff_preset or eff_preset == "custom":
        parsed = parse_realtime_url(clean_url)
        detected = parsed.get("preset", "")
        if detected and detected != "custom":
            eff_preset = detected

    if eff_preset == "skybridge_agent":
        return "passthrough"
    if eff_preset in ("openai_realtime", "openai_compat"):
        return "openai_webrtc"
    if eff_preset in ("bailian_cn", "bailian_intl"):
        return "bailian_webrtc"

    # Fallback path detection for Bailian other regions or custom WebRTC proxies
    ep_path = urlsplit(clean_url).path.rstrip("/").lower() if clean_url else ""
    if ep_path.endswith("/webrtc/realtime"):
        return "bailian_webrtc"
    if ep_path.endswith("/v1/realtime") or ep_path.endswith("/v1/realtime/calls"):
        return "openai_webrtc"
    return "passthrough"


@dataclass(slots=True)
class RealtimeConfig:
    upstream_url: str = ""
    voice_mode: str = "auto"  # off | auto | webrtc_upstream
    api_key_env: str = "SKYDIVING_REALTIME_API_KEY"
    model: str = ""
    preset: str = ""  # "" (legacy auto-detect) | openai_realtime | openai_compat | gemini_live | bailian_cn | bailian_intl | custom
    transport: str = "auto"  # auto | webrtc | websocket | http
    key_source: str = "auto"  # auto | primary | custom
    host: str = ""
    dialect: str = "auto"  # auto | openai_webrtc | bailian_webrtc | passthrough

    def active_key_info(self, primary_key_env: str = "", env: Mapping[str, str] | None = None) -> tuple[str, str, str]:
        """Return (source_kind, env_var_name, resolved_value) respecting key_source."""
        source = os.environ if env is None else env
        ks = (self.key_source or "auto").strip().lower()
        rt_env = (self.api_key_env or "SKYDIVING_REALTIME_API_KEY").strip()
        p_env = (primary_key_env or "").strip()

        def _val(name: str) -> str:
            if not name:
                return ""
            v = source.get(name, "").strip()
            return "" if is_placeholder_secret(v) else v

        if ks == "primary":
            return ("primary", p_env, _val(p_env)) if p_env else ("none", "", "")
        if ks == "custom":
            return ("custom", rt_env, _val(rt_env)) if rt_env else ("none", "", "")
        # Legacy 'auto': check dedicated realtime key first, then fall back to primary key
        rt_val = _val(rt_env)
        if rt_val:
            return "custom", rt_env, rt_val
        p_val = _val(p_env)
        if p_val:
            return "primary", p_env, p_val
        if p_env:
            return "primary", p_env, ""
        return "custom", rt_env, ""

    def resolve_api_key(self, primary_key_env: str = "", env: Mapping[str, str] | None = None) -> str:
        _, _, val = self.active_key_info(primary_key_env=primary_key_env, env=env)
        return val

    def has_api_key(self, primary_key_env: str = "", env: Mapping[str, str] | None = None) -> bool:
        return bool(self.resolve_api_key(primary_key_env=primary_key_env, env=env))


def slot_api_key_env(cfg: "SkydivingConfig", slot: ModelSlotConfig) -> str:
    """Return effective API key env var name for a model slot (honors override)."""
    override = (slot.api_key_env_override or "").strip()
    if override:
        return override
    prov = cfg.providers.get(slot.provider)
    return prov.api_key_env if prov is not None else ""


def slot_base_url(cfg: "SkydivingConfig", slot: ModelSlotConfig) -> str:
    """Return effective base URL for a model slot (honors override)."""
    override = (slot.base_url_override or "").strip()
    if override:
        return override
    prov = cfg.providers.get(slot.provider)
    return prov.base_url if prov is not None else ""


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
            if pcfg.kind not in SUPPORTED_PROVIDER_KINDS:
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
        if self.realtime.voice_mode not in SUPPORTED_VOICE_MODES:
            raise ConfigError(f"realtime.voice_mode '{self.realtime.voice_mode}' must be one of {SUPPORTED_VOICE_MODES}")
        if self.realtime.transport not in SUPPORTED_REALTIME_TRANSPORTS:
            raise ConfigError(f"realtime.transport '{self.realtime.transport}' must be one of {SUPPORTED_REALTIME_TRANSPORTS}")
        if self.realtime.key_source not in SUPPORTED_REALTIME_KEY_SOURCES:
            raise ConfigError(f"realtime.key_source '{self.realtime.key_source}' must be one of {SUPPORTED_REALTIME_KEY_SOURCES}")
        if self.realtime.dialect not in SUPPORTED_REALTIME_DIALECTS:
            raise ConfigError(f"realtime.dialect '{self.realtime.dialect}' must be one of {SUPPORTED_REALTIME_DIALECTS}")
        rt_url = (self.realtime.upstream_url or "").strip()
        if rt_url and not _valid_realtime_url(rt_url):
            raise ConfigError(f"realtime.upstream_url must be a valid http(s)/ws(s) URL: {rt_url}")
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
        eff_url = slot_base_url(self, slot)
        if is_placeholder_url(eff_url):
            warnings.append(
                f"dual_model.{slot.role} base_url '{eff_url}' is still a placeholder URL; configure a real provider or endpoint."
            )
        if is_placeholder_model(slot.model):
            warnings.append(
                f"dual_model.{slot.role}.model '{slot.model}' is still a placeholder value; select or enter a real model ID."
            )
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

    def to_public_dict(self, env: Mapping[str, str] | None = None) -> dict[str, Any]:
        slot_d = lambda s: {
            "role": s.role, "provider": s.provider, "model": s.model, "thinking_level": s.thinking_level,
            "max_output_tokens": s.max_output_tokens, "timeout_seconds": s.timeout_seconds,
            "base_url_override": s.base_url_override, "api_key_env_override": s.api_key_env_override,
        }
        primary_env = slot_api_key_env(self, self.dual_model.primary)
        rt_source, rt_active_env, rt_active_val = self.realtime.active_key_info(primary_key_env=primary_env, env=env)
        return {
            "server": {**self.server.__dict__, "target_hosts": list(self.server.target_hosts)} if hasattr(self.server, "__dict__") else {
                "host": self.server.host, "port": self.server.port, "split_tls_port": self.server.split_tls_port,
                "socks5_port": self.server.socks5_port, "intercept_process": self.server.intercept_process,
                "per_process_passthrough": self.server.per_process_passthrough,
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
                "preset": self.realtime.preset,
                "transport": self.realtime.transport,
                "key_source": self.realtime.key_source,
                "host": self.realtime.host,
                "dialect": self.realtime.dialect,
                "active_key_source": rt_source,
                "active_key_env": rt_active_env,
                "api_key_configured": bool(rt_active_val),
            },
            "providers": {
                n: {
                    "kind": p.kind, "base_url": p.base_url, "api_key_env": p.api_key_env,
                    "api_key_configured": p.has_api_key(env=env), "default_model": p.default_model,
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
        if s.startswith("export "):
            s = s[7:].strip()
        k, v = s.split("=", 1)
        key = k.strip()
        if not key:
            continue
        val = v.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        out[key] = val
    return out


def resolve_default_env_path(
    config_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the canonical writable .env path matching config_path layout."""
    from .platform_ops import default_config_dir

    source_env = os.environ if env is None else env
    explicit = source_env.get("SKYDIVING_ENV_FILE", "").strip()
    if explicit:
        return Path(explicit).expanduser()
    if config_path is not None:
        cp = Path(config_path).expanduser()
        return (cp.parent.parent / ".env") if cp.parent.name == "config" else (cp.parent / ".env")
    return Path(default_config_dir(platform_name, source_env)).expanduser() / ".env"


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
            "intercept_process": str, "per_process_passthrough": bool,
            "request_timeout_seconds": int, "json_logs": bool,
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
                    "timeout_seconds": int, "base_url_override": clean_url_input, "api_key_env_override": str,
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
        _copy_fields(cfg.realtime, rt, {
            "upstream_url": clean_url_input, "voice_mode": str, "api_key_env": str, "model": str,
            "preset": str, "transport": str, "key_source": str, "host": clean_url_input, "dialect": str,
        })
        cfg.realtime.model = clean_model_input(cfg.realtime.model)
        cfg.realtime.voice_mode = cfg.realtime.voice_mode.strip().lower() or "auto"
        cfg.realtime.transport = cfg.realtime.transport.strip().lower() or "auto"
        cfg.realtime.key_source = cfg.realtime.key_source.strip().lower() or "auto"
        cfg.realtime.preset = cfg.realtime.preset.strip().lower()
        cfg.realtime.dialect = cfg.realtime.dialect.strip().lower() or "auto"
    for name, praw in (raw.get("providers") or {}).items():
        ex = cfg.providers.get(name)
        cfg.providers[name] = ProviderConfig(
            name=name,
            kind=str(praw.get("kind", ex.kind if ex else "openai_compatible")),
            base_url=clean_url_input(str(praw.get("base_url", ex.base_url if ex else ""))),
            api_key_env=str(praw.get("api_key_env", ex.api_key_env if ex else "")),
            default_model=str(praw.get("default_model", ex.default_model if ex else "")),
            supports_thought_signatures=bool(praw.get("supports_thought_signatures", ex.supports_thought_signatures if ex else False)),
        )


def _apply_env(cfg: SkydivingConfig, env: dict[str, str]) -> None:
    if v := env.get("SKYDIVING_REALTIME_URL"):
        cfg.realtime.upstream_url = clean_url_input(v)
    if v := env.get("SKYDIVING_VOICE_MODE"):
        cfg.realtime.voice_mode = v.strip().lower()
    if v := env.get("SKYDIVING_REALTIME_MODEL"):
        cfg.realtime.model = clean_model_input(v)
    if v := env.get("SKYDIVING_REALTIME_PRESET"):
        cfg.realtime.preset = v.strip().lower()
    if v := env.get("SKYDIVING_REALTIME_TRANSPORT"):
        cfg.realtime.transport = v.strip().lower()
    if v := env.get("SKYDIVING_REALTIME_KEY_SOURCE"):
        cfg.realtime.key_source = v.strip().lower()
    if v := env.get("SKYDIVING_REALTIME_HOST"):
        cfg.realtime.host = clean_url_input(v)
    if v := env.get("SKYDIVING_REALTIME_DIALECT"):
        cfg.realtime.dialect = v.strip().lower()
    if v := env.get("SKYDIVING_PER_PROCESS_PASSTHROUGH"):
        low_v = v.strip().lower()
        if low_v in ("1", "true", "yes", "on"):
            cfg.server.per_process_passthrough = True
        elif low_v in ("0", "false", "no", "off"):
            cfg.server.per_process_passthrough = False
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
