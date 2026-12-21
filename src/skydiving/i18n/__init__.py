"""Shared bilingual (zh/en) localization catalog and cross-surface language prefs."""

from __future__ import annotations

import copy
import json
import os
import tempfile
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..platform_ops import default_config_dir, normalize_platform

SUPPORTED_LANGUAGES: tuple[str, ...] = ("zh", "en")
DEFAULT_LANGUAGE = "zh"
CATALOG_PATH = Path(__file__).resolve().parent / "catalog.json"


def _safe_expanduser(raw: str | Path) -> Path:
    p = Path(raw)
    try:
        return p.expanduser()
    except (RuntimeError, OSError):
        return p


def normalize_lang(raw: str | None, *, default: str = DEFAULT_LANGUAGE) -> str:
    val = (raw or "").strip().lower()
    if not val:
        return default
    if val.startswith("zh"):
        return "zh"
    if val.startswith("en"):
        return "en"
    return default


def parse_accept_language(header: str | None) -> str | None:
    """Return 'zh' or 'en' from an HTTP Accept-Language header if matched, else None."""
    if not header:
        return None
    for part in header.split(","):
        tag = part.split(";", 1)[0].strip().lower()
        if tag.startswith("zh"):
            return "zh"
        if tag.startswith("en"):
            return "en"
    return None


@lru_cache(maxsize=4)
def _load_catalog_from_path(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("zh"), dict) and isinstance(data.get("en"), dict):
            return data
    except (OSError, ValueError, TypeError):
        pass
    return {"schema_version": 1, "languages": ["zh", "en"], "zh": {}, "en": {}}


def load_catalog(catalog_path: str | Path | None = None) -> dict[str, Any]:
    """Load the shared bilingual JSON catalog with safe fallback if missing or unreadable."""
    target = Path(catalog_path) if catalog_path is not None else CATALOG_PATH
    return _load_catalog_from_path(str(target))


def get_bundle(lang: str | None = None, *, catalog_path: str | Path | None = None) -> dict[str, Any]:
    """Return the localized bundle for 'zh' or 'en'."""
    norm = normalize_lang(lang)
    cat = load_catalog(catalog_path)
    bundle = cat.get(norm)
    if isinstance(bundle, dict):
        return bundle
    fallback = cat.get(DEFAULT_LANGUAGE)
    return fallback if isinstance(fallback, dict) else {}


def t(
    key: str,
    lang: str | None = None,
    *,
    default: str | None = None,
    catalog_path: str | Path | None = None,
    **kwargs: Any,
) -> str:
    """Resolve a dotted key (e.g. 'backend.unknown_provider') from the shared catalog."""
    norm = normalize_lang(lang)
    cat = load_catalog(catalog_path)
    parts = key.split(".")

    def _lookup(lang_code: str) -> Any:
        node: Any = cat.get(lang_code)
        for p in parts:
            if not isinstance(node, dict) or p not in node:
                return None
            node = node[p]
        return node

    val = _lookup(norm)
    if not isinstance(val, str):
        other = "en" if norm == "zh" else "zh"
        val = _lookup(other)
    if not isinstance(val, str):
        val = default if default is not None else key
    if kwargs:
        try:
            return val.format(**kwargs)
        except Exception:
            return val
    return val


def localize_realtime_presets(
    specs: tuple[dict[str, Any], ...] | list[dict[str, Any]],
    lang: str | None = None,
    *,
    catalog_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return a copy of REALTIME_PRESET_SPECS localized via the shared catalog."""
    norm = normalize_lang(lang)
    presets_map = get_bundle(norm, catalog_path=catalog_path).get("presets", {})
    if not isinstance(presets_map, dict):
        presets_map = {}

    localized: list[dict[str, Any]] = []
    for raw_spec in specs:
        spec = copy.deepcopy(raw_spec)
        pid = str(spec.get("id") or "")
        entry = presets_map.get(pid)
        if isinstance(entry, dict):
            for field in ("label", "subtitle", "host_label", "host_placeholder", "skydive_compat", "tech_detail"):
                if field in entry and isinstance(entry[field], str):
                    spec[field] = entry[field]
            if isinstance(entry.get("steps"), list):
                spec["steps"] = [str(s) for s in entry["steps"]]
        localized.append(spec)
    return localized


def default_prefs_path(
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Return the shared prefs.json path aligned with macOS/Windows native trays."""
    src = os.environ if env is None else env
    override = (src.get("SKYDIVING_PREFS_FILE") or "").strip()
    if override:
        return _safe_expanduser(override)
    plat = normalize_platform(platform_name)
    if plat == "win32":
        local_app = (src.get("LOCALAPPDATA") or "").strip()
        if local_app:
            return Path(local_app.rstrip("\\/") + "\\Skydiving\\prefs.json")
        return Path(default_config_dir("win32", src)) / "prefs.json"
    return _safe_expanduser(default_config_dir(plat, src)) / "prefs.json"


def load_saved_language(
    prefs_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Read saved 'zh' or 'en' from shared prefs.json, or return None if absent/invalid."""
    target = _safe_expanduser(prefs_path) if prefs_path is not None else default_prefs_path(platform_name, env)
    try:
        if not target.is_file():
            return None
        data = json.loads(target.read_text(encoding="utf-8-sig"))
        if isinstance(data, dict):
            lang = str(data.get("language") or "").strip().lower()
            if lang in SUPPORTED_LANGUAGES:
                return lang
    except (OSError, RuntimeError, ValueError, TypeError):
        pass
    return None


def save_language(
    lang: str,
    prefs_path: str | Path | None = None,
    *,
    platform_name: str | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Atomically persist the UI language to shared prefs.json."""
    clean = (lang or "").strip().lower()
    if clean not in SUPPORTED_LANGUAGES:
        raise ValueError(t("backend.invalid_language", lang=DEFAULT_LANGUAGE, default=f"Unsupported language: {lang!r}"))
    target = _safe_expanduser(prefs_path) if prefs_path is not None else default_prefs_path(platform_name, env)
    existing: dict[str, Any] = {}
    try:
        if target.is_file():
            parsed = json.loads(target.read_text(encoding="utf-8-sig"))
            if isinstance(parsed, dict):
                existing = parsed
    except (OSError, RuntimeError, ValueError, TypeError):
        existing = {}
    existing["language"] = clean
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".prefs.skydiving.", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((json.dumps(existing, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise
    return clean


def resolve_request_lang(
    *,
    query_lang: str | None = None,
    body_lang: str | None = None,
    accept_language: str | None = None,
    prefs_path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    default: str = DEFAULT_LANGUAGE,
) -> str:
    """Resolve active language: explicit query/body -> shared prefs.json -> Accept-Language -> default."""
    for candidate in (query_lang, body_lang):
        c = (candidate or "").strip().lower()
        if c in SUPPORTED_LANGUAGES:
            return c
    saved = load_saved_language(prefs_path, env=env)
    if saved in SUPPORTED_LANGUAGES:
        return saved
    from_header = parse_accept_language(accept_language)
    if from_header in SUPPORTED_LANGUAGES:
        return from_header
    return default
