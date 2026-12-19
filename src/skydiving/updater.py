"""Zero-dependency self-updater for Skydiving (git repo or GitHub Release archive)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

from . import __version__

GITHUB_REPO = "wangdada8208/Skydiving"
DEFAULT_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"

_SEMVER_RE = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$")
_PROTECTED_EXACT = frozenset({"config/skydiving.toml", ".env"})
_PROTECTED_PREFIXES = ("state/", "logs/", "traces/", ".git/", ".update_backup/")


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse 'v0.1.0' or '0.1.0' into (major, minor, patch)."""
    m = _SEMVER_RE.match(version or "")
    if not m:
        raise ValueError(f"invalid semver string: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def is_newer_version(latest: str, current: str = __version__) -> bool:
    """Return True if latest semver is strictly greater than current."""
    return parse_semver(latest) > parse_semver(current)


def _asset_name_for_platform(platform_name: str | None = None) -> str:
    plat = (platform_name or sys.platform).lower()
    if plat.startswith("win"):
        return "Skydiving-Windows.zip"
    return "Skydiving-macOS.zip"


def _is_protected_relpath(rel_posix: str) -> bool:
    if rel_posix in _PROTECTED_EXACT:
        return True
    return any(rel_posix.startswith(prefix) for prefix in _PROTECTED_PREFIXES)


def _normalize_zip_member(name: str) -> str:
    """Validate zip entry against Zip Slip (path traversal / absolute paths)."""
    raw = name.replace("\\", "/")
    if not raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ValueError(f"unsafe zip entry (absolute path): {name!r}")
    parts = PurePosixPath(raw).parts
    if any(p == ".." for p in parts):
        raise ValueError(f"unsafe zip entry (path traversal): {name!r}")
    cleaned = "/".join(p for p in parts if p not in ("", "."))
    if not cleaned:
        raise ValueError(f"unsafe zip entry (empty path): {name!r}")
    return cleaned


def _strip_single_top_dir(names: list[str]) -> str | None:
    """Detect common single wrapper directory (e.g., Skydiving.app/ or Skydiving-Windows/)."""
    tops = {n.split("/", 1)[0] for n in names if "/" in n}
    if len(tops) == 1:
        top = next(iter(tops))
        if all(n == top or n.startswith(top + "/") for n in names):
            return top + "/"
    return None


def safe_extract_zip(
    zip_path: str | Path,
    target_dir: str | Path,
    *,
    backup_dir: str | Path | None = None,
) -> dict[str, list[str]]:
    """Safely extract a release zip into target_dir, rejecting Zip Slip & preserving user files."""
    target = Path(target_dir).resolve()
    backup = Path(backup_dir).resolve() if backup_dir else None
    updated: list[str] = []
    skipped: list[str] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        normalized: list[tuple[zipfile.ZipInfo, str]] = []
        for info in infos:
            if info.is_dir():
                continue
            rel = _normalize_zip_member(info.filename)
            normalized.append((info, rel))

        prefix = _strip_single_top_dir([rel for _, rel in normalized])
        # Only strip generic wrapper folders, never strip Skydiving.app bundle root if extracting into app dir
        if prefix == "Skydiving.app/":
            prefix = None

        for info, rel in normalized:
            out_rel = rel[len(prefix):] if prefix and rel.startswith(prefix) else rel
            if not out_rel:
                continue
            if _is_protected_relpath(out_rel):
                skipped.append(out_rel)
                continue

            dest = (target / out_rel).resolve()
            if target != dest and target not in dest.parents:
                raise ValueError(f"unsafe zip entry (escapes target dir): {info.filename!r}")

            if dest.exists() and backup is not None:
                bkp_dest = backup / out_rel
                bkp_dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(dest, bkp_dest)

            dest.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(dest, "wb") as dst:
                shutil.copyfileobj(src, dst)
            # Preserve executable bit when present on POSIX
            unix_mode = (info.external_attr >> 16) & 0o777
            if os.name == "posix" and (unix_mode & 0o111):
                os.chmod(dest, unix_mode)
            updated.append(out_rel)

    return {"updated": updated, "skipped_user_files": skipped}


def check_update(
    *,
    current_version: str = __version__,
    api_url: str = DEFAULT_RELEASE_API,
    platform_name: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Query GitHub Releases API for the latest version; degrades cleanly when offline."""
    want_asset = _asset_name_for_platform(platform_name)
    req = urllib.request.Request(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"Skydiving/{current_version}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {
            "status": "offline_or_error",
            "current_version": current_version,
            "latest_version": None,
            "update_available": False,
            "release_url": f"https://github.com/{GITHUB_REPO}/releases",
            "asset_name": want_asset,
            "asset_url": None,
            "error": str(exc),
        }

    tag = str(data.get("tag_name") or "").strip()
    release_url = str(data.get("html_url") or f"https://github.com/{GITHUB_REPO}/releases")
    asset_url: str | None = None
    for asset in data.get("assets") or []:
        if asset.get("name") == want_asset and asset.get("browser_download_url"):
            asset_url = str(asset["browser_download_url"])
            break

    try:
        newer = is_newer_version(tag, current_version) if tag else False
    except ValueError as exc:
        return {
            "status": "invalid_version",
            "current_version": current_version,
            "latest_version": tag or None,
            "update_available": False,
            "release_url": release_url,
            "asset_name": want_asset,
            "asset_url": asset_url,
            "error": str(exc),
        }

    return {
        "status": "ok",
        "current_version": current_version,
        "latest_version": tag.lstrip("v") if tag else current_version,
        "update_available": newer,
        "release_url": release_url,
        "asset_name": want_asset,
        "asset_url": asset_url,
    }


def _detect_root_dir(root_dir: str | Path | None = None) -> Path:
    if root_dir:
        return Path(root_dir).resolve()
    # src/skydiving/updater.py -> repo/app root
    return Path(__file__).resolve().parents[2]


def apply_update(
    root_dir: str | Path | None = None,
    *,
    dry_run: bool = True,
    current_version: str = __version__,
    platform_name: str | None = None,
    api_url: str = DEFAULT_RELEASE_API,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Check and optionally apply update via git fast-forward or safe release zip extraction."""
    root = _detect_root_dir(root_dir)
    info = check_update(
        current_version=current_version,
        api_url=api_url,
        platform_name=platform_name,
        timeout=min(timeout, 15.0),
    )
    if info["status"] != "ok":
        return info

    is_git = (root / ".git").exists()
    mode = "git" if is_git else "archive"
    if not info["update_available"]:
        return {**info, "status": "up_to_date", "mode": mode}

    if dry_run:
        return {
            **info,
            "status": "dry_run",
            "mode": mode,
            "target_dir": str(root),
            "message": "Run with --apply or click Update in UI to apply.",
        }

    if is_git:
        st = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(root),
            text=True,
            capture_output=True,
            check=False,
        )
        if st.returncode != 0:
            return {**info, "status": "error", "mode": "git", "error": st.stderr.strip() or "git status failed"}
        if st.stdout.strip():
            return {
                **info,
                "status": "dirty_worktree",
                "mode": "git",
                "error": "Working tree has local changes; commit or stash before updating.",
            }
        fetch = subprocess.run(
            ["git", "fetch", "origin", "--tags"],
            cwd=str(root),
            text=True,
            capture_output=True,
            check=False,
        )
        if fetch.returncode != 0:
            return {**info, "status": "error", "mode": "git", "error": fetch.stderr.strip() or "git fetch failed"}
        pull = subprocess.run(
            ["git", "pull", "--ff-only", "origin", "main"],
            cwd=str(root),
            text=True,
            capture_output=True,
            check=False,
        )
        if pull.returncode != 0:
            return {**info, "status": "error", "mode": "git", "error": pull.stderr.strip() or "git pull failed"}
        return {
            **info,
            "status": "updated",
            "mode": "git",
            "updated_to": info["latest_version"],
            "restart_required": True,
            "message": "Updated via git pull --ff-only. Restart Skydiving to load the new version.",
        }

    # Archive mode (Release .zip / .app install)
    asset_url = info.get("asset_url")
    if not asset_url:
        return {
            **info,
            "status": "error",
            "mode": "archive",
            "error": f"No matching release asset found: {info['asset_name']}",
        }

    with tempfile.TemporaryDirectory(prefix="skydiving_upd_") as tmp:
        zpath = Path(tmp) / info["asset_name"]
        req = urllib.request.Request(asset_url, headers={"User-Agent": f"Skydiving/{current_version}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(zpath, "wb") as out:
                shutil.copyfileobj(resp, out)
        except Exception as exc:
            return {**info, "status": "error", "mode": "archive", "error": f"download failed: {exc}"}

        backup_dir = root / ".update_backup" / str(info["latest_version"])
        try:
            extracted = safe_extract_zip(zpath, root, backup_dir=backup_dir)
        except (ValueError, zipfile.BadZipFile) as exc:
            return {**info, "status": "error", "mode": "archive", "error": f"invalid archive: {exc}"}

    return {
        **info,
        "status": "updated",
        "mode": "archive",
        "updated_to": info["latest_version"],
        "backup_dir": str(backup_dir),
        "files_updated": len(extracted["updated"]),
        "skipped_user_files": extracted["skipped_user_files"],
        "restart_required": True,
        "message": "Updated from release archive (user config/.env preserved). Restart Skydiving to finish.",
    }
