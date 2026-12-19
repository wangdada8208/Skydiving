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

_SEMVER_RE = re.compile(
    r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$"
)
_PROTECTED_EXACT = frozenset({"config/skydiving.toml", ".env"})
_PROTECTED_PREFIXES = ("state/", "logs/", "traces/", ".git/", ".update_backup/")
_BUNDLE_PRESERVE_DIRS = ("state", "logs", "traces")


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse 'v0.1.0' or '0.1.0' into (major, minor, patch)."""
    m = _SEMVER_RE.match(version or "")
    if not m:
        raise ValueError(f"invalid semver string: {version!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _parse_semver_sort_key(
    version: str,
) -> tuple[int, int, int, int, tuple[tuple[int, int | str], ...]]:
    """Parse SemVer 2.0.0 string into a comparable key where stable > prerelease."""
    m = _SEMVER_RE.match(version or "")
    if not m:
        raise ValueError(f"invalid semver string: {version!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    prerelease = m.group(4)
    if not prerelease:
        return (major, minor, patch, 1, ())
    parts: list[tuple[int, int | str]] = []
    for ident in prerelease.split("."):
        if ident.isdigit():
            parts.append((0, int(ident)))
        else:
            parts.append((1, ident))
    return (major, minor, patch, 0, tuple(parts))


def is_newer_version(latest: str, current: str = __version__) -> bool:
    """Return True if latest semver is strictly greater than current."""
    return _parse_semver_sort_key(latest) > _parse_semver_sort_key(current)


def _asset_name_for_platform(platform_name: str | None = None) -> str | None:
    plat = (platform_name or sys.platform).strip().lower()
    if plat.startswith("win"):
        return "Skydiving-Windows.zip"
    if plat in ("darwin", "macos", "osx"):
        return "Skydiving-macOS.zip"
    return None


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


def _detect_macos_app_bundle(root: Path) -> Path | None:
    """Return <parent>/<Name>.app if root is <parent>/<Name>.app/Contents/Resources/app."""
    resolved = root.resolve()
    if (
        resolved.name == "app"
        and resolved.parent.name == "Resources"
        and resolved.parent.parent.name == "Contents"
        and resolved.parent.parent.parent.name.endswith(".app")
    ):
        return resolved.parent.parent.parent
    return None


def _copy_protected_bundle_files(current_bundle: Path, staged_bundle: Path) -> list[str]:
    """Copy protected user files/dirs from current bundle's Resources/app into staged bundle."""
    src_app = current_bundle / "Contents" / "Resources" / "app"
    dst_app = staged_bundle / "Contents" / "Resources" / "app"
    preserved: list[str] = []
    if not src_app.is_dir():
        return preserved

    for rel in sorted(_PROTECTED_EXACT):
        src_file = src_app / rel
        if src_file.is_file():
            dst_file = dst_app / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
            preserved.append(rel)

    for dirname in _BUNDLE_PRESERVE_DIRS:
        src_dir = src_app / dirname
        if src_dir.is_dir():
            dst_dir = dst_app / dirname
            if dst_dir.exists():
                shutil.rmtree(dst_dir)
            shutil.copytree(src_dir, dst_dir)
            preserved.append(f"{dirname}/")

    return preserved


def _replace_macos_bundle_atomically(
    zip_path: str | Path,
    bundle_dir: Path,
    *,
    backup_dir: Path,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Stage Skydiving-macOS.zip beside bundle_dir, preserve user files, and swap atomically."""
    bundle_dir = bundle_dir.resolve()
    parent_dir = bundle_dir.parent
    backup_dir = backup_dir.resolve()

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        normalized: list[tuple[zipfile.ZipInfo, str]] = []
        for info in infos:
            if info.is_dir():
                continue
            rel = _normalize_zip_member(info.filename)
            normalized.append((info, rel))

        prefix = _strip_single_top_dir([rel for _, rel in normalized])
        if not prefix or not prefix.rstrip("/").endswith(".app"):
            raise ValueError(
                f"macOS bundle archive missing top-level .app directory (found prefix: {prefix!r})"
            )
        archive_bundle_name = prefix.rstrip("/")

        stage_dir = Path(
            tempfile.mkdtemp(prefix=".skydiving_stage_", dir=str(parent_dir))
        )
        updated: list[str] = []
        try:
            for info, rel in normalized:
                dest = (stage_dir / rel).resolve()
                if stage_dir.resolve() not in dest.parents:
                    raise ValueError(f"unsafe zip entry (escapes stage dir): {info.filename!r}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                unix_mode = (info.external_attr >> 16) & 0o777
                if os.name == "posix" and (unix_mode & 0o111):
                    os.chmod(dest, unix_mode)
                updated.append(rel)

            staged_bundle = stage_dir / archive_bundle_name
            if not staged_bundle.is_dir() or not (staged_bundle / "Contents").is_dir():
                raise ValueError(
                    f"invalid macOS app bundle in archive: missing {archive_bundle_name}/Contents"
                )

            preserved = _copy_protected_bundle_files(bundle_dir, staged_bundle)

            eff_plat = (platform_name or sys.platform).strip().lower()
            if preserved and eff_plat in ("darwin", "macos", "osx") and shutil.which("codesign"):
                subprocess.run(
                    ["codesign", "--force", "--deep", "--sign", "-", str(staged_bundle)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60.0,
                )

            backup_dir.mkdir(parents=True, exist_ok=True)
            backup_bundle = backup_dir / bundle_dir.name
            if backup_bundle.exists():
                shutil.rmtree(backup_bundle)

            moved_old = False
            try:
                os.rename(bundle_dir, backup_bundle)
                moved_old = True
                os.rename(staged_bundle, bundle_dir)
            except OSError:
                if moved_old and backup_bundle.exists() and not bundle_dir.exists():
                    try:
                        os.rename(backup_bundle, bundle_dir)
                    except OSError:
                        pass
                raise
        finally:
            if stage_dir.exists():
                shutil.rmtree(stage_dir, ignore_errors=True)

    return {
        "updated": updated,
        "skipped_user_files": preserved,
        "bundle_replaced": True,
        "bundle_path": str(bundle_dir),
    }


def _rollback_extracted_files(
    backed_up: list[tuple[Path, Path]],
    created: list[Path],
) -> None:
    """Restore backed-up files and delete newly created files after a failed extraction."""
    for path in reversed(created):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    for dest, bkp_dest in reversed(backed_up):
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(bkp_dest, dest)
        except OSError:
            pass


def safe_extract_zip(
    zip_path: str | Path,
    target_dir: str | Path,
    *,
    backup_dir: str | Path | None = None,
    platform_name: str | None = None,
) -> dict[str, Any]:
    """Safely extract a release zip into target_dir, rejecting Zip Slip & preserving user files.

    If target_dir is inside a macOS ``*.app/Contents/Resources/app`` bundle and the archive
    contains a top-level ``*.app/`` bundle, replaces the bundle atomically with backup/rollback.
    Otherwise extracts in-place and rolls back all changes on any write/archive error.
    """
    target = Path(target_dir).resolve()
    bundle_dir = _detect_macos_app_bundle(target)

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        normalized: list[tuple[zipfile.ZipInfo, str]] = []
        for info in infos:
            if info.is_dir():
                continue
            rel = _normalize_zip_member(info.filename)
            normalized.append((info, rel))

        prefix = _strip_single_top_dir([rel for _, rel in normalized])
        if bundle_dir is not None and prefix and prefix.rstrip("/").endswith(".app"):
            eff_backup = (
                Path(backup_dir).resolve()
                if backup_dir is not None
                else bundle_dir.parent / ".update_backup" / "previous"
            )
            return _replace_macos_bundle_atomically(
                zip_path,
                bundle_dir,
                backup_dir=eff_backup,
                platform_name=platform_name,
            )

        # Pre-validate all destination paths before mutating disk
        planned: list[tuple[zipfile.ZipInfo, str, Path]] = []
        skipped: list[str] = []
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
            planned.append((info, out_rel, dest))

        temp_backup_ctx = (
            tempfile.TemporaryDirectory(prefix="skydiving_bkp_")
            if backup_dir is None
            else None
        )
        backup = (
            Path(backup_dir).resolve()
            if backup_dir is not None
            else Path(temp_backup_ctx.name).resolve()  # type: ignore[union-attr]
        )
        updated: list[str] = []
        backed_up: list[tuple[Path, Path]] = []
        created: list[Path] = []
        try:
            for info, out_rel, dest in planned:
                existed = dest.exists()
                if existed:
                    bkp_dest = backup / out_rel
                    bkp_dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(dest, bkp_dest)
                    backed_up.append((dest, bkp_dest))
                else:
                    created.append(dest)

                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                # Preserve executable bit when present on POSIX
                unix_mode = (info.external_attr >> 16) & 0o777
                if os.name == "posix" and (unix_mode & 0o111):
                    os.chmod(dest, unix_mode)
                updated.append(out_rel)
        except (OSError, ValueError, zipfile.BadZipFile):
            _rollback_extracted_files(backed_up, created)
            raise
        finally:
            if temp_backup_ctx is not None:
                temp_backup_ctx.cleanup()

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
    if want_asset is not None:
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
    bundle_dir = None if is_git else _detect_macos_app_bundle(root)
    if not info["update_available"]:
        return {**info, "status": "up_to_date", "mode": mode}

    if not is_git and info.get("asset_name") is None:
        return {
            **info,
            "status": "unsupported_platform",
            "mode": "archive",
            "target_dir": str(bundle_dir or root),
            "error": (
                "No release archive asset is published for this platform; "
                "update via git pull or download a release manually."
            ),
        }

    if dry_run:
        return {
            **info,
            "status": "dry_run",
            "mode": mode,
            "target_dir": str(bundle_dir or root),
            "bundle_mode": bundle_dir is not None,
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
        zpath = Path(tmp) / str(info["asset_name"])
        req = urllib.request.Request(asset_url, headers={"User-Agent": f"Skydiving/{current_version}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(zpath, "wb") as out:
                shutil.copyfileobj(resp, out)
        except Exception as exc:
            return {**info, "status": "error", "mode": "archive", "error": f"download failed: {exc}"}

        backup_base = bundle_dir.parent if bundle_dir is not None else root
        backup_dir = backup_base / ".update_backup" / str(info["latest_version"])
        try:
            extracted = safe_extract_zip(
                zpath,
                root,
                backup_dir=backup_dir,
                platform_name=platform_name,
            )
        except (ValueError, zipfile.BadZipFile) as exc:
            return {
                **info,
                "status": "error",
                "mode": "archive",
                "rolled_back": True,
                "error": f"invalid archive (rolled back): {exc}",
            }
        except OSError as exc:
            return {
                **info,
                "status": "error",
                "mode": "archive",
                "rolled_back": True,
                "error": f"extraction failed (rolled back): {exc}",
            }

    return {
        **info,
        "status": "updated",
        "mode": "archive",
        "updated_to": info["latest_version"],
        "target_dir": str(bundle_dir or root),
        "bundle_replaced": bool(extracted.get("bundle_replaced", False)),
        "backup_dir": str(backup_dir),
        "files_updated": len(extracted["updated"]),
        "skipped_user_files": extracted["skipped_user_files"],
        "restart_required": True,
        "message": "Updated from release archive (user config/.env preserved). Restart Skydiving to finish.",
    }
