#!/usr/bin/env python3
"""Verify that all versioned files in Skydiving agree on the same X.Y.Z version."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
INIT_VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE)
SWIFT_LOG_RE = re.compile(r"Launching Skydiving menu bar \(v([^)]+)\)")
SWIFT_CURRENT_VERSION_RE = re.compile(
    r'func\s+currentVersion\s*\(\)\s*->\s*String\s*\{(?:[^{}]|\{[^{}]*\})*?\breturn\s+"([^"]+)"',
    re.DOTALL,
)
PS1_VERSION_RE = re.compile(r'\$script:TrayVersion\s*=\s*"([^"]+)"')
PS1_LOG_RE = re.compile(r"Starting Skydiving tray \(v([^)]+)\)")
PS1_HARDCODED_CUR_RE = re.compile(r'\$cur\s*=\s*"([^"]+)"')


def extract_versions(root: Path) -> dict[str, str]:
    """Extract version strings from all 4 versioned files (5 locations)."""
    versions: dict[str, str] = {}

    pyproject_path = root / "pyproject.toml"
    with pyproject_path.open("rb") as f:
        pyproject_data = tomllib.load(f)
    project_version = pyproject_data.get("project", {}).get("version")
    if not isinstance(project_version, str):
        raise ValueError("pyproject.toml is missing [project].version")
    versions["pyproject.toml"] = project_version

    init_path = root / "src" / "skydiving" / "__init__.py"
    init_text = init_path.read_text(encoding="utf-8")
    init_match = INIT_VERSION_RE.search(init_text)
    if not init_match:
        raise ValueError("src/skydiving/__init__.py is missing __version__ assignment")
    versions["src/skydiving/__init__.py"] = init_match.group(1)

    swift_path = root / "scripts" / "skydiving_menubar.swift"
    swift_text = swift_path.read_text(encoding="utf-8")
    swift_log_match = SWIFT_LOG_RE.search(swift_text)
    if not swift_log_match:
        raise ValueError(
            "scripts/skydiving_menubar.swift is missing startup log version"
        )
    versions["scripts/skydiving_menubar.swift (startup log)"] = swift_log_match.group(1)

    swift_fallback_match = SWIFT_CURRENT_VERSION_RE.search(swift_text)
    if not swift_fallback_match:
        raise ValueError(
            "scripts/skydiving_menubar.swift is missing currentVersion() fallback"
        )
    versions["scripts/skydiving_menubar.swift (currentVersion fallback)"] = (
        swift_fallback_match.group(1)
    )

    ps1_path = root / "scripts" / "Skydiving_Tray.ps1"
    ps1_text = ps1_path.read_text(encoding="utf-8-sig")
    ps1_const_match = PS1_VERSION_RE.search(ps1_text)
    ps1_log_match = PS1_LOG_RE.search(ps1_text)
    ps1_cur_match = PS1_HARDCODED_CUR_RE.search(ps1_text)

    ps1_ver: str | None = None
    if ps1_const_match:
        ps1_ver = ps1_const_match.group(1)
        if ps1_log_match:
            log_val = ps1_log_match.group(1)
            if not log_val.startswith("$") and log_val != ps1_ver:
                raise ValueError(
                    f"Version mismatch in scripts/Skydiving_Tray.ps1: "
                    f"$script:TrayVersion={ps1_ver!r} != startup log={log_val!r}"
                )
    elif ps1_log_match and not ps1_log_match.group(1).startswith("$"):
        ps1_ver = ps1_log_match.group(1)
    else:
        raise ValueError("scripts/Skydiving_Tray.ps1 is missing TrayVersion / startup log version")

    if ps1_cur_match and ps1_cur_match.group(1) != ps1_ver:
        raise ValueError(
            f"Version mismatch in scripts/Skydiving_Tray.ps1: "
            f"hardcoded updater $cur={ps1_cur_match.group(1)!r} != {ps1_ver!r}"
        )
    versions["scripts/Skydiving_Tray.ps1"] = ps1_ver

    return versions


def check_versions(root: Path) -> tuple[str, dict[str, str]]:
    """Validate format and consistency of versions across the repository."""
    versions = extract_versions(root)
    invalid = {k: v for k, v in versions.items() if not SEMVER_RE.match(v)}
    if invalid:
        details = "\n".join(f"  - {k}: {v!r}" for k, v in invalid.items())
        raise ValueError(
            f"Invalid version format (expected X.Y.Z):\n{details}"
        )

    unique_versions = set(versions.values())
    if len(unique_versions) != 1:
        details = "\n".join(f"  - {k}: {v}" for k, v in versions.items())
        raise ValueError(
            f"Version mismatch across versioned files:\n{details}"
        )

    return versions["pyproject.toml"], versions


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify version consistency across Skydiving files."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory (defaults to repo containing this script).",
    )
    parser.add_argument(
        "--print-version",
        action="store_true",
        help="Print only the verified X.Y.Z version to stdout on success.",
    )
    args = parser.parse_args(argv)

    try:
        version, versions = check_versions(args.root)
    except (OSError, ValueError, tomllib.TOMLDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.print_version:
        print(version)
    else:
        print(f"OK: all {len(versions)} version references match {version}")
        for label, found in versions.items():
            print(f"  - {label}: {found}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
