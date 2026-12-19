import importlib.util
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from skydiving import __version__ as PACKAGE_VERSION

_SPEC = importlib.util.spec_from_file_location(
    "check_version", REPO_ROOT / "scripts" / "check_version.py"
)
assert _SPEC is not None and _SPEC.loader is not None
check_version = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(check_version)


def _write_fixture_repo(
    root: Path,
    *,
    pyproject_ver: str = "1.2.3",
    init_ver: str = "1.2.3",
    swift_log_ver: str = "1.2.3",
    swift_fallback_ver: str = "1.2.3",
    ps1_ver: str = "1.2.3",
) -> None:
    (root / "src" / "skydiving").mkdir(parents=True, exist_ok=True)
    (root / "scripts").mkdir(parents=True, exist_ok=True)

    (root / "pyproject.toml").write_text(
        f'[project]\nname = "skydiving"\nversion = "{pyproject_ver}"\n',
        encoding="utf-8",
    )
    (root / "src" / "skydiving" / "__init__.py").write_text(
        f'__version__ = "{init_ver}"\n',
        encoding="utf-8",
    )
    (root / "scripts" / "skydiving_menubar.swift").write_text(
        f"""
final class SkydivingMenuBarApp {{
    func applicationDidFinishLaunching() {{
        logMessage("Launching Skydiving menu bar (v{swift_log_ver}). rootDir=\\(rootDir)")
    }}

    private func currentVersion() -> String {{
        if let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !v.isEmpty {{
            return v
        }}
        return "{swift_fallback_ver}"
    }}
}}
""",
        encoding="utf-8",
    )
    # Include UTF-8 BOM matching the real Skydiving_Tray.ps1 file.
    (root / "scripts" / "Skydiving_Tray.ps1").write_bytes(
        b"\xef\xbb\xbf"
        + f'Write-TrayLog "Starting Skydiving tray (v{ps1_ver}). RootDir=$RootDir"\n'.encode(
            "utf-8"
        )
    )


class TestVersionConsistencyCheck(unittest.TestCase):
    def test_repo_versions_are_consistent(self) -> None:
        version, versions = check_version.check_versions(REPO_ROOT)
        self.assertEqual(version, PACKAGE_VERSION)
        self.assertEqual(len(versions), 5)
        self.assertEqual(set(versions.values()), {PACKAGE_VERSION})

    def test_cli_print_version_outputs_exact_version(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = check_version.main(["--root", str(REPO_ROOT), "--print-version"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().strip(), PACKAGE_VERSION)
        self.assertEqual(err.getvalue(), "")

    def test_detects_mismatch_in_every_location(self) -> None:
        cases = [
            {"pyproject_ver": "1.2.4"},
            {"init_ver": "1.2.4"},
            {"swift_log_ver": "1.2.4"},
            {"swift_fallback_ver": "1.2.4"},
            {"ps1_ver": "1.2.4"},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_fixture_repo(root, **overrides)
                    with self.assertRaisesRegex(ValueError, "Version mismatch"):
                        check_version.check_versions(root)

    def test_rejects_non_xyz_semver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fixture_repo(
                root,
                pyproject_ver="v1.2.3",
                init_ver="v1.2.3",
                swift_log_ver="v1.2.3",
                swift_fallback_ver="v1.2.3",
                ps1_ver="v1.2.3",
            )
            with self.assertRaisesRegex(ValueError, "Invalid version format"):
                check_version.check_versions(root)

    def test_ps1_tray_version_constant_and_stale_cur_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_fixture_repo(root)
            ps1 = root / "scripts" / "Skydiving_Tray.ps1"
            ps1.write_bytes(
                b"\xef\xbb\xbf"
                + b'$script:TrayVersion = "1.2.3"\n'
                + b'Write-TrayLog "Starting Skydiving tray (v$script:TrayVersion). RootDir=$RootDir"\n'
            )
            ver, versions = check_version.check_versions(root)
            self.assertEqual(ver, "1.2.3")
            self.assertEqual(versions["scripts/Skydiving_Tray.ps1"], "1.2.3")

            # Stale hardcoded $cur = "0.1.7" must fail the check
            ps1.write_bytes(
                b"\xef\xbb\xbf"
                + b'$script:TrayVersion = "1.2.3"\n'
                + b'$cur = "0.1.7"\n'
                + b'Write-TrayLog "Starting Skydiving tray (v$script:TrayVersion). RootDir=$RootDir"\n'
            )
            with self.assertRaisesRegex(ValueError, "hardcoded updater"):
                check_version.check_versions(root)


if __name__ == "__main__":
    unittest.main()
