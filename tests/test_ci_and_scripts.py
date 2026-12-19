import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
SCRIPTS_DIR = REPO_ROOT / "scripts"


class TestShellScripts(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX bash syntax check runs on Linux/macOS")
    def test_setup_and_uninstall_bash_syntax(self) -> None:
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "bash must be available on POSIX systems")
        result = subprocess.run(
            [bash, "-n", str(SCRIPTS_DIR / "setup.sh"), str(SCRIPTS_DIR / "uninstall.sh")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, f"bash -n failed: {result.stderr}")

    @unittest.skipIf(os.name == "nt", "POSIX shell execution test runs on Linux/macOS")
    def test_setup_sh_handles_relative_and_absolute_config_paths(self) -> None:
        bash = shutil.which("bash")
        assert bash is not None

        rel_res = subprocess.run(
            [bash, str(SCRIPTS_DIR / "setup.sh"), "config/skydiving.example.toml"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            rel_res.returncode,
            0,
            f"setup.sh relative path failed:\nstdout={rel_res.stdout}\nstderr={rel_res.stderr}",
        )

        with tempfile.TemporaryDirectory() as tmp:
            abs_cfg = Path(tmp) / "test.toml"
            shutil.copy2(REPO_ROOT / "config" / "skydiving.example.toml", abs_cfg)

            abs_res = subprocess.run(
                [bash, str(SCRIPTS_DIR / "setup.sh"), str(abs_cfg)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                abs_res.returncode,
                0,
                f"setup.sh absolute path failed:\nstdout={abs_res.stdout}\nstderr={abs_res.stderr}",
            )
            self.assertIn(f"Validating config: {abs_cfg}", abs_res.stdout)
            self.assertNotIn(f"{REPO_ROOT}/{abs_cfg}", abs_res.stdout)

    @unittest.skipIf(os.name == "nt", "POSIX shell execution test runs on Linux/macOS")
    def test_uninstall_sh_handles_relative_and_absolute_config_paths(self) -> None:
        bash = shutil.which("bash")
        assert bash is not None

        rel_res = subprocess.run(
            [bash, str(SCRIPTS_DIR / "uninstall.sh"), "config/skydiving.example.toml"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            rel_res.returncode,
            0,
            f"uninstall.sh relative path failed:\nstdout={rel_res.stdout}\nstderr={rel_res.stderr}",
        )

        with tempfile.TemporaryDirectory() as tmp:
            abs_cfg = Path(tmp) / "test.toml"
            shutil.copy2(REPO_ROOT / "config" / "skydiving.example.toml", abs_cfg)

            abs_res = subprocess.run(
                [bash, str(SCRIPTS_DIR / "uninstall.sh"), str(abs_cfg)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                abs_res.returncode,
                0,
                f"uninstall.sh absolute path failed:\nstdout={abs_res.stdout}\nstderr={abs_res.stderr}",
            )
            self.assertIn("Dry-run complete", abs_res.stdout)


class TestWorkflowContracts(unittest.TestCase):
    def test_ci_workflow_runs_multi_os_checks(self) -> None:
        ci_text = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
        for expected in (
            "runs-on: ubuntu-latest",
            "runs-on: macos-latest",
            "runs-on: windows-latest",
            "python3 scripts/check_version.py",
            "bash -n scripts/setup.sh scripts/uninstall.sh",
            "arm64-apple-macos13.0",
            "x86_64-apple-macos13.0",
            "lipo -create",
            "lipo -archs",
            "[System.Management.Automation.Language.Parser]::ParseFile",
        ):
            self.assertIn(expected, ci_text, f"ci.yml missing: {expected}")

    def test_auto_merge_preserves_ci_gate_and_safety_guards(self) -> None:
        am_text = (WORKFLOWS_DIR / "auto-merge.yml").read_text(encoding="utf-8")
        for expected in (
            'workflows: ["CI"]',
            "github.event.workflow_run.conclusion == 'success'",
            'if [[ "${PR_BASE_REF}" != "main" ]]',
            'if [[ "${PR_STATE}" != "open" ]]',
            'if [[ "${PR_DRAFT}" != "false" ]]',
            'if [[ "${PR_HEAD_REPO}" != "${REPO}" ]]',
            'if [[ "${PR_HEAD_SHA}" != "${HEAD_SHA}" ]]',
        ):
            self.assertIn(expected, am_text, f"auto-merge.yml missing guard: {expected}")

    def test_auto_release_defers_tagging_and_checks_existing_release(self) -> None:
        ar_text = (WORKFLOWS_DIR / "auto-release.yml").read_text(encoding="utf-8")
        self.assertNotIn("git push origin", ar_text)
        self.assertNotIn("git tag -a", ar_text)
        self.assertIn("releases/tags/${TAG}", ar_text)
        self.assertIn("target_sha:", ar_text)
        self.assertIn("uses: ./.github/workflows/release.yml", ar_text)

    def test_release_workflow_builds_universal_macos_and_tags_after_builds(self) -> None:
        rel_text = (WORKFLOWS_DIR / "release.yml").read_text(encoding="utf-8")
        self.assertNotIn('VER="0.1.0"', rel_text)
        for expected in (
            "workflow_dispatch:",
            "target_sha:",
            "ref: ${{ inputs.target_sha || github.sha }}",
            "arm64-apple-macos13.0",
            "x86_64-apple-macos13.0",
            "lipo -create",
            "lipo -archs",
            "codesign --force --deep --sign -",
            "python3 scripts/check_version.py --print-version",
            "needs: [test-linux, build-macos, build-windows]",
            'git tag -a "${TAG}" "${TARGET_SHA}"',
            'git push origin "refs/tags/${TAG}"',
        ):
            self.assertIn(expected, rel_text, f"release.yml missing: {expected}")

        # Ensure tag push happens inside the release job (after needs: [test-linux, build-macos, build-windows])
        needs_idx = rel_text.index("needs: [test-linux, build-macos, build-windows]")
        tag_push_idx = rel_text.index('git push origin "refs/tags/${TAG}"')
        self.assertGreater(tag_push_idx, needs_idx)


if __name__ == "__main__":
    unittest.main()
