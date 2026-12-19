import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.lifecycle import run_down, run_up
from skydiving.routes import HOSTS_START_MARKER, sha256_bytes


class TestLifecycleOneClick(unittest.TestCase):
    def _cfg(self, tmp: str) -> tuple[SkydivingConfig, Path]:
        root = Path(tmp)
        hosts = root / "hosts"
        hosts.write_bytes(b"127.0.0.1 localhost\n")
        cfg = SkydivingConfig()
        cfg.routing.state_dir = str(root / "state")
        cfg.routing.hosts_file = str(hosts)
        cfg.routing.pf_anchor_file = str(root / "pf.anchor")
        cfg.routing.ca_cert_path = str(root / "certs" / "skydiving-ca.pem")
        cfg.trace.dir = str(root / "traces")
        return cfg, hosts

    def test_up_dry_run_never_mutates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            res = run_up(cfg, apply=False, platform_name="darwin", start_server=False)
            self.assertEqual(res["mode"], "dry_run")
            self.assertEqual(res["routes"]["status"], "dry_run")
            self.assertEqual(hosts.read_bytes(), orig)

    def test_up_apply_recovers_dirty_journal_and_auto_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            state = Path(cfg.routing.state_dir)
            state.mkdir(parents=True)
            (state / "hosts.snapshot").write_bytes(orig)
            (state / "route_journal.json").write_text(json.dumps({"state": "applying", "original_hosts_sha256": sha256_bytes(orig)}), encoding="utf-8")
            hosts.write_text(f"127.0.0.1 localhost\n{HOSTS_START_MARKER}\n127.0.0.1 chatgpt.com\n# END SKYDIVING MANAGED ROUTE\n", encoding="utf-8")

            seen: dict[str, bool] = {"applied_during_serve": False}

            def fake_serve(_: SkydivingConfig) -> None:
                seen["applied_during_serve"] = HOSTS_START_MARKER in hosts.read_text(encoding="utf-8")
                raise KeyboardInterrupt

            res = run_up(cfg, apply=True, platform_name="darwin", start_server=True, serve_fn=fake_serve)
            self.assertTrue(res["recovery"]["recovered"])
            self.assertTrue(seen["applied_during_serve"])
            self.assertTrue(res["auto_rolled_back"])
            self.assertTrue(res.get("interrupted"))
            self.assertEqual(hosts.read_bytes(), orig)

    def test_down_apply_rolls_back_and_ignores_missing_pid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            run_up(cfg, apply=True, platform_name="darwin", start_server=False)
            self.assertIn(HOSTS_START_MARKER, hosts.read_text(encoding="utf-8"))

            res = run_down(cfg, apply=True, platform_name="darwin")
            self.assertEqual(res["process"]["status"], "no_pid_file")
            self.assertEqual(res["rollback"]["status"], "rolled_back")
            self.assertEqual(hosts.read_bytes(), orig)

    def test_launcher_scripts_exist_and_permissions(self) -> None:
        sdir = Path(__file__).resolve().parents[1] / "scripts"
        for name in ("Start_Skydiving.command", "Stop_Skydiving.command"):
            p = sdir / name
            self.assertTrue(p.is_file(), name)
            self.assertTrue(os.access(p, os.X_OK), f"{name} must be executable")
        start_cmd = (sdir / "Start_Skydiving.cmd").read_text(encoding="utf-8")
        stop_cmd = (sdir / "Stop_Skydiving.cmd").read_text(encoding="utf-8")
        self.assertIn("up --apply", start_cmd)
        self.assertIn("down --apply", stop_cmd)


    def test_ca_init_reports_generation_failure_cleanly(self) -> None:
        from unittest.mock import MagicMock, patch
        from skydiving.lifecycle import ensure_local_ca

        with tempfile.TemporaryDirectory() as td:
            ca = Path(td) / "certs" / "skydiving-ca.pem"
            fake_res = MagicMock(returncode=1, stderr="mock openssl error")
            with patch("skydiving.lifecycle.shutil.which", return_value="/usr/bin/openssl"), patch(
                "skydiving.lifecycle.subprocess.run", return_value=fake_res
            ):
                res = ensure_local_ca(ca, apply=True)
            self.assertEqual(res["status"], "generation_failed")
            self.assertFalse(res["generated"])
            self.assertIn("mock openssl error", res["error"])


if __name__ == "__main__":
    unittest.main()
