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

    def test_up_respects_primary_api_key_env_override(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            cfg, _ = self._cfg(tmp)
            cfg.dual_model.primary.api_key_env_override = "MY_CUSTOM_OVERRIDE_KEY"
            with patch.dict(os.environ, {"MY_CUSTOM_OVERRIDE_KEY": "real-key-123456"}, clear=True):
                res = run_up(cfg, apply=False, platform_name="darwin", start_server=False)
            self.assertTrue(res["api_key_configured"])
            self.assertEqual(res["warnings"], [])

    def test_up_starts_proxy_stack_and_forwarder_before_hosts_and_rolls_back(self) -> None:
        import subprocess
        from unittest.mock import MagicMock, patch

        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            events: list[str] = []

            def _fake_stack_start(self_stack):
                self_stack.control_port = 18765
                self_stack.split_tls_port = 18443
                self_stack.socks5_port = 11086
                # Hosts MUST still be untouched when proxy stack starts
                assert HOSTS_START_MARKER not in hosts.read_text(encoding="utf-8")
                events.append("stack_start")
                return {"control_port": 18765, "split_tls_port": 18443, "socks5_port": 11086, "degraded": False}

            def _fake_fwd_start(**kwargs):
                # Hosts MUST still be untouched when forwarder starts
                assert HOSTS_START_MARKER not in hosts.read_text(encoding="utf-8")
                events.append("forwarder_start")
                return {"status": "started", "running": True, "pid": 99999}

            def _fake_serve(self_stack):
                # Now hosts MUST be applied and structured JSON skydiving.pid must exist
                assert HOSTS_START_MARKER in hosts.read_text(encoding="utf-8")
                pid_data = json.loads((Path(cfg.routing.state_dir) / "skydiving.pid").read_text(encoding="utf-8"))
                assert pid_data["pid"] == os.getpid()
                assert pid_data["control_port"] == 18765
                assert "shutdown_token" in pid_data
                events.append("serve")
                raise KeyboardInterrupt

            def _fake_stack_stop(self_stack):
                events.append("stack_stop")

            def _fake_fwd_stop(**kwargs):
                events.append("forwarder_stop")
                return {"status": "stopped", "stopped": True}

            def _fake_run(cmd, **kwargs):
                events.append(f"cmd:{cmd[0]}")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("skydiving.lifecycle.ServerStack.start", _fake_stack_start), patch(
                "skydiving.lifecycle.ServerStack.serve_forever", _fake_serve
            ), patch("skydiving.lifecycle.ServerStack.stop", _fake_stack_stop), patch(
                "skydiving.lifecycle.start_forwarder_daemon", side_effect=_fake_fwd_start
            ), patch("skydiving.lifecycle.stop_forwarder", side_effect=_fake_fwd_stop), patch(
                "skydiving.lifecycle.subprocess.run", side_effect=_fake_run
            ):
                res = run_up(cfg, apply=True, platform_name="darwin", start_server=True)

            self.assertTrue(res["served"])
            self.assertTrue(res["auto_rolled_back"])
            self.assertEqual(hosts.read_bytes(), orig)
            route_events = [e for e in events if "openssl" not in e]
            self.assertEqual(route_events[:3], ["stack_start", "forwarder_start", "cmd:pfctl"])
            self.assertIn("serve", route_events)
            self.assertIn("stack_stop", route_events)
            self.assertIn("forwarder_stop", route_events)
            self.assertFalse((Path(cfg.routing.state_dir) / "skydiving.pid").exists())

    def test_up_partial_startup_failure_leaves_hosts_unchanged_and_cleans_up(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            stopped = {"stack": False}

            def _fake_stack_start(self_stack):
                self_stack.control_port = 18765
                self_stack.split_tls_port = 18443
                self_stack.socks5_port = 11086
                return {"control_port": 18765, "split_tls_port": 18443, "socks5_port": 11086, "degraded": False}

            def _fake_stack_stop(self_stack):
                stopped["stack"] = True

            with patch("skydiving.lifecycle.ServerStack.start", _fake_stack_start), patch(
                "skydiving.lifecycle.ServerStack.stop", _fake_stack_stop
            ), patch(
                "skydiving.lifecycle.start_forwarder_daemon",
                return_value={"status": "start_failed", "running": False, "error": "port 443 busy"},
            ):
                res = run_up(cfg, apply=True, platform_name="darwin", start_server=True)

            self.assertEqual(res["status"], "startup_failed")
            self.assertIn("port 443 busy", res["error"])
            self.assertFalse(res["served"])
            self.assertTrue(stopped["stack"])
            self.assertEqual(hosts.read_bytes(), orig)
            self.assertNotIn(HOSTS_START_MARKER, hosts.read_text(encoding="utf-8"))

    def test_down_refuses_unrelated_pid_stops_forwarder_and_runs_rollback_commands(self) -> None:
        import subprocess
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            cfg, hosts = self._cfg(tmp)
            orig = hosts.read_bytes()
            run_up(cfg, apply=True, platform_name="win32", start_server=False)
            pid_file = Path(cfg.routing.state_dir) / "skydiving.pid"
            pid_file.write_text(json.dumps({"pid": 54321, "marker": "skydiving-lifecycle"}), encoding="utf-8")

            ran_cmds: list[list[str]] = []

            def _fake_run(cmd, **kwargs):
                ran_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("skydiving.lifecycle._pid_alive", return_value=True), patch(
                "skydiving.lifecycle._pid_command_line", return_value="/usr/bin/unrelated-service --port 8080"
            ), patch("skydiving.lifecycle.os.kill") as mock_kill, patch(
                "skydiving.lifecycle.stop_forwarder", return_value={"status": "stopped", "stopped": True}
            ) as mock_stop_fwd, patch("skydiving.lifecycle.subprocess.run", side_effect=_fake_run):
                res = run_down(cfg, apply=True, platform_name="win32")

            mock_kill.assert_not_called()
            self.assertEqual(res["process"]["status"], "refused_pid_mismatch")
            self.assertFalse(res["process"]["stopped"])
            mock_stop_fwd.assert_called_once()
            self.assertEqual(res["forwarder"]["status"], "stopped")
            self.assertEqual(hosts.read_bytes(), orig)
            self.assertTrue(any("portproxy" in c and "v4tov4" in c for c in ran_cmds))
            self.assertTrue(any("portproxy" in c and "v6tov4" in c for c in ran_cmds))
            self.assertTrue(any("ipconfig" in c for c in ran_cmds))

    def test_windows_graceful_shutdown_via_loopback_endpoint(self) -> None:
        import threading
        from unittest.mock import patch
        from skydiving.lifecycle import _stop_tracked_pid, _write_pid_record
        from skydiving.server import create_server

        with tempfile.TemporaryDirectory() as tmp:
            cfg, _ = self._cfg(tmp)
            cfg.server.port = 0
            token = "test-shutdown-token-123"
            srv = create_server(cfg, config_path=Path(tmp) / "skydiving.toml", env_path=Path(tmp) / ".env", shutdown_token=token)
            port = int(srv.server_address[1])
            exited = threading.Event()

            def _serve() -> None:
                try:
                    srv.serve_forever()
                finally:
                    srv.server_close()
                    exited.set()

            t = threading.Thread(target=_serve, daemon=True)
            t.start()
            try:
                pf = Path(cfg.routing.state_dir) / "skydiving.pid"
                _write_pid_record(pf, pid=77777, control_host="127.0.0.1", control_port=port, shutdown_token=token)
                with patch("skydiving.lifecycle._pid_alive", side_effect=lambda _pid: not exited.is_set()), patch(
                    "skydiving.lifecycle._pid_command_line", return_value="python.exe -m skydiving up --apply"
                ), patch("skydiving.lifecycle.subprocess.run") as mock_taskkill:
                    res = _stop_tracked_pid(cfg.routing.state_dir, apply=True, platform_name="win32")
                self.assertTrue(exited.wait(timeout=3.0))
                self.assertEqual(res["status"], "stopped")
                self.assertEqual(res["method"], "graceful_shutdown")
                self.assertTrue(res["stopped"])
                mock_taskkill.assert_not_called()
            finally:
                if not exited.is_set():
                    srv.shutdown()
                t.join(timeout=2.0)

    def test_serve_writes_and_cleans_up_structured_pid_file(self) -> None:
        from unittest.mock import patch
        from skydiving.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            cfg, _ = self._cfg(tmp)
            cfg_path = Path(tmp) / "skydiving.toml"
            cfg_path.write_text(
                f'[routing]\nstate_dir = "{Path(cfg.routing.state_dir).as_posix()}"\n'
                f'hosts_file = "{Path(cfg.routing.hosts_file).as_posix()}"\n'
                f'ca_cert_path = "{Path(cfg.routing.ca_cert_path).as_posix()}"\n'
                f'[trace]\ndir = "{Path(cfg.trace.dir).as_posix()}"\n'
                f'[server]\nport = 18765\nsplit_tls_port = 18443\n',
                encoding="utf-8",
            )
            pid_file = Path(cfg.routing.state_dir) / "skydiving.pid"
            seen_pid_payload: dict = {}

            def _fake_serve_forever(self_stack):
                self.assertTrue(pid_file.is_file())
                seen_pid_payload.update(json.loads(pid_file.read_text(encoding="utf-8")))
                raise KeyboardInterrupt

            def _fake_stack_start(self_stack):
                self_stack.control_port = 18765
                self_stack.split_tls_port = 18443
                self_stack.socks5_port = 11086
                return {"control_port": 18765, "split_tls_port": 18443, "socks5_port": 11086, "degraded": False}

            with patch("skydiving.cli.ServerStack.start", _fake_stack_start), patch(
                "skydiving.cli.ServerStack.serve_forever", _fake_serve_forever
            ), patch("skydiving.cli.ServerStack.stop"):
                rc = cli_main(["--config", str(cfg_path), "serve"])

            self.assertEqual(rc, 0)
            self.assertEqual(seen_pid_payload.get("pid"), os.getpid())
            self.assertEqual(seen_pid_payload.get("control_port"), 18765)
            self.assertTrue(seen_pid_payload.get("shutdown_token"))
            self.assertFalse(pid_file.exists())


if __name__ == "__main__":
    unittest.main()
