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
        for name in ("Skydiving.command", "Start_Skydiving.command", "Stop_Skydiving.command", "Skydiving_Tray.command"):
            p = sdir / name
            self.assertTrue(p.is_file(), name)
            self.assertTrue(os.access(p, os.X_OK), f"{name} must be executable")
        primary_cmd = (sdir / "Skydiving.cmd").read_text(encoding="utf-8")
        start_cmd = (sdir / "Start_Skydiving.cmd").read_text(encoding="utf-8")
        stop_cmd = (sdir / "Stop_Skydiving.cmd").read_text(encoding="utf-8")
        self.assertIn("-m skydiving ui", primary_cmd)
        self.assertIn("Skydiving.cmd", start_cmd)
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

    def test_write_pid_record_falls_back_on_permission_error_and_stop_cleans_up(self) -> None:
        import io
        import stat
        from unittest.mock import patch
        from skydiving.lifecycle import (
            _fallback_pid_file,
            _remove_pid_file,
            _stop_tracked_pid,
            _write_pid_record,
            read_lifecycle_pid_record,
        )

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "root-owned-state"
            state_dir.mkdir(parents=True, exist_ok=True)
            primary_pf = state_dir / "skydiving.pid"
            fallback_pf = _fallback_pid_file(state_dir)
            _remove_pid_file(fallback_pf)

            real_mkstemp = tempfile.mkstemp

            def _deny_primary_mkstemp(*args, **kwargs):
                d = kwargs.get("dir")
                if d is not None and Path(d).resolve(strict=False) == state_dir.resolve(strict=False):
                    raise PermissionError(13, "Permission denied", str(state_dir / ".skydiving.pid.skydiving.tmp"))
                return real_mkstemp(*args, **kwargs)

            stderr_buf = io.StringIO()
            try:
                with patch("skydiving.lifecycle.tempfile.mkstemp", side_effect=_deny_primary_mkstemp), patch(
                    "sys.stderr", stderr_buf
                ):
                    rec = _write_pid_record(
                        primary_pf,
                        pid=88888,
                        control_host="127.0.0.1",
                        control_port=18765,
                        shutdown_token="tok-fallback",
                    )

                self.assertTrue(rec["fallback_used"])
                self.assertEqual(Path(rec["pid_file"]), fallback_pf)
                self.assertFalse(primary_pf.exists())
                self.assertTrue(fallback_pf.is_file())
                self.assertIn("WARNING:", stderr_buf.getvalue())
                self.assertIn(str(state_dir), stderr_buf.getvalue())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(fallback_pf.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(fallback_pf.parent.stat().st_mode), 0o700)

                found_pf, found_rec = read_lifecycle_pid_record(state_dir)
                self.assertEqual(found_pf, fallback_pf)
                assert found_rec is not None
                self.assertEqual(found_rec["pid"], 88888)
                self.assertEqual(found_rec["shutdown_token"], "tok-fallback")

                with patch("skydiving.lifecycle._pid_alive", return_value=False):
                    stop_res = _stop_tracked_pid(state_dir, apply=True, platform_name="darwin")
                self.assertEqual(stop_res["status"], "stale_pid")
                self.assertEqual(Path(stop_res["pid_file"]), fallback_pf)
                self.assertFalse(fallback_pf.exists())
            finally:
                _remove_pid_file(fallback_pf)

    def test_serve_survives_unwritable_primary_state_dir_with_fallback_pid(self) -> None:
        import io
        from unittest.mock import patch
        from skydiving.cli import main as cli_main
        from skydiving.lifecycle import _fallback_pid_file, _remove_pid_file

        with tempfile.TemporaryDirectory() as tmp:
            cfg, _ = self._cfg(tmp)
            state_dir = Path(cfg.routing.state_dir)
            state_dir.mkdir(parents=True, exist_ok=True)
            fallback_pf = _fallback_pid_file(state_dir)
            _remove_pid_file(fallback_pf)

            cfg_path = Path(tmp) / "skydiving.toml"
            cfg_path.write_text(
                f'[routing]\nstate_dir = "{state_dir.as_posix()}"\n'
                f'hosts_file = "{Path(cfg.routing.hosts_file).as_posix()}"\n'
                f'ca_cert_path = "{Path(cfg.routing.ca_cert_path).as_posix()}"\n'
                f'[trace]\ndir = "{Path(cfg.trace.dir).as_posix()}"\n'
                f'[server]\nport = 18765\nsplit_tls_port = 18443\n',
                encoding="utf-8",
            )

            real_mkstemp = tempfile.mkstemp

            def _deny_primary_mkstemp(*args, **kwargs):
                d = kwargs.get("dir")
                if d is not None and Path(d).resolve(strict=False) == state_dir.resolve(strict=False):
                    raise PermissionError(13, "Permission denied", str(state_dir / ".skydiving.pid.skydiving.tmp"))
                return real_mkstemp(*args, **kwargs)

            seen_payload: dict = {}

            def _fake_serve_forever(self_stack):
                self.assertTrue(fallback_pf.is_file())
                seen_payload.update(json.loads(fallback_pf.read_text(encoding="utf-8")))
                raise KeyboardInterrupt

            def _fake_stack_start(self_stack):
                self_stack.control_port = 18765
                self_stack.split_tls_port = 18443
                self_stack.socks5_port = 11086
                return {"control_port": 18765, "split_tls_port": 18443, "socks5_port": 11086, "degraded": False}

            stderr_buf = io.StringIO()
            try:
                with patch("skydiving.lifecycle.tempfile.mkstemp", side_effect=_deny_primary_mkstemp), patch(
                    "skydiving.cli.ServerStack.start", _fake_stack_start
                ), patch("skydiving.cli.ServerStack.serve_forever", _fake_serve_forever), patch(
                    "skydiving.cli.ServerStack.stop"
                ), patch("sys.stderr", stderr_buf):
                    rc = cli_main(["--config", str(cfg_path), "serve"])

                self.assertEqual(rc, 0)
                self.assertEqual(seen_payload.get("pid"), os.getpid())
                self.assertEqual(seen_payload.get("control_port"), 18765)
                self.assertFalse(fallback_pf.exists())
                self.assertIn("WARNING:", stderr_buf.getvalue())
            finally:
                _remove_pid_file(fallback_pf)

    def test_restore_user_ownership_handles_sudo_env_real_user_and_windows_noop(self) -> None:
        from types import SimpleNamespace
        from unittest.mock import patch
        from skydiving.platform_ops import resolve_invoking_user_ids, restore_user_ownership

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / "state"
            state.mkdir()
            pid_f = state / "skydiving.pid"
            pid_f.write_text("{}", encoding="utf-8")

            # Windows / non-POSIX must always be a safe no-op
            with patch("skydiving.platform_ops._is_posix", return_value=False):
                self.assertIsNone(resolve_invoking_user_ids({"SUDO_UID": "501", "SUDO_GID": "20"}))
                self.assertFalse(restore_user_ownership(state, recursive=True, env={"SUDO_UID": "501", "SUDO_GID": "20"}))

            # Non-root POSIX must also be a no-op
            with patch("skydiving.platform_ops._is_posix", return_value=True), patch(
                "skydiving.platform_ops.os.geteuid", return_value=501, create=True
            ):
                self.assertIsNone(resolve_invoking_user_ids({"SUDO_UID": "501", "SUDO_GID": "20"}))

            # Root POSIX with SUDO_UID/SUDO_GID restores ownership recursively
            chowned: list[tuple[Path, int, int]] = []

            def _fake_chown(p, uid, gid):
                chowned.append((Path(p), uid, gid))

            with patch("skydiving.platform_ops._is_posix", return_value=True), patch(
                "skydiving.platform_ops.os.geteuid", return_value=0, create=True
            ), patch("skydiving.platform_ops.os.chown", side_effect=_fake_chown, create=True):
                self.assertEqual(resolve_invoking_user_ids({"SUDO_UID": "501", "SUDO_GID": "20"}), (501, 20))
                self.assertIsNone(resolve_invoking_user_ids({"SUDO_USER": "root"}))
                ok = restore_user_ownership(state, recursive=True, env={"SUDO_UID": "501", "SUDO_GID": "20"})
                self.assertTrue(ok)
                chowned_paths = {p for p, u, g in chowned if (u, g) == (501, 20)}
                self.assertIn(state, chowned_paths)
                self.assertIn(pid_f, chowned_paths)

            # Root POSIX with SKYDIVING_REAL_USER resolves via pwd.getpwnam
            fake_pwd = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=502, pw_gid=20) if name == "wangdada" else None)
            with patch("skydiving.platform_ops._is_posix", return_value=True), patch(
                "skydiving.platform_ops.os.geteuid", return_value=0, create=True
            ), patch.dict(sys.modules, {"pwd": fake_pwd}):
                self.assertEqual(resolve_invoking_user_ids({"SKYDIVING_REAL_USER": "wangdada"}), (502, 20))

    def test_ensure_config_file_auto_detects_exported_keys_and_ollama(self) -> None:
        from unittest.mock import patch
        from skydiving.config import load_config
        from skydiving.lifecycle import detect_available_provider, ensure_config_file

        example_src = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / "config"
            cfg_dir.mkdir()
            (cfg_dir / "skydiving.example.toml").write_text(example_src.read_text(encoding="utf-8"), encoding="utf-8")
            target = cfg_dir / "skydiving.toml"

            # 1. Exported OPENAI_API_KEY auto-selects openai + gpt-5.4 without writing key to TOML
            created = ensure_config_file(
                str(target),
                env={"OPENAI_API_KEY": "sk-autodetect-secret-9999"},
                probe_ollama=False,
            )
            self.assertEqual(created, str(target))
            raw_toml = target.read_text(encoding="utf-8")
            self.assertNotIn("sk-autodetect-secret-9999", raw_toml)
            cfg = load_config(target, env={})
            self.assertEqual(cfg.dual_model.primary.provider, "openai")
            self.assertEqual(cfg.dual_model.primary.model, "gpt-5.4")
            self.assertEqual(cfg.realtime.voice_mode, "off")

            # 2. Placeholder key is ignored; local Ollama fallback selects ollama + detected model
            target.unlink()
            with patch("skydiving.lifecycle._probe_local_ollama", return_value="llama3.2:latest"):
                detected = detect_available_provider(env={"OPENAI_API_KEY": "sk-replace-me"}, probe_ollama=True)
                self.assertEqual(detected, ("ollama", "llama3.2:latest"))
                ensure_config_file(str(target), env={"OPENAI_API_KEY": "sk-replace-me"}, probe_ollama=True)
            cfg_ol = load_config(target, env={})
            self.assertEqual(cfg_ol.dual_model.primary.provider, "ollama")
            self.assertEqual(cfg_ol.dual_model.primary.model, "llama3.2:latest")


if __name__ == "__main__":
    unittest.main()
