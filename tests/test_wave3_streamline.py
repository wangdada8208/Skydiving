from __future__ import annotations

import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from skydiving.cli import build_parser, main
from skydiving.config import SkydivingConfig
from skydiving.lifecycle import initialize_local_workspace
from skydiving.server import create_server
from skydiving.ui import UI_HTML, build_ui_state

ROOT = Path(__file__).resolve().parents[1]


class TestWave3Streamline(unittest.TestCase):
    def test_cli_defaults_to_ui_and_reuses_healthy_panel(self) -> None:
        parser = build_parser()
        args = parser.parse_args([])
        self.assertIsNone(args.command)

        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "skydiving.toml"
            cfg_path.write_text((ROOT / "config" / "skydiving.example.toml").read_text(encoding="utf-8"), encoding="utf-8")
            opened: list[str] = []
            with patch("skydiving.cli._is_control_panel_running", return_value=True), patch(
                "skydiving.cli.webbrowser.open", side_effect=lambda u: opened.append(u)
            ), patch("skydiving.cli.ServerStack") as mock_stack:
                rc = main(["--config", str(cfg_path)])
            self.assertEqual(rc, 0)
            mock_stack.assert_not_called()
            self.assertEqual(len(opened), 1)
            self.assertTrue(opened[0].endswith("/ui"))

    def test_initialize_local_workspace_creates_config_and_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = SkydivingConfig()
            cfg.routing.state_dir = str(Path(td) / "state")
            cfg.trace.dir = str(Path(td) / "logs" / "traces")
            cfg.routing.ca_cert_path = str(Path(td) / "certs" / "skydiving-ca.pem")
            cfg_dir = Path(td) / "cfg"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            (cfg_dir / "skydiving.example.toml").write_text(
                (ROOT / "config" / "skydiving.example.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            cfg_p = cfg_dir / "skydiving.toml"
            res = initialize_local_workspace(cfg, config_path=cfg_p)
            self.assertEqual(res["status"], "initialized")
            self.assertTrue(cfg_p.is_file())
            self.assertTrue(Path(cfg.routing.state_dir).is_dir())
            self.assertTrue(Path(cfg.trace.dir).is_dir())
            self.assertTrue(Path(cfg.routing.ca_cert_path).parent.is_dir())
            self.assertEqual(len(res["created_dirs"]), 3)

            # Idempotent second call
            res2 = initialize_local_workspace(cfg, config_path=cfg_p)
            self.assertEqual(res2["created_dirs"], [])

    def test_control_panel_lifecycle_endpoints_and_csrf_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = SkydivingConfig()
            cfg.server.port = 0
            cfg.routing.hosts_file = str(Path(td) / "hosts")
            cfg.routing.state_dir = str(Path(td) / "state")
            cfg.routing.ca_cert_path = str(Path(td) / "certs" / "skydiving-ca.pem")
            cfg_p = Path(td) / "skydiving.toml"
            env_p = Path(td) / ".env"
            srv = create_server(cfg, config_path=cfg_p, env_path=env_p)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Cross-origin CSRF rejected on new lifecycle endpoints
                for ep in (
                    "/skydiving/ui/api/setup-init",
                    "/skydiving/ui/api/ca-trust",
                    "/skydiving/ui/api/routing/start",
                    "/skydiving/ui/api/routing/stop",
                ):
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST",
                        ep,
                        body=b"{}",
                        headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                    )
                    resp = conn.getresponse()
                    resp.read()
                    conn.close()
                    self.assertEqual(resp.status, 403, f"CSRF must reject {ep}")

                # 2. Loopback /setup-init succeeds unprivileged
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request(
                    "POST",
                    "/skydiving/ui/api/setup-init",
                    body=b"{}",
                    headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                )
                resp = conn.getresponse()
                data = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(data["status"], "initialized")
                self.assertTrue(Path(cfg.routing.state_dir).is_dir())

                # 3. /ca-trust delegates to setup_ca_for_ui
                with patch(
                    "skydiving.lifecycle.setup_ca_for_ui",
                    return_value={"ok": True, "status": "trusted", "trusted": True, "ca_cert": str(cfg.routing.ca_cert_path)},
                ) as mock_ca:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST",
                        "/skydiving/ui/api/ca-trust",
                        body=json.dumps({"scope": "user"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                    )
                    resp = conn.getresponse()
                    ca_data = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(ca_data["status"], "trusted")
                    mock_ca.assert_called_once()

                # 4. /routing/start and /routing/stop delegate to lifecycle helpers
                with patch(
                    "skydiving.lifecycle.start_routing_for_ui",
                    return_value={"ok": True, "status": "applied", "routed": True},
                ) as mock_start, patch(
                    "skydiving.lifecycle.stop_routing_for_ui",
                    return_value={"ok": True, "status": "rolled_back", "routed": False},
                ) as mock_stop:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST",
                        "/skydiving/ui/api/routing/start",
                        body=b"{}",
                        headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                    )
                    r1 = conn.getresponse()
                    d1 = json.loads(r1.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(r1.status, 200)
                    self.assertTrue(d1["routed"])
                    mock_start.assert_called_once()

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    conn.request(
                        "POST",
                        "/skydiving/ui/api/routing/stop",
                        body=b"{}",
                        headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                    )
                    r2 = conn.getresponse()
                    d2 = json.loads(r2.read().decode("utf-8"))
                    conn.close()
                    self.assertEqual(r2.status, 200)
                    self.assertFalse(d2["routed"])
                    mock_stop.assert_called_once()
            finally:
                srv.shutdown()
                srv.server_close()

    def test_ui_html_deep_link_and_guided_routing_controls(self) -> None:
        html = UI_HTML
        for marker in (
            "routingControlPill",
            "caTrustBtn",
            "startRoutingBtn",
            "stopRoutingBtn",
            "/skydiving/ui/api/ca-trust",
            "/skydiving/ui/api/routing/start",
            "/skydiving/ui/api/routing/stop",
            "applyHashTab",
            "hashchange",
            "URLSearchParams",
        ):
            self.assertIn(marker, html)

        with tempfile.TemporaryDirectory() as td:
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(Path(td) / "missing-ca.pem")
            st = build_ui_state(cfg, env_path=Path(td) / ".env", trace_stats={}, pool_stats={}, route_status={})
            self.assertIn("ca_exists", st)
            self.assertFalse(st["ca_exists"])

    def test_build_ui_state_handles_missing_home_env_and_expanduser_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = "~/.skydiving/certs/skydiving-ca.pem"
            cfg_p = Path(td) / "skydiving.toml"
            env_p = Path(td) / ".env"

            # 1. Clearing os.environ (removes HOME / USERPROFILE as in Windows CI tests)
            with patch.dict(os.environ, {}, clear=True):
                st = build_ui_state(cfg, config_path=cfg_p, env_path=env_p, trace_stats={}, pool_stats={}, route_status={})
            self.assertIn("ca_exists", st)
            self.assertIsInstance(st["ca_exists"], bool)

            # 2. Explicitly simulate Windows pathlib RuntimeError("Could not determine home directory.") for ~/ paths
            orig_expanduser = Path.expanduser

            def _win_expanduser(path_obj: Path) -> Path:
                if str(path_obj).startswith("~"):
                    raise RuntimeError("Could not determine home directory.")
                return orig_expanduser(path_obj)

            with patch.dict(os.environ, {}, clear=True), patch.object(Path, "expanduser", _win_expanduser):
                st2 = build_ui_state(cfg, config_path=cfg_p, env_path=env_p, trace_stats={}, pool_stats={}, route_status={})
            self.assertFalse(st2["ca_exists"])

    def test_macos_menubar_top_level_row_budget_and_bindings(self) -> None:
        swift = (ROOT / "scripts" / "skydiving_menubar.swift").read_text(encoding="utf-8")
        # Extract rebuildMenu() body and count top-level menu.addItem calls
        m = re.search(r"func rebuildMenu\(\)\s*\{(.*?)\n    \}", swift, re.DOTALL)
        self.assertIsNotNone(m, "rebuildMenu() not found")
        body = m.group(1)
        top_level_adds = re.findall(r"\bmenu\.addItem\(", body)
        self.assertLessEqual(len(top_level_adds), 10, f"Too many top-level NSMenu rows: {len(top_level_adds)}")
        self.assertGreaterEqual(len(top_level_adds), 6)
        self.assertIn('keyEquivalent: ","', body)
        self.assertIn('keyEquivalent: "d"', body)
        self.assertIn("advMenuItem", body)
        # No native settings form left behind
        for retired in ("SettingsWindowController", "kVoicePresetKeys", "buildPresetURL", "kProviders"):
            self.assertNotIn(retired, swift)

        # Every local #selector(foo) must resolve unambiguously to a single @objc func foo(
        for sel in sorted(set(re.findall(r"#selector\(([^)]+)\)", swift))):
            if "." in sel:
                continue
            name = sel.split("(")[0].strip()
            all_decls = re.findall(
                rf"^\s*(?:@objc\s+)?(?:private\s+|fileprivate\s+|internal\s+|public\s+)?func\s+{re.escape(name)}\s*\(",
                swift,
                re.M,
            )
            objc_decls = re.findall(
                rf"^\s*@objc\s+(?:private\s+|fileprivate\s+|internal\s+|public\s+)?func\s+{re.escape(name)}\s*\(",
                swift,
                re.M,
            )
            self.assertEqual(
                len(all_decls),
                1,
                f"#selector({sel}) is ambiguous or missing in skydiving_menubar.swift: found {len(all_decls)} declarations",
            )
            self.assertEqual(len(objc_decls), 1, f"#selector({sel}) target must be marked @objc")

    def test_windows_tray_non_blocking_menu_and_doctor_default_config(self) -> None:
        ps1 = (ROOT / "scripts" / "Skydiving_Tray.ps1").read_text(encoding="utf-8-sig")
        # $menu.Add_Opening must only invoke Update-MenuFromState (cached state, zero blocking I/O)
        self.assertIn("$menu.Add_Opening({ Update-MenuFromState })", ps1)
        self.assertIn("[hashtable]::Synchronized", ps1)
        self.assertIn("Start-UnifiedConnectAsync", ps1)
        self.assertIn("New-StatusIcon", ps1)
        self.assertIn("Set-NotifyTooltip", ps1)

        doc_ps1 = (ROOT / "scripts" / "doctor_windows.ps1").read_text(encoding="utf-8")
        self.assertIn('$env:APPDATA', doc_ps1)
        self.assertIn('Skydiving\\skydiving.toml', doc_ps1)
        self.assertIn('config\\skydiving.example.toml', doc_ps1)

        rel_yml = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn('scripts\\Skydiving.cmd', rel_yml)
        self.assertIn('$pkg/Skydiving.cmd', rel_yml)


if __name__ == "__main__":
    unittest.main()
