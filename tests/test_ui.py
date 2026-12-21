import http.client
import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.server import create_server


class TestControlPanelUI(unittest.TestCase):
    def _start(self, tmp: str):
        root = Path(tmp)
        cfg = SkydivingConfig()
        cfg.server.host = "127.0.0.1"
        cfg.server.port = 0
        cfg.trace.dir = str(root / "traces")
        cfg.routing.state_dir = str(root / "state")
        cfg.routing.hosts_file = str(root / "hosts")
        cfg_file = root / "skydiving.toml"
        env_file = root / ".env"
        srv = create_server(cfg, config_path=cfg_file, env_path=env_file)
        port = srv.server_address[1]
        cfg.server.port = port
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, port, cfg_file, env_file

    def test_ui_html_offline_and_provider_agnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv, port, _, _ = self._start(tmp)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/ui")
                resp = conn.getresponse()
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("text/html", resp.getheader("Content-Type", ""))
                self.assertIn("Skydiving 控制面板", html)
                self.assertNotIn("cdn.", html)
                self.assertNotIn("gemini-4-neon", html)
                self.assertNotIn("gemini-helium", html)
                # Wave 1 usability structure checks
                for marker in (
                    'id="providerPresetGrid"',
                    'id="primaryModelChips"',
                    'id="toggleBaseUrlBtn"',
                    'id="baseUrlWrap"',
                    'id="apiKeyRow"',
                    'id="voiceConfigFields"',
                    'id="voiceOffSummary"',
                    'id="voiceTechDetails"',
                    "voicePresetDrafts",
                    "providerModelDrafts",
                    "prefers-reduced-motion",
                ):
                    self.assertIn(marker, html, f"missing UI marker: {marker}")

                # Wave 2 UI safety, scoped updates & unified Ops diagnostics checks
                for marker in (
                    'id="confirmModal"',
                    'role="dialog"',
                    'aria-modal="true"',
                    'id="dirtyBadgeText"',
                    'id="dirtyBadgeVoice"',
                    'id="discardTextBtn"',
                    'id="discardVoiceBtn"',
                    'id="opsTechDetails"',
                    'id="opsHealthBanner"',
                    'id="opsActionBanner"',
                    'class="ops-status-strip"',
                    'id="statPrimary"',
                    'id="statVoice"',
                    'id="statRoute"',
                    "dirtyTabs",
                    "syncDirtyState",
                    "beforeunload",
                    "withButtonLoading",
                    "confirmAction",
                    "renderTextPanel",
                    "renderVoicePanel",
                    "renderOpsPanel",
                ):
                    self.assertIn(marker, html, f"missing Wave 2 UI marker: {marker}")
                # Unified Ops tab must not render a duplicate doctor button
                self.assertNotIn('id="doctorBtn"', html)

                # Verify /skydiving/ui/api/state exposes default_model and recommended_models
                conn.request("GET", "/skydiving/ui/api/state")
                r_st = conn.getresponse()
                st = json.loads(r_st.read().decode("utf-8"))
                self.assertEqual(r_st.status, 200)
                by_name = {p["name"]: p for p in st["providers"]}
                for pname in ("openai", "anthropic", "gemini", "deepseek", "qwen", "kimi", "ollama"):
                    self.assertTrue(by_name[pname].get("default_model"), f"{pname} missing default_model in UI state")
                    self.assertTrue(by_name[pname].get("recommended_models"), f"{pname} missing recommended_models in UI state")
            finally:
                conn.close()
                srv.shutdown()
                srv.server_close()

    def test_config_update_masks_secret_and_blocks_cross_origin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            srv, port, cfg_file, env_file = self._start(tmp)
            secret = "sk-testsecret9876543210"
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                # Non-loopback Origin MUST be rejected with 403
                conn.request(
                    "POST", "/skydiving/ui/api/config",
                    body=b'{"primary_model":"x"}',
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                r_bad = conn.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 403)
                conn.close()

                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                payload = json.dumps({
                    "provider": "openai",
                    "base_url": "https://api.openai.com/v1",
                    "primary_model": "my-custom-model",
                    "api_key": secret,
                    "dual_model_enabled": False,
                }).encode("utf-8")
                conn.request(
                    "POST", "/skydiving/ui/api/config",
                    body=payload,
                    headers={"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"},
                )
                r_ok = conn.getresponse()
                d_ok = json.loads(r_ok.read().decode("utf-8"))
                self.assertEqual(r_ok.status, 200)
                self.assertTrue(d_ok["api_key_set"])
                self.assertEqual(d_ok["api_key_hint"], "****3210")
                self.assertNotIn(secret, json.dumps(d_ok))
                self.assertTrue(cfg_file.is_file())
                self.assertTrue(env_file.is_file())
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(env_file.stat().st_mode), 0o600)

                # GET state must NEVER leak raw secret
                conn.request("GET", "/skydiving/ui/api/state")
                r_st = conn.getresponse()
                st = r_st.read().decode("utf-8")
                self.assertEqual(r_st.status, 200)
                self.assertNotIn(secret, st)

                # Doctor endpoint
                conn.request("POST", "/skydiving/ui/api/doctor", body=b"{}", headers={"Content-Type": "application/json"})
                r_doc = conn.getresponse()
                doc = json.loads(r_doc.read().decode("utf-8"))
                self.assertEqual(r_doc.status, 200)
                self.assertEqual(doc["status"], "ok")
            finally:
                os.environ.pop("OPENAI_API_KEY", None)
                conn.close()
                srv.shutdown()
                srv.server_close()

    def test_tray_and_menubar_scripts_structure(self) -> None:
        sdir = Path(__file__).resolve().parents[1] / "scripts"
        ps1 = (sdir / "Skydiving_Tray.ps1").read_text(encoding="utf-8-sig")
        swift = (sdir / "skydiving_menubar.swift").read_text(encoding="utf-8")
        # Both trays retire duplicated native settings forms and open the Web Control Panel (/ui?lang=...)
        self.assertNotIn("Show-SettingsDialog", ps1)
        self.assertNotIn("$VoicePresetKeys", ps1)
        self.assertNotIn("Build-VoicePresetUrl", ps1)
        self.assertNotIn("Invoke-SkydivingPy", ps1)
        self.assertIn("/ui?lang=", ps1)
        self.assertIn("#ops", ps1)
        self.assertIn("http://127.0.0.1:\\(port)/ui", swift)
        self.assertIn("?lang=\\(lang)", swift)
        self.assertIn("openControlPanel", swift)
        self.assertNotIn("SettingsWindowController", swift)
        self.assertNotIn("kVoicePresetKeys", swift)
        self.assertNotIn("buildPresetURL", swift)
        # Bilingual labels + language switcher in both trays
        for label in ("Open Control Panel", "打开控制面板", "Check for Updates", "检查更新", "Language", "Advanced", "高级"):
            self.assertIn(label, ps1)
            self.assertIn(label, swift)
        self.assertIn("NSMenuDelegate", swift)
        self.assertIn("forwarder start", swift)
        self.assertIn("forwarder stop", swift)
        self.assertIn("add-trusted-cert", swift)
        self.assertIn("verify-cert", swift)
        self.assertIn("trustCAInteractively", swift)
        self.assertIn("resolveUserLoginKeychain", swift)
        self.assertIn("combineShellOutput", swift)
        self.assertIn("stripANSIEscapes", swift)
        self.assertIn("showTrustIncompleteAlert", swift)
        # Regression guard: never run `security add-trusted-cert` inside osascript `runAdminShell`
        # (which triggers `SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible.`).
        self.assertNotIn("runAdminShell(trustCmd)", swift)
        self.assertNotIn("|| /usr/bin/security add-trusted-cert", swift)
        self.assertIn("openServiceLog", swift)
        self.assertIn("elevatedUserEnvExport", swift)
        self.assertIn("ownershipRepairShellSnippet", swift)
        self.assertIn("SKYDIVING_REAL_USER", swift)
        self.assertIn("/usr/sbin/chown -R", swift)
        self.assertTrue((sdir / "Skydiving_Tray.ps1").read_bytes().startswith(b"\xef\xbb\xbf"))
        self.assertIn("System.Windows.Forms.Form", ps1)
        self.assertIn("[powershell]::Create()", ps1)
        self.assertIn("BeginInvoke()", ps1)
        self.assertEqual(ps1.count("{"), ps1.count("}"))
        self.assertEqual(swift.count("{"), swift.count("}"))
        self.assertTrue((sdir / "Start_Tray.cmd").is_file())
        self.assertTrue((sdir / "Skydiving_Tray.command").is_file())


if __name__ == "__main__":
    unittest.main()
