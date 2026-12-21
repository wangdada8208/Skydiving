"""Wave 4 tests: shared bilingual i18n catalog, prefs sync, backend localization,
secondary model control parity, and keyboard accessibility."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from skydiving.config import REALTIME_PRESET_SPECS, SkydivingConfig
from skydiving.doctor import run_skydive_e2e_check
from skydiving.i18n import (
    get_bundle,
    load_catalog,
    load_saved_language,
    localize_realtime_presets,
    normalize_lang,
    parse_accept_language,
    resolve_request_lang,
    save_language,
    t,
)
from skydiving.server import create_server
from skydiving.ui import (
    UI_HTML,
    apply_ui_config_update,
    build_ui_state,
    read_env_file,
    render_ui_html,
    write_toml_config,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _collect_leaf_keys(node: object, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                keys |= _collect_leaf_keys(v, sub)
            else:
                keys.add(sub)
    return keys


class TestSharedI18nCatalog(unittest.TestCase):
    def test_catalog_exists_and_has_zh_en_key_parity(self) -> None:
        self.assertTrue((REPO_ROOT / "src" / "skydiving" / "i18n" / "catalog.json").is_file())
        cat = load_catalog()
        self.assertIn("zh", cat)
        self.assertIn("en", cat)
        zh_keys = _collect_leaf_keys(cat["zh"])
        en_keys = _collect_leaf_keys(cat["en"])
        self.assertEqual(zh_keys, en_keys, f"Mismatched catalog keys: zh-en={zh_keys - en_keys}, en-zh={en_keys - zh_keys}")
        self.assertGreater(len(zh_keys), 150)

    def test_catalog_covers_all_realtime_presets(self) -> None:
        zh_presets = get_bundle("zh")["presets"]
        en_presets = get_bundle("en")["presets"]
        for spec in REALTIME_PRESET_SPECS:
            pid = spec["id"]
            self.assertIn(pid, zh_presets)
            self.assertIn(pid, en_presets)
            self.assertTrue(zh_presets[pid]["label"].strip())
            self.assertTrue(en_presets[pid]["label"].strip())
            self.assertTrue(en_presets[pid]["steps"])

    def test_i18n_helpers_and_prefs_roundtrip(self) -> None:
        self.assertEqual(normalize_lang("en-US"), "en")
        self.assertEqual(normalize_lang("zh_CN"), "zh")
        self.assertEqual(normalize_lang("fr"), "zh")
        self.assertEqual(parse_accept_language("en-US,en;q=0.9,zh-CN;q=0.8"), "en")
        self.assertEqual(parse_accept_language("zh-CN,zh;q=0.9,en;q=0.8"), "zh")
        self.assertIsNone(parse_accept_language(""))

        self.assertEqual(t("backend.primary_model_empty", "en"), "Primary model ID cannot be empty")
        self.assertIn("不能为空", t("backend.primary_model_empty", "zh"))
        self.assertEqual(t("nonexistent.key", "en", default="fallback"), "fallback")

        with tempfile.TemporaryDirectory() as td:
            prefs = Path(td) / "prefs.json"
            with mock.patch.dict(os.environ, {"SKYDIVING_PREFS_FILE": str(prefs)}):
                self.assertIsNone(load_saved_language())
                save_language("en")
                self.assertEqual(load_saved_language(), "en")
                data = json.loads(prefs.read_text(encoding="utf-8"))
                self.assertEqual(data["language"], "en")
                # Precedence: query > prefs > accept-language
                self.assertEqual(resolve_request_lang(query_lang="zh", accept_language="en-US"), "zh")
                self.assertEqual(resolve_request_lang(query_lang=None, accept_language="zh-CN"), "en")
                save_language("zh")
                self.assertEqual(load_saved_language(), "zh")

    def test_default_prefs_path_handles_expanduser_runtime_error(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SKYDIVING_PREFS_FILE", None)
            with mock.patch.object(Path, "expanduser", side_effect=RuntimeError("no home")):
                # Should fall back safely without raising
                from skydiving.i18n import default_prefs_path
                p = default_prefs_path()
                self.assertIsInstance(p, Path)


class TestBackendLocalization(unittest.TestCase):
    def test_apply_ui_config_update_localized_errors_and_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "skydiving.toml"
            env_path = Path(td) / ".env"
            cfg = SkydivingConfig()
            write_toml_config(cfg_path, cfg)

            with self.assertRaises(ValueError) as ctx_en:
                apply_ui_config_update(cfg, {"provider": "nope"}, config_path=cfg_path, env_path=env_path, lang="en")
            self.assertIn("Unknown provider", str(ctx_en.exception))

            with self.assertRaises(ValueError) as ctx_zh:
                apply_ui_config_update(cfg, {"provider": "nope"}, config_path=cfg_path, env_path=env_path, lang="zh")
            self.assertIn("未知服务商", str(ctx_zh.exception))

            # Masked secret warning localized in English & Chinese
            w_en = apply_ui_config_update(
                cfg,
                {"provider": "openai", "primary_model": "gpt-5.4", "api_key": "****1234", "lang": "en"},
                config_path=cfg_path,
                env_path=env_path,
            )
            self.assertTrue(any("Ignored masked" in w for w in w_en), w_en)

            w_zh = apply_ui_config_update(
                cfg,
                {"provider": "openai", "primary_model": "gpt-5.4", "api_key": "****1234", "lang": "zh"},
                config_path=cfg_path,
                env_path=env_path,
            )
            self.assertTrue(any("脱敏" in w for w in w_zh), w_zh)

    def test_build_ui_state_localizes_presets_and_bundles(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / ".env"
            cfg = SkydivingConfig()
            st_en = build_ui_state(
                cfg,
                env_path=env_path,
                trace_stats={},
                pool_stats={},
                route_status={},
                lang="en",
            )
            self.assertEqual(st_en["lang"], "en")
            self.assertIn("zh", st_en["i18n_bundles"])
            self.assertIn("en", st_en["i18n_bundles"])
            self.assertIn("zh", st_en["realtime_presets_by_lang"])
            self.assertIn("en", st_en["realtime_presets_by_lang"])
            custom_en = next(p for p in st_en["realtime_presets"] if p["id"] == "custom")
            self.assertEqual(custom_en["label"], "Custom Endpoint")

            presets_zh = localize_realtime_presets(REALTIME_PRESET_SPECS, "zh")
            custom_zh = next(p for p in presets_zh if p["id"] == "custom")
            self.assertEqual(custom_zh["label"], "自定义端点")

    def test_e2e_diagnostics_localized_en_and_zh(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = SkydivingConfig()
            cfg.routing.state_dir = td
            cfg.routing.ca_cert_path = str(Path(td) / "ca.crt")
            cfg.routing.hosts_file = str(Path(td) / "hosts")

            res_en = run_skydive_e2e_check(cfg, env={}, lang="en")
            res_zh = run_skydive_e2e_check(cfg, env={}, lang="zh")
            self.assertEqual(res_en["lang"], "en")
            self.assertEqual(res_zh["lang"], "zh")
            labels_en = {c["id"]: c["label"] for c in res_en["checks"]}
            labels_zh = {c["id"]: c["label"] for c in res_zh["checks"]}
            self.assertEqual(labels_en["ca_cert"], "Local Root CA")
            self.assertEqual(labels_zh["ca_cert"], "本地根证书")
            self.assertEqual(labels_en["primary_model"], "Primary Text Model")
            self.assertEqual(labels_zh["primary_model"], "主文本模型")


class TestWave4HttpAndUiMarkup(unittest.TestCase):
    def test_ui_html_contains_wave4_i18n_a11y_and_secondary_controls(self) -> None:
        # Language switcher
        self.assertIn('id="langSwitch"', UI_HTML)
        self.assertIn('id="langBtnZh"', UI_HTML)
        self.assertIn('id="langBtnEn"', UI_HTML)

        # Interactive header status pills are <button> controls
        self.assertIn('<button class="pill pill-btn" id="textStatusPill"', UI_HTML)
        self.assertIn('<button class="pill pill-btn" id="voiceStatusPill"', UI_HTML)

        # Secondary model parity controls
        self.assertIn('id="secondaryBaseUrlPreview"', UI_HTML)
        self.assertIn('id="toggleSecondaryKeyBtn"', UI_HTML)
        self.assertIn('id="clearSecondaryKeyBtn"', UI_HTML)

        # Plain-language thinking-level labels (no bare raw enum labels)
        self.assertNotIn('<option value="minimal">minimal</option>', UI_HTML)
        self.assertNotIn('<option value="xhigh">xhigh</option>', UI_HTML)
        self.assertIn("极简思考", UI_HTML)
        self.assertIn("超高思考", UI_HTML)

        # WAI-ARIA roving tabindex & arrow-key tab navigation + focus-visible
        self.assertIn('tabindex="0"', UI_HTML)
        self.assertIn('tabindex="-1"', UI_HTML)
        self.assertIn('e.key === "ArrowRight"', UI_HTML)
        self.assertIn('e.key === "ArrowLeft"', UI_HTML)
        self.assertIn(".seg button:focus-visible", UI_HTML)
        self.assertIn(".choice-card:focus-visible", UI_HTML)
        self.assertIn(".pill-btn:focus-visible", UI_HTML)

        # Server-side render_ui_html respects lang
        en_html = render_ui_html("en")
        self.assertIn('<html lang="en" data-lang="en">', en_html)
        self.assertIn("<title>Skydiving Control Panel</title>", en_html)
        zh_html = render_ui_html("zh")
        self.assertIn('<html lang="zh-CN" data-lang="zh">', zh_html)
        self.assertIn("<title>Skydiving 控制面板</title>", zh_html)

    def test_http_lang_prefs_and_secondary_key_clear_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "skydiving.toml"
            env_path = Path(td) / ".env"
            prefs_path = Path(td) / "prefs.json"
            cfg = SkydivingConfig()
            import socket
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                free_port = sock.getsockname()[1]
            cfg.server.host = "127.0.0.1"
            cfg.server.port = free_port
            cfg.trace.dir = str(Path(td) / "traces")
            cfg.routing.state_dir = str(Path(td) / "state")
            cfg.routing.ca_cert_path = str(Path(td) / "state" / "ca.crt")
            cfg.routing.hosts_file = str(Path(td) / "hosts")
            write_toml_config(cfg_path, cfg)

            with mock.patch.dict(os.environ, {"SKYDIVING_PREFS_FILE": str(prefs_path), "SKYDIVING_ENV_FILE": str(env_path)}):
                srv = create_server(cfg, config_path=cfg_path)
                port = srv.server_address[1]
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                try:
                    base = f"http://127.0.0.1:{port}"

                    # GET /ui?lang=en returns English html lang attribute
                    with urlopen(f"{base}/ui?lang=en") as resp:
                        body = resp.read().decode("utf-8")
                    self.assertIn('<html lang="en" data-lang="en">', body)

                    # POST /skydiving/ui/api/prefs persists language to prefs.json
                    req = Request(
                        f"{base}/skydiving/ui/api/prefs",
                        data=json.dumps({"lang": "en"}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urlopen(req) as resp:
                        res = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(res["ok"])
                    self.assertEqual(res["language"], "en")
                    self.assertEqual(load_saved_language(), "en")

                    # Non-loopback Origin is rejected with 403
                    bad_req = Request(
                        f"{base}/skydiving/ui/api/prefs",
                        data=json.dumps({"lang": "zh"}).encode("utf-8"),
                        headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                        method="POST",
                    )
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(bad_req)
                    self.assertEqual(ctx.exception.code, 403)

                    # Secondary API key set & clear roundtrip
                    set_req = Request(
                        f"{base}/skydiving/ui/api/config",
                        data=json.dumps({
                            "dual_model_enabled": True,
                            "secondary_provider": "deepseek",
                            "secondary_model": "deepseek-chat",
                            "secondary_api_key": "sk-sec-test-12345678",
                            "lang": "en",
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urlopen(set_req) as resp:
                        st1 = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(st1["secondary_api_key_set"])
                    self.assertEqual(st1["secondary_api_key_hint"], "****5678")
                    self.assertEqual(read_env_file(env_path).get("DEEPSEEK_API_KEY"), "sk-sec-test-12345678")

                    clr_req = Request(
                        f"{base}/skydiving/ui/api/config",
                        data=json.dumps({
                            "secondary_provider": "deepseek",
                            "clear_secondary_api_key": True,
                            "lang": "en",
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urlopen(clr_req) as resp:
                        st2 = json.loads(resp.read().decode("utf-8"))
                    self.assertFalse(st2["secondary_api_key_set"])
                    self.assertNotIn("DEEPSEEK_API_KEY", read_env_file(env_path))
                finally:
                    os.environ.pop("DEEPSEEK_API_KEY", None)
                    srv.shutdown()
                    srv.server_close()


class TestTrayScriptsWave4(unittest.TestCase):
    def test_macos_menubar_uses_shared_catalog_and_localized_alerts(self) -> None:
        swift_src = (REPO_ROOT / "scripts" / "skydiving_menubar.swift").read_text(encoding="utf-8")
        self.assertIn("loadSharedCatalog", swift_src)
        self.assertIn("catalog.json", swift_src)
        self.assertIn('self.tr("ok", "确定", "OK")', swift_src)
        self.assertNotIn('alert.addButton(withTitle: "OK")', swift_src)
        self.assertIn("let savedLang = loadSavedLanguage()", swift_src)

    def test_windows_tray_preserves_bom_uses_catalog_and_localized_titles(self) -> None:
        ps_path = REPO_ROOT / "scripts" / "Skydiving_Tray.ps1"
        raw = ps_path.read_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "Skydiving_Tray.ps1 must retain UTF-8 BOM")
        ps_src = raw.decode("utf-8-sig")
        self.assertIn("Load-I18nCatalog", ps_src)
        self.assertIn("catalog.json", ps_src)
        self.assertIn('TR "update_title" "Skydiving 更新" "Skydiving Update"', ps_src)
        self.assertIn('TR "error_title" "Skydiving 错误" "Skydiving Error"', ps_src)
        self.assertNotIn('MessageBox]::Show($msg, "Skydiving Update"', ps_src)
        self.assertNotIn(', "Skydiving Error",', ps_src)
        self.assertIn("$menu.Add_Opening({ Update-MenuFromState })", ps_src)


if __name__ == "__main__":
    unittest.main()
