"""Tests for [realtime] voice config round-trip, .env fallback, doctor, and split_proxy."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from skydiving.config import SkydivingConfig, load_config
from skydiving.doctor import run_doctor
from skydiving.split_proxy import handle_skydive_request
from skydiving.ui import apply_ui_config_update, build_ui_state


class TestRealtimeConfig(unittest.TestCase):
    def test_realtime_toml_roundtrip_and_masked_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            ep = root / ".env"
            cfg = SkydivingConfig()
            with patch.dict(os.environ, {}, clear=False):
                apply_ui_config_update(
                    cfg,
                    {
                        "provider": "custom",
                        "primary_model": "my-model",
                        "base_url": "https://api.example.com/v1",
                        "voice_mode": "webrtc_upstream",
                        "realtime_upstream_url": "https://rt.example.com/realtime/sd",
                        "realtime_api_key": "rt-secret-value-9876",
                    },
                    config_path=cp,
                    env_path=ep,
                )
                os.environ.pop("SKYDIVING_REALTIME_API_KEY", None)

            loaded = load_config(cp, env={})
            self.assertEqual(loaded.realtime.voice_mode, "webrtc_upstream")
            self.assertEqual(loaded.realtime.upstream_url, "https://rt.example.com/realtime/sd")
            self.assertEqual(loaded.realtime.api_key_env, "SKYDIVING_REALTIME_API_KEY")

            st = build_ui_state(loaded, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
            self.assertEqual(st["voice_mode"], "webrtc_upstream")
            self.assertEqual(st["realtime_upstream_url"], "https://rt.example.com/realtime/sd")
            self.assertTrue(st["realtime_api_key_set"])
            self.assertEqual(st["realtime_api_key_hint"], "****9876")
            self.assertNotIn("rt-secret-value-9876", json.dumps(st))

    def test_realtime_key_fallback_and_doctor_boolean_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cp = root / "config" / "skydiving.toml"
            cp.parent.mkdir(parents=True)
            cp.write_text(
                '[dual_model.primary]\nprovider = "custom"\n\n'
                '[realtime]\nvoice_mode = "auto"\nupstream_url = "https://rt.example.com"\n',
                encoding="utf-8",
            )
            (root / ".env").write_text("SKYDIVING_API_KEY=primary-secret-1234\n", encoding="utf-8")
            with patch.dict(os.environ, {}, clear=True):
                cfg = load_config(cp)
                doc = run_doctor(cfg, config_path=cp)
            self.assertTrue(doc["realtime"]["upstream_configured"])
            self.assertTrue(doc["realtime"]["realtime_api_key_configured"])
            self.assertNotIn("primary-secret-1234", json.dumps(doc))

    def test_split_proxy_voice_mode_off_and_auth_header(self) -> None:
        cfg = SkydivingConfig()
        cfg.realtime.voice_mode = "off"
        cfg.realtime.upstream_url = "https://rt.example.com"
        st, _, body, _ = handle_skydive_request(cfg, "POST", "/realtime/sd", {}, b'{"sdp":"v=0"}')
        self.assertEqual(st, 501)
        self.assertEqual(json.loads(body)["error"]["code"], "realtime_voice_disabled")

        cfg.realtime.voice_mode = "webrtc_upstream"
        seen_hdrs: dict[str, str] = {}

        def fake_opener(_ep: str, _b: bytes, hdrs: dict[str, str]):
            seen_hdrs.update(hdrs)
            return 200, "application/json", b'{"type":"answer"}'

        with patch.dict(os.environ, {"SKYDIVING_REALTIME_API_KEY": "rt-bearer-token"}, clear=False):
            st2, _, _, _ = handle_skydive_request(cfg, "POST", "/realtime/sd", {}, b'{"sdp":"v=0"}', realtime_opener=fake_opener)
        self.assertEqual(st2, 200)
        self.assertEqual(seen_hdrs.get("Authorization"), "Bearer rt-bearer-token")

    def test_build_and_parse_realtime_url_presets(self) -> None:
        from skydiving.config import build_realtime_url, parse_realtime_url

        # Beijing workspace ID
        u_cn_id = build_realtime_url("bailian_cn", "llm-abc123", "qwen3.8-omni-flash-realtime")
        self.assertEqual(u_cn_id, "https://llm-abc123.cn-beijing.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.8-omni-flash-realtime")
        self.assertEqual(parse_realtime_url(u_cn_id), {
            "preset": "bailian_cn",
            "host": "llm-abc123.cn-beijing.maas.aliyuncs.com",
            "model": "qwen3.8-omni-flash-realtime",
        })

        # Singapore full host
        u_sg_host = build_realtime_url("bailian_intl", "https://llm-xyz.ap-southeast-1.maas.aliyuncs.com/", "qwen3.5-omni-plus-realtime")
        self.assertEqual(u_sg_host, "https://llm-xyz.ap-southeast-1.maas.aliyuncs.com/api/v1/webrtc/realtime?model=qwen3.5-omni-plus-realtime")
        self.assertEqual(parse_realtime_url(u_sg_host), {
            "preset": "bailian_intl",
            "host": "llm-xyz.ap-southeast-1.maas.aliyuncs.com",
            "model": "qwen3.5-omni-plus-realtime",
        })

        # Custom passthrough
        u_custom = build_realtime_url("custom", "ignored", "ignored", custom_url="https://my-agent.example/realtime/sd")
        self.assertEqual(u_custom, "https://my-agent.example/realtime/sd")
        self.assertEqual(parse_realtime_url(u_custom)["preset"], "custom")


if __name__ == "__main__":
    unittest.main()
