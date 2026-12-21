import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ConfigError, SkydivingConfig, load_config


class TestConfig(unittest.TestCase):
    def test_default_provider_agnostic_settings(self) -> None:
        cfg = SkydivingConfig()
        warnings = cfg.validate()
        self.assertTrue(any("api.example.com" in w for w in warnings), warnings)
        self.assertTrue(any("your-primary-model" in w for w in warnings), warnings)
        self.assertFalse(cfg.dual_model.enabled)
        self.assertEqual(cfg.dual_model.primary.provider, "custom")
        self.assertEqual(cfg.dual_model.primary.model, "your-primary-model")
        self.assertIsNone(cfg.dual_model.primary.thinking_level)
        self.assertEqual(cfg.dual_model.secondary.provider, "custom")
        self.assertEqual(cfg.dual_model.secondary.model, "your-secondary-model")
        self.assertIsNone(cfg.dual_model.secondary.thinking_level)

        # A real non-placeholder configuration validates with zero warnings
        cfg.dual_model.primary.provider = "openai"
        cfg.dual_model.primary.model = "gpt-5.4"
        self.assertEqual(cfg.validate(), [])

    def test_builtin_provider_defaults_and_example_toml(self) -> None:
        from skydiving.config import PROVIDER_MODEL_SUGGESTIONS, default_providers

        provs = default_providers()
        for name in ("openai", "anthropic", "gemini", "deepseek", "qwen", "kimi", "ollama"):
            self.assertTrue(provs[name].default_model, f"{name} should have a non-empty default_model")
            self.assertTrue(PROVIDER_MODEL_SUGGESTIONS.get(name), f"{name} should have recommended model chips")

        example = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"
        cfg = load_config(example, env={})
        self.assertEqual(cfg.realtime.voice_mode, "off")
        for name in ("openai", "anthropic", "gemini", "deepseek", "qwen", "kimi", "ollama"):
            self.assertTrue(cfg.providers[name].default_model, f"example toml {name} missing default_model")

    def test_placeholder_helpers_and_plain_voice_preset_copy(self) -> None:
        from skydiving.config import (
            REALTIME_PRESET_SPECS,
            is_placeholder_model,
            is_placeholder_secret,
            is_placeholder_url,
        )

        for bad_secret in ("", "sk-replace-me", "replace-me", "replace_me", "your_api_key_here", "<api-key>", "sk-your-key"):
            self.assertTrue(is_placeholder_secret(bad_secret), bad_secret)
        self.assertFalse(is_placeholder_secret("sk-proj-realkey1234567890"))

        for bad_url in ("", "https://api.example.com/v1", "https://example.com/v1"):
            self.assertTrue(is_placeholder_url(bad_url), bad_url)
        self.assertFalse(is_placeholder_url("https://api.openai.com/v1"))
        self.assertFalse(is_placeholder_url("http://127.0.0.1:11434"))

        for bad_model in ("", "your-primary-model", "your-secondary-model", "replace-me", "placeholder"):
            self.assertTrue(is_placeholder_model(bad_model), bad_model)
        self.assertFalse(is_placeholder_model("gpt-5.4"))
        self.assertFalse(is_placeholder_model("qwen2.5:7b"))

        jargon = ("skydive-events", "oai-events", "BootstrapOfferEnvelope", "DataChannel id=0", "passthrough", "aiortc", "skydiving bridge-setup")
        for spec in REALTIME_PRESET_SPECS:
            primary_copy = " ".join([spec["subtitle"], spec["skydive_compat"], *spec["steps"]])
            for term in jargon:
                self.assertNotIn(term, primary_copy, f"preset {spec['id']} primary copy contains jargon '{term}'")
            self.assertTrue(spec.get("tech_detail"), f"preset {spec['id']} should provide tech_detail for collapsed drawer")

    def test_optional_gemini_model_thinking_validation(self) -> None:
        cfg = SkydivingConfig()
        cfg.dual_model.primary.provider = "gemini"
        cfg.dual_model.primary.model = "gemini-4-neon"
        cfg.dual_model.primary.thinking_level = "minimal"
        with self.assertRaises(ConfigError) as ctx:
            cfg.validate()
        self.assertIn("gemini-4-neon", str(ctx.exception))
        self.assertIn("minimal", str(ctx.exception))

    def test_load_example_toml_and_env_override(self) -> None:
        example = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"
        cfg = load_config(
            example,
            env={
                "SKYDIVING_PRIMARY_PROVIDER": "openai",
                "SKYDIVING_PRIMARY_MODEL": "gpt-4.1",
                "SKYDIVING_SECONDARY_PROVIDER": "ollama",
                "SKYDIVING_SECONDARY_MODEL": "local-model",
            },
        )
        self.assertFalse(cfg.dual_model.enabled)
        self.assertEqual(cfg.dual_model.primary.provider, "openai")
        self.assertEqual(cfg.dual_model.primary.model, "gpt-4.1")
        self.assertEqual(cfg.dual_model.secondary.provider, "ollama")
        self.assertEqual(cfg.dual_model.secondary.model, "local-model")

    def test_public_dict_does_not_expose_secret_values(self) -> None:
        cfg = SkydivingConfig()
        public = cfg.to_public_dict()
        self.assertIn("api_key_configured", public["providers"]["custom"])
        self.assertNotIn("api_key", public["providers"]["custom"])


    def test_toml_fallback_matches_tomllib(self) -> None:
        import tomllib
        from skydiving.config import _parse_toml_fallback

        example_path = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"
        example_text = example_path.read_text(encoding="utf-8")
        self.assertEqual(_parse_toml_fallback(example_text), tomllib.loads(example_text))

        custom_toml = """
# comment line
[server]
host = "127.0.0.1" # inline comment
port = 8765
target_hosts = [
  "chatgpt.com",
  "ab.chatgpt.com",
]

[dual_model]
enabled = false

[dual_model.primary]
provider = "custom"
model = "group/gpt-6.1-terra"
timeout_seconds = 60.5

[providers.custom]
base_url = "http://173.254.234.92:3425" # url with colon & port
api_key_env = "CUSTOM_API_KEY"
supports_thought_signatures = false
"""
        self.assertEqual(_parse_toml_fallback(custom_toml), tomllib.loads(custom_toml))


    def test_load_effective_env_reads_parent_dotenv_without_overriding(self) -> None:
        import tempfile
        from skydiving.config import load_effective_env

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "skydiving.toml"
            cfg_path.write_text('[server]\nport = 8765\n', encoding="utf-8")
            dotenv = root / ".env"
            dotenv.write_text("SKYDIVING_API_KEY=from-file-key\nSKYDIVING_PORT=9999\n", encoding="utf-8")

            merged, loaded = load_effective_env(cfg_path, base_env={"SKYDIVING_PORT": "7777"})
            self.assertEqual(merged["SKYDIVING_API_KEY"], "from-file-key")
            self.assertEqual(merged["SKYDIVING_PORT"], "7777")
            self.assertIn(str(dotenv), loaded)

    def test_relative_state_and_trace_dirs_resolve_from_config_root_not_cwd(self) -> None:
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "skydiving.toml"
            cfg_path.write_text(
                '[routing]\nstate_dir = "./state"\n\n[trace]\ndir = "./traces"\n',
                encoding="utf-8",
            )
            orig_cwd = os.getcwd()
            try:
                os.chdir("/")
                cfg = load_config(cfg_path, env={})
            finally:
                os.chdir(orig_cwd)
            expected_state = str((root / "state").resolve(strict=False))
            expected_trace = str((root / "traces").resolve(strict=False))
            self.assertEqual(cfg.routing.state_dir, expected_state)
            self.assertEqual(cfg.trace.dir, expected_trace)
            self.assertNotEqual(cfg.routing.state_dir, "/state")
            self.assertNotEqual(cfg.trace.dir, "/traces")


if __name__ == "__main__":
    unittest.main()
