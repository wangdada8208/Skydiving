import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ConfigError, SkydivingConfig, load_config


class TestConfig(unittest.TestCase):
    def test_default_provider_agnostic_settings(self) -> None:
        cfg = SkydivingConfig()
        warnings = cfg.validate()
        self.assertEqual(warnings, [])
        self.assertFalse(cfg.dual_model.enabled)
        self.assertEqual(cfg.dual_model.primary.provider, "custom")
        self.assertEqual(cfg.dual_model.primary.model, "your-primary-model")
        self.assertIsNone(cfg.dual_model.primary.thinking_level)
        self.assertEqual(cfg.dual_model.secondary.provider, "custom")
        self.assertEqual(cfg.dual_model.secondary.model, "your-secondary-model")
        self.assertIsNone(cfg.dual_model.secondary.thinking_level)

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


if __name__ == "__main__":
    unittest.main()
