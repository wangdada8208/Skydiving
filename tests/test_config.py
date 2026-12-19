import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ConfigError, SkydivingConfig, load_config


class TestConfig(unittest.TestCase):
    def test_default_dual_model_settings(self) -> None:
        cfg = SkydivingConfig()
        warnings = cfg.validate()
        self.assertEqual(warnings, [])
        self.assertTrue(cfg.dual_model.enabled)
        self.assertEqual(cfg.dual_model.primary.provider, "gemini")
        self.assertEqual(cfg.dual_model.primary.model, "gemini-4-neon")
        self.assertEqual(cfg.dual_model.primary.thinking_level, "high")
        self.assertEqual(cfg.dual_model.secondary.provider, "gemini")
        self.assertEqual(cfg.dual_model.secondary.model, "gemini-helium")
        self.assertEqual(cfg.dual_model.secondary.thinking_level, "medium")

    def test_neon_rejects_minimal_thinking_level(self) -> None:
        cfg = SkydivingConfig()
        cfg.dual_model.primary.thinking_level = "minimal"
        with self.assertRaises(ConfigError) as ctx:
            cfg.validate()
        self.assertIn("gemini-4-neon", str(ctx.exception))
        self.assertIn("minimal", str(ctx.exception))

    def test_helium_accepts_all_five_thinking_levels(self) -> None:
        for level in ("minimal", "low", "medium", "high", "xhigh"):
            cfg = SkydivingConfig()
            cfg.dual_model.secondary.thinking_level = level
            cfg.validate()
            self.assertEqual(cfg.dual_model.secondary.thinking_level, level)

    def test_load_example_toml_and_env_override(self) -> None:
        example = Path(__file__).resolve().parents[1] / "config" / "skydiving.example.toml"
        cfg = load_config(
            example,
            env={
                "SKYDIVING_SECONDARY_THINKING_LEVEL": "low",
                "SKYDIVING_PRIMARY_PROVIDER": "openai",
                "SKYDIVING_PRIMARY_MODEL": "gpt-4.1",
            },
        )
        self.assertEqual(cfg.dual_model.primary.provider, "openai")
        self.assertEqual(cfg.dual_model.primary.model, "gpt-4.1")
        self.assertEqual(cfg.dual_model.secondary.thinking_level, "low")

    def test_public_dict_does_not_expose_secret_values(self) -> None:
        cfg = SkydivingConfig()
        public = cfg.to_public_dict()
        self.assertIn("api_key_configured", public["providers"]["gemini"])
        self.assertNotIn("api_key", public["providers"]["gemini"])


if __name__ == "__main__":
    unittest.main()
