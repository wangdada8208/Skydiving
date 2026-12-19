import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.providers import ProviderAdapterError, build_provider_request
from skydiving.router import DualModelRouter, TaskKind


class TestRouterAndProviders(unittest.TestCase):
    def setUp(self) -> None:
        self.cfg = SkydivingConfig()
        self.router = DualModelRouter(self.cfg)

    def test_single_model_default_routes_all_to_primary(self) -> None:
        plan = self.router.route(TaskKind.PLANNING)
        self.assertEqual(plan.role, "primary")
        self.assertEqual(plan.provider, "custom")
        self.assertEqual(plan.model, "your-primary-model")
        self.assertIsNone(plan.thinking_level)

        edit = self.router.route(TaskKind.CODE_EDIT)
        self.assertEqual(edit.role, "primary")
        self.assertEqual(edit.provider, "custom")
        self.assertEqual(edit.model, "your-primary-model")

    def test_optional_dual_model_routing_and_escalation(self) -> None:
        self.cfg.dual_model.enabled = True
        router = DualModelRouter(self.cfg)

        edit = router.route(TaskKind.CODE_EDIT)
        self.assertEqual(edit.role, "secondary")
        self.assertEqual(edit.model, "your-secondary-model")

        err_dec = router.route("tool_call", previous_error="HTTP 502")
        self.assertEqual(err_dec.role, "primary")
        self.assertTrue(err_dec.escalated)

        conf_dec = router.route("action_execution", confidence=0.40)
        self.assertEqual(conf_dec.role, "primary")
        self.assertTrue(conf_dec.escalated)

    def test_provider_override_switches_cleanly(self) -> None:
        dec = self.router.route("code_edit", provider_override="deepseek", model_override="deepseek-chat")
        self.assertEqual(dec.provider, "deepseek")
        self.assertEqual(dec.model, "deepseek-chat")

    def test_gemini_request_strips_sampling_and_rejects_thinking_budget(self) -> None:
        prov = self.cfg.providers["gemini"]
        slot = self.cfg.dual_model.primary
        slot.provider = "gemini"
        slot.model = "gemini-4-neon"
        slot.thinking_level = "high"
        req = build_provider_request(
            prov,
            slot,
            "Plan UI steps",
            api_key="dummy-key",
            temperature=0.7,
            top_p=0.9,
        )
        self.assertTrue(req.url.endswith("/interactions"))
        self.assertEqual(req.payload["model"], "gemini-4-neon")
        self.assertEqual(req.payload["generation_config"]["thinking_level"], "high")
        self.assertNotIn("temperature", req.payload["generation_config"])
        self.assertNotIn("top_p", req.payload["generation_config"])

        with self.assertRaises(ProviderAdapterError):
            build_provider_request(prov, slot, "Bad budget", thinking_budget=1024)

    def test_openai_compatible_and_ollama_builders(self) -> None:
        oa_req = build_provider_request(
            self.cfg.providers["openai"],
            self.cfg.dual_model.secondary,
            "Edit text",
            api_key="dummy-oa",
        )
        self.assertTrue(oa_req.url.endswith("/chat/completions"))
        self.assertEqual(oa_req.headers["Authorization"], "Bearer dummy-oa")

        ol_req = build_provider_request(self.cfg.providers["ollama"], self.cfg.dual_model.secondary, "Ping")
        self.assertTrue(ol_req.url.endswith("/api/chat"))
        self.assertEqual(ol_req.payload["stream"], False)


if __name__ == "__main__":
    unittest.main()
