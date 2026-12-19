import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.providers import (
    ProviderAdapterError,
    _build_gemini_generate_content_fallback,
    build_provider_request,
    extract_reply_preview,
    extract_reply_text,
)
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

    def test_multiturn_messages_preserved_for_anthropic_and_gemini(self) -> None:
        messages = [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Hello"},
            {"role": "assistant", "content": "Hi there!"},
            {"role": "user", "content": "What did I say first?"},
        ]
        # Anthropic multi-turn + OpenAI tool schema conversion
        anth_prov = self.cfg.providers["anthropic"]
        anth_slot = self.cfg.dual_model.primary
        anth_slot.provider = "anthropic"
        anth_slot.model = "claude-sonnet-4"
        tools = [{
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Get weather",
                "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
            },
        }]
        anth_req = build_provider_request(
            anth_prov,
            anth_slot,
            "",
            messages=messages,
            tools=tools,
            api_key="sk-ant-test",
            stream=True,
        )
        self.assertEqual(anth_req.payload["system"], "You are a helpful assistant.")
        self.assertEqual(
            anth_req.payload["messages"],
            [
                {"role": "user", "content": "Hello"},
                {"role": "assistant", "content": "Hi there!"},
                {"role": "user", "content": "What did I say first?"},
            ],
        )
        self.assertTrue(anth_req.payload["stream"])
        self.assertEqual(anth_req.payload["tools"][0]["name"], "get_weather")
        self.assertIn("input_schema", anth_req.payload["tools"][0])

        # Gemini multi-turn + stream=True + :generateContent fallback mapping
        gem_prov = self.cfg.providers["gemini"]
        gem_slot = self.cfg.dual_model.primary
        gem_slot.provider = "gemini"
        gem_slot.model = "gemini-2.5-pro"
        gem_slot.thinking_level = None
        gem_req = build_provider_request(
            gem_prov,
            gem_slot,
            "",
            messages=messages,
            api_key="AIzaTestKey",
            temperature=0.3,
            stream=True,
        )
        self.assertEqual(gem_req.payload["system_instruction"], "You are a helpful assistant.")
        self.assertTrue(gem_req.payload["stream"])
        self.assertEqual(
            gem_req.payload["input"],
            [
                {"role": "user", "content": "Hello"},
                {"role": "model", "content": "Hi there!"},
                {"role": "user", "content": "What did I say first?"},
            ],
        )

        gc_fb = _build_gemini_generate_content_fallback(gem_req, stream=False)
        self.assertIsNotNone(gc_fb)
        assert gc_fb is not None
        self.assertTrue(gc_fb.url.endswith("/models/gemini-2.5-pro:generateContent"))
        self.assertEqual(gc_fb.payload["systemInstruction"], {"parts": [{"text": "You are a helpful assistant."}]})
        self.assertEqual(len(gc_fb.payload["contents"]), 3)
        self.assertEqual(gc_fb.payload["contents"][1]["role"], "model")
        self.assertEqual(gc_fb.payload["generationConfig"]["temperature"], 0.3)

        gc_stream_fb = _build_gemini_generate_content_fallback(gem_req, stream=True)
        self.assertIsNotNone(gc_stream_fb)
        assert gc_stream_fb is not None
        self.assertTrue(gc_stream_fb.url.endswith("/models/gemini-2.5-pro:streamGenerateContent?alt=sse"))

    def test_extract_reply_text_untruncated_vs_preview_200(self) -> None:
        long_text = "A" * 350 + "END_MARKER"
        samples = [
            ("openai_compatible", {"choices": [{"message": {"content": long_text}}]}),
            ("anthropic", {"content": [{"type": "text", "text": long_text}]}),
            ("gemini_interactions", {"outputs": [{"text": long_text}]}),
            ("gemini_interactions", {"candidates": [{"content": {"parts": [{"text": long_text}]}}]}),
            ("ollama", {"message": {"content": long_text}}),
        ]
        for kind, payload in samples:
            self.assertEqual(extract_reply_text(kind, payload), long_text)
            self.assertEqual(len(extract_reply_preview(kind, payload)), 200)


if __name__ == "__main__":
    unittest.main()
