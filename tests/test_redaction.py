import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.redaction import REDACTED, redact_object, redact_text


class TestRedaction(unittest.TestCase):
    def test_redacts_multiple_bearer_and_provider_keys(self) -> None:
        sample = (
            "first Authorization: Bearer abcdef123456 "
            "second Bearer zyxwvutsrq987654 "
            "google=AIzaSyDummyTestKey1234567890abcdef "
            "openai=sk-test1234567890abcdef "
            "gh=ghp_1234567890abcdef1234567890"
        )
        cleaned = redact_text(sample)
        self.assertNotIn("abcdef123456", cleaned)
        self.assertNotIn("zyxwvutsrq987654", cleaned)
        self.assertNotIn("AIzaSyDummyTestKey", cleaned)
        self.assertNotIn("sk-test1234567890", cleaned)
        self.assertNotIn("ghp_1234567890", cleaned)
        self.assertGreaterEqual(cleaned.count(REDACTED), 5)

    def test_redacts_nested_json_objects(self) -> None:
        payload = {
            "headers": {"Authorization": "Bearer secret_token_xyz999", "x-goog-api-key": "custom-secret"},
            "nested": [{"api_key": "plain_val_12345", "note": "safe message"}],
        }
        cleaned = redact_object(payload)
        self.assertEqual(cleaned["headers"]["Authorization"], REDACTED)
        self.assertEqual(cleaned["headers"]["x-goog-api-key"], REDACTED)
        self.assertEqual(cleaned["nested"][0]["api_key"], REDACTED)
        self.assertEqual(cleaned["nested"][0]["note"], "safe message")


if __name__ == "__main__":
    unittest.main()
