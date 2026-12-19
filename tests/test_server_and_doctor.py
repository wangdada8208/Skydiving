import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.doctor import run_doctor
from skydiving.server import create_server
from skydiving.trace import TrajectoryRecorder


class TestTraceServerDoctor(unittest.TestCase):
    def test_trace_redaction_and_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = TrajectoryRecorder(tmp, max_sessions=2, redact=True)
            try:
                rec.start_session("s1", {"model": "your-primary-model"})
                rec.record_event("s1", {"api_key": "sk-1234567890abcdef", "msg": "ok"})
                rec.start_session("s2")
                rec.start_session("s3")
                sessions = rec.list_sessions()
                self.assertEqual(len(sessions), 2)
                rec.record_event("s3", {"headers": {"Authorization": "Bearer supersecret999"}})
                events = rec.read_events("s3")
                self.assertEqual(events[0]["headers"]["Authorization"], "[REDACTED]")
            finally:
                rec.close()

    def test_http_server_and_doctor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = SkydivingConfig()
            cfg.server.host = "127.0.0.1"
            cfg.server.port = 8765
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")

            doc = run_doctor(cfg)
            self.assertEqual(doc["dual_model"]["primary"]["provider"], "custom")
            self.assertEqual(doc["dual_model"]["primary"]["model"], "your-primary-model")
            self.assertFalse(doc["dual_model"]["enabled"])

            # Use ephemeral port for binding in CI/test runs
            cfg.server.port = 0
            srv = create_server(cfg)
            port = srv.server_address[1]
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
                    health = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(health["status"], "ok")
                    self.assertEqual(health["primary_model"], "your-primary-model")

                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/skydiving/v1/route-task",
                    data=json.dumps({"task_kind": "code_edit"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    decision = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(decision["role"], "primary")
                    self.assertEqual(decision["provider"], "custom")
                    self.assertEqual(decision["model"], "your-primary-model")
                    self.assertIsNone(decision["thinking_level"])
            finally:
                srv.shutdown()
                srv.server_close()


    def test_doctor_reports_api_key_from_dotenv_without_leaking_value(self) -> None:
        from skydiving.config import load_config
        from skydiving.doctor import run_doctor

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = root / "config"
            cfg_dir.mkdir()
            cfg_path = cfg_dir / "skydiving.toml"
            cfg_path.write_text('[dual_model.primary]\nprovider = "custom"\n', encoding="utf-8")
            (root / ".env").write_text("SKYDIVING_API_KEY=sk-test-secret-do-not-print\n", encoding="utf-8")
            cfg = load_config(cfg_path, env={})
            doc = run_doctor(cfg, config_path=cfg_path)
            self.assertTrue(doc["dual_model"]["primary"]["api_key_configured"])
            self.assertNotIn("sk-test-secret-do-not-print", str(doc))
            self.assertTrue(doc["environment"]["loaded_env_files"])


if __name__ == "__main__":
    unittest.main()
