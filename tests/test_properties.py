"""Deterministic seeded property-based tests (pure Python stdlib unittest).

Every bug caught during invariant verification is locked in as a randomized property:
1. Redaction zero-leak property (including underscore-adjacent secrets & fast-path bypass hunt).
2. Hosts byte-exact roundtrip, idempotency, orphan marker preservation, & corrupted-journal recovery.
3. Router single-model fast-path & dual-model escalation invariants.
4. Config thinking-level & case-insensitive Gemini sampling-param stripping invariants.
5. Connection pool max-size cap & empty/204 response safety.
6. Trace bounded non-blocking queue, deterministic retention, & zero-unredacted-leak property.
"""

from __future__ import annotations

import json
import random
import string
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import ConfigError, ProviderConfig, SkydivingConfig
from skydiving.providers import HTTPConnectionPool, build_provider_request, execute_prepared_request
from skydiving.redaction import REDACTED, redact_object, redact_text
from skydiving.router import DualModelRouter, PRIMARY_TASK_KINDS, SECONDARY_TASK_KINDS
from skydiving.routes import (
    HOSTS_END_MARKER,
    HOSTS_START_MARKER,
    UTF8_BOM,
    TransactionalRouteManager,
    sha256_bytes,
    strip_managed_hosts_block,
)
from skydiving.trace import TrajectoryRecorder


def _rand_token(rng: random.Random, n: int = 24) -> str:
    return "".join(rng.choices(string.ascii_letters + string.digits, k=n))


class TestInvariantsAndProperties(unittest.TestCase):
    def test_redaction_zero_leak_property_250_cases(self) -> None:
        rng = random.Random(20261218)
        prefixes = ("", " ", "url?k=", "foo_", "x:", '"')
        for _ in range(250):
            tok = _rand_token(rng, 22)
            secrets = [
                f"sk-{tok}",
                f"AIza{tok}",
                f"ghp_{tok}",
                f"github_pat_{tok}",
                f"xoxb-{tok}",
            ]
            lead = rng.choice(prefixes)
            raw = rng.choice(secrets)
            # Must never leak even when preceded by underscore or punctuation
            out = redact_text(f"{lead}{raw} end")
            self.assertNotIn(raw, out, f"LEAKED secret in: {lead}{raw!r} -> {out!r}")
            self.assertIn(REDACTED, out)

            # Nested object with Bearer & Basic
            obj = {"headers": {"Authorization": f"Bearer {tok}", "note": f"Basic {tok}== x"}, "items": [f"api_key={tok}"]}
            red = redact_object(obj)
            dumped = json.dumps(red)
            self.assertNotIn(tok, dumped)

    def test_hosts_roundtrip_idempotency_and_corrupt_journal_100_cases(self) -> None:
        rng = random.Random(42)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(100):
                has_bom = rng.choice((False, True))
                eol = rng.choice((b"\n", b"\r\n"))
                trailing = rng.choice((True, False))
                plat = "win32" if eol == b"\r\n" else "darwin"
                lines = [f"127.0.0.1 localhost", f"# comment {i}"]
                if rng.random() < 0.3:
                    # Include orphan BEGIN marker to prove user lines after it are preserved
                    lines.append(HOSTS_START_MARKER)
                    lines.append("10.0.0.5 keep-me.internal")
                body = eol.join(ln.encode("utf-8") for ln in lines) + (eol if trailing else b"")
                original = (UTF8_BOM if has_bom else b"") + body

                hf = root / f"hosts_{i}"
                sd = root / f"state_{i}"
                hf.write_bytes(original)
                mgr = TransactionalRouteManager(state_dir=sd, hosts_file=hf, target_hosts=("chatgpt.com",), target_platform=plat)

                # Dry-run never mutates
                mgr.apply(dry_run=True)
                self.assertEqual(hf.read_bytes(), original)

                # Double apply is idempotent and preserves original snapshot
                mgr.apply(dry_run=False)
                once = hf.read_bytes()
                mgr.apply(dry_run=False)
                self.assertEqual(hf.read_bytes(), once)
                self.assertTrue(mgr.plan().already_applied)
                if has_bom:
                    self.assertTrue(once.startswith(UTF8_BOM))
                if b"keep-me.internal" in original:
                    self.assertIn(b"keep-me.internal", once)

                # Exact byte-for-byte rollback
                mgr.rollback(dry_run=False)
                self.assertEqual(sha256_bytes(hf.read_bytes()), sha256_bytes(original))

                # Corrupted journal crash recovery must restore snapshot
                mgr.apply(dry_run=False)
                (sd / "route_journal.json").write_text("{corrupt-json", encoding="utf-8")
                rec = mgr.recover()
                self.assertTrue(rec["recovered"])
                self.assertEqual(rec["previous_state"], "corrupted")
                self.assertEqual(hf.read_bytes(), original)

        # Unbalanced orphan markers never delete surrounding user lines
        cleaned = strip_managed_hosts_block(f"a\n{HOSTS_START_MARKER}\nkeep\n{HOSTS_END_MARKER}\nb\n")
        self.assertEqual(cleaned, "a\nb\n")
        orphan = strip_managed_hosts_block(f"a\n{HOSTS_START_MARKER}\nkeep\n")
        self.assertEqual(orphan, "a\nkeep\n")

    def test_router_fast_path_and_escalation_invariants(self) -> None:
        rng = random.Random(7)
        cfg = SkydivingConfig()
        all_kinds = list(PRIMARY_TASK_KINDS) + list(SECONDARY_TASK_KINDS)

        # Disabled dual-model => ALWAYS routes to primary
        cfg.dual_model.enabled = False
        r_single = DualModelRouter(cfg)
        for _ in range(100):
            k = rng.choice(all_kinds)
            d = r_single.route(k, previous_error=rng.choice((None, "err")), confidence=rng.random(), retry_count=rng.randint(0, 5))
            self.assertEqual(d.role, "primary")
            self.assertFalse(d.escalated)

        # Enabled dual-model => low confidence/error/retry ALWAYS escalate to primary
        cfg.dual_model.enabled = True
        r_dual = DualModelRouter(cfg)
        for _ in range(100):
            k = rng.choice(list(SECONDARY_TASK_KINDS))
            err = rng.choice((None, "timeout"))
            conf = rng.random()
            retries = rng.randint(0, 3)
            d = r_dual.route(k, previous_error=err, confidence=conf, retry_count=retries)
            must_escalate = bool(err) or conf < cfg.dual_model.escalate_on_low_confidence or retries > cfg.dual_model.max_secondary_retries
            self.assertEqual(d.escalated, must_escalate)
            self.assertEqual(d.role, "primary" if must_escalate else "secondary")

    def test_gemini_case_insensitive_stripping_and_empty_body_safety(self) -> None:
        cfg = SkydivingConfig()
        prov = cfg.providers["gemini"]
        slot = cfg.dual_model.primary
        slot.provider = "gemini"
        slot.model = "GEMINI-4-NEON"
        slot.thinking_level = "high"
        req = build_provider_request(prov, slot, "hi", temperature=0.5, top_p=0.9, top_k=20)
        for k in ("temperature", "top_p", "top_k"):
            self.assertNotIn(k, req.payload["generation_config"])

        slot.thinking_level = "minimal"
        with self.assertRaises(ConfigError):
            cfg.validate()

        # Empty 204 response must return {} instead of JSONDecodeError
        class EmptyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a: object) -> None:
                return
            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                if n:
                    self.rfile.read(n)
                self.send_response(204)
                self.end_headers()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), EmptyHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        pool = HTTPConnectionPool(max_idle_per_host=2)
        try:
            mp = ProviderConfig("empty", "openai_compatible", f"http://127.0.0.1:{port}/v1")
            mreq = build_provider_request(mp, SkydivingConfig().dual_model.primary, "x")
            self.assertEqual(execute_prepared_request(mreq, pool=pool), {})
            self.assertLessEqual(pool.stats()["idle_connections"], 2)
        finally:
            pool.close_all()
            srv.shutdown()
            srv.server_close()

    def test_trace_never_leaks_and_respects_retention(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rec = TrajectoryRecorder(tmp, max_sessions=3, redact=True, async_mode=True, queue_size=32)
            for i in range(6):
                rec.start_session(f"s{i:02d}")
                rec.record_event(f"s{i:02d}", {"msg": f"leak=sk-abcdefghij123456_{i}"})
            rec.flush()
            sessions = rec.list_sessions()
            self.assertEqual(len(sessions), 3)
            self.assertEqual([s.session_id for s in sessions], ["s05", "s04", "s03"])
            for s in sessions:
                raw = (Path(s.path) / "events.jsonl").read_text(encoding="utf-8")
                self.assertNotIn("sk-abcdefghij123456", raw)
            rec.close()


if __name__ == "__main__":
    unittest.main()
