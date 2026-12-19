import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.routes import HOSTS_START_MARKER, TransactionalRouteManager, sha256_bytes


class TestTransactionalRoutes(unittest.TestCase):
    def test_dry_run_apply_idempotent_and_exact_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts = root / "hosts"
            original = b"127.0.0.1 localhost\n::1 localhost\n"
            hosts.write_bytes(original)
            orig_sha = sha256_bytes(original)

            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                pf_anchor="com.skydiving.test",
                pf_anchor_file=root / "pf.anchor",
                target_hosts=("chatgpt.com",),
                split_tls_port=8443,
                target_platform="darwin",
            )

            dry = mgr.apply(dry_run=True)
            self.assertEqual(dry["status"], "dry_run")
            self.assertEqual(hosts.read_bytes(), original)

            applied = mgr.apply(dry_run=False)
            self.assertEqual(applied["status"], "applied")
            self.assertIn(HOSTS_START_MARKER, hosts.read_text(encoding="utf-8"))
            self.assertTrue((root / "pf.anchor").is_file())

            # Idempotent re-apply must preserve original snapshot
            mgr.apply(dry_run=False)
            self.assertTrue(mgr.plan().already_applied)

            rb = mgr.rollback(dry_run=False)
            self.assertEqual(rb["status"], "rolled_back")
            self.assertTrue(rb["restored_from_snapshot"])
            self.assertEqual(sha256_bytes(hosts.read_bytes()), orig_sha)
            self.assertFalse((root / "pf.anchor").exists())

    def test_crash_recovery_from_applying_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts = root / "hosts"
            original = b"127.0.0.1 localhost\n"
            hosts.write_bytes(original)

            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "hosts.snapshot").write_bytes(original)
            (state_dir / "route_journal.json").write_text(
                json.dumps(
                    {
                        "state": "applying",
                        "original_hosts_sha256": sha256_bytes(original),
                    }
                ),
                encoding="utf-8",
            )
            hosts.write_text(
                "127.0.0.1 localhost\n# BEGIN SKYDIVING MANAGED ROUTE\n127.0.0.1 chatgpt.com\n# END SKYDIVING MANAGED ROUTE\n",
                encoding="utf-8",
            )

            mgr = TransactionalRouteManager(
                state_dir=state_dir,
                hosts_file=hosts,
                pf_anchor="com.skydiving.test",
                pf_anchor_file=root / "pf.anchor",
            )
            res = mgr.recover()
            self.assertTrue(res["recovered"])
            self.assertEqual(hosts.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
