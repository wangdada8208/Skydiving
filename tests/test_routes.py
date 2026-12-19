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


    def test_apply_checks_writable_before_creating_applying_journal(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            mgr = TransactionalRouteManager(state_dir=root / "state", hosts_file=hosts)
            with patch("skydiving.routes._is_path_writable", return_value=False):
                with self.assertRaises(PermissionError):
                    mgr.apply(dry_run=False)
            self.assertFalse(mgr.journal_path.exists())
            self.assertEqual(mgr.recover()["status"], "clean")

    def test_recover_cleans_stale_applying_journal_when_hosts_unchanged(self) -> None:
        from unittest.mock import patch
        from skydiving.routes import sha256_bytes

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            orig = b"127.0.0.1 localhost\n"
            hosts.write_bytes(orig)
            mgr = TransactionalRouteManager(state_dir=root / "state", hosts_file=hosts)
            mgr.state_dir.mkdir(parents=True, exist_ok=True)
            mgr._write_journal("applying", original_hosts_sha256=sha256_bytes(orig))
            with patch("skydiving.routes._is_path_writable", return_value=False):
                res = mgr.recover()
            self.assertTrue(res["recovered"])
            self.assertEqual(res["status"], "recovered_clean")
            self.assertFalse(res["hosts_modified"])

    def test_repeated_rollback_preserves_user_edits_and_removes_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            original = b"127.0.0.1 localhost\n"
            hosts.write_bytes(original)
            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                pf_anchor_file=root / "pf.anchor",
                target_platform="darwin",
            )
            mgr.apply(dry_run=False)
            self.assertTrue(mgr.backup_hosts_path.is_file())

            rb1 = mgr.rollback(dry_run=False)
            self.assertTrue(rb1["restored_from_snapshot"])
            self.assertEqual(hosts.read_bytes(), original)
            self.assertFalse(mgr.backup_hosts_path.exists())

            # User edits hosts after first rollback
            user_edited = b"127.0.0.1 localhost\n10.0.0.42 my-custom-host.local\n"
            hosts.write_bytes(user_edited)

            # Even if a stale snapshot somehow reappears, repeated rollback must NOT clobber user edits
            mgr.backup_hosts_path.write_bytes(original)
            rb2 = mgr.rollback(dry_run=False)
            self.assertFalse(rb2["restored_from_snapshot"])
            self.assertEqual(hosts.read_bytes(), user_edited)
            self.assertFalse(mgr.backup_hosts_path.exists())

    def test_windows_is_path_writable_probes_directory_with_mkstemp(self) -> None:
        from unittest.mock import patch
        from skydiving.routes import _is_path_writable

        with tempfile.TemporaryDirectory() as td:
            hosts = Path(td) / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
            with patch("skydiving.routes.os.name", "nt"):
                self.assertTrue(_is_path_writable(hosts))
                with patch("skydiving.routes.tempfile.mkstemp", side_effect=PermissionError("Access is denied")):
                    self.assertFalse(_is_path_writable(hosts))

    def test_linux_skips_pf_anchor_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            hosts.write_bytes(b"127.0.0.1 localhost\n")
            pf_file = root / "pf.anchor"
            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                pf_anchor_file=pf_file,
                target_platform="linux",
            )
            plan = mgr.plan()
            self.assertEqual(plan.pf_anchor_file, "")
            self.assertEqual(plan.pf_anchor_content, "")

            mgr.apply(dry_run=False)
            self.assertFalse(pf_file.exists())
            st = mgr.status()
            self.assertEqual(st["pf_anchor_file"], "")
            self.assertFalse(st["pf_anchor_exists"])

    def test_macos_pf_anchor_oserror_rolls_back_hosts_and_keeps_0644_journal(self) -> None:
        import os
        import stat
        from unittest.mock import patch
        from skydiving.routes import _atomic_write as real_atomic_write

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            original = b"127.0.0.1 localhost\n"
            hosts.write_bytes(original)
            pf_file = root / "pf.anchor"
            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                pf_anchor_file=pf_file,
                target_platform="darwin",
            )
            # Create a prior rolled_back journal so prev_j restoration path is exercised
            mgr.apply(dry_run=False)
            mgr.rollback(dry_run=False)
            prev_journal_text = mgr.journal_path.read_text(encoding="utf-8")

            def _fail_on_pf(path: Path, data: bytes, mode: int = 0o644) -> None:
                if Path(path) == pf_file:
                    raise PermissionError("pf anchor write denied")
                real_atomic_write(path, data, mode=mode)

            with patch("skydiving.routes._atomic_write", side_effect=_fail_on_pf):
                with self.assertRaises(PermissionError):
                    mgr.apply(dry_run=False)

            self.assertEqual(hosts.read_bytes(), original)
            self.assertEqual(json.loads(mgr.journal_path.read_text(encoding="utf-8"))["state"], "rolled_back")
            self.assertEqual(json.loads(mgr.journal_path.read_text(encoding="utf-8")), json.loads(prev_journal_text))
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(mgr.journal_path.stat().st_mode), 0o644)


if __name__ == "__main__":
    unittest.main()
