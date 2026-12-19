import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving.config import SkydivingConfig
from skydiving.doctor import run_doctor
from skydiving.platform_ops import (
    build_ca_trust_commands,
    build_dns_flush_command,
    build_windows_firewall_commands,
    build_windows_proxy_plan,
    default_ca_cert_path,
    default_config_dir,
    default_hosts_file,
    default_state_dir,
    default_trace_dir,
    detect_skydive_install,
)
from skydiving.routes import (
    HOSTS_START_MARKER,
    UTF8_BOM,
    TransactionalRouteManager,
    sha256_bytes,
)


class TestWindowsPlatform(unittest.TestCase):
    def test_windows_default_paths_from_env(self) -> None:
        env = {
            "SystemRoot": r"D:\Windows",
            "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local",
            "APPDATA": r"C:\Users\Alice\AppData\Roaming",
        }
        self.assertEqual(default_hosts_file("win32", env), r"D:\Windows\System32\drivers\etc\hosts")
        self.assertEqual(default_config_dir("win32", env), r"C:\Users\Alice\AppData\Roaming\Skydiving")
        self.assertEqual(default_state_dir("win32", env), r"C:\Users\Alice\AppData\Local\Skydiving\state")
        self.assertEqual(default_trace_dir("win32", env), r"C:\Users\Alice\AppData\Local\Skydiving\logs\traces")
        self.assertEqual(default_ca_cert_path("win32", env), r"C:\Users\Alice\AppData\Local\Skydiving\certs\skydiving-ca.pem")
        self.assertEqual(default_hosts_file("darwin", env), "/etc/hosts")

    def test_windows_hosts_crlf_bom_readonly_and_exact_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hosts = root / "hosts"
            original = UTF8_BOM + b"127.0.0.1 localhost\r\n::1 localhost\r\n"
            hosts.write_bytes(original)
            orig_sha = sha256_bytes(original)
            # Simulate read-only attribute on hosts file
            os.chmod(hosts, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)

            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                target_hosts=("chatgpt.com",),
                split_tls_port=8443,
                socks5_port=1086,
                ca_cert_path=r"C:\Users\Alice\AppData\Local\Skydiving\certs\skydiving-ca.pem",
                target_platform="win32",
            )

            plan = mgr.plan()
            self.assertEqual(plan.os_platform, "win32")
            self.assertEqual(plan.line_ending, "crlf")
            self.assertEqual(plan.pf_anchor_file, "")
            self.assertIn(["ipconfig", "/flushdns"], plan.post_apply_commands)
            self.assertIsNotNone(plan.windows_proxy_plan)
            self.assertIsNotNone(plan.ca_trust_plan)

            dry = mgr.apply(dry_run=True)
            self.assertEqual(dry["status"], "dry_run")
            self.assertEqual(hosts.read_bytes(), original)

            applied = mgr.apply(dry_run=False)
            self.assertEqual(applied["status"], "applied")
            after = hosts.read_bytes()
            self.assertTrue(after.startswith(UTF8_BOM))
            self.assertIn(b"\r\n", after)
            # Ensure managed block uses CRLF, not bare LF
            text_no_crlf = after.replace(b"\r\n", b"")
            self.assertNotIn(b"\n", text_no_crlf)
            self.assertIn(HOSTS_START_MARKER.encode("utf-8"), after)

            # Idempotent re-apply
            mgr.apply(dry_run=False)
            self.assertTrue(mgr.plan().already_applied)

            # Exact byte-for-byte rollback (preserves BOM, CRLF, original sha256)
            rb = mgr.rollback(dry_run=False)
            self.assertEqual(rb["status"], "rolled_back")
            self.assertTrue(rb["restored_from_snapshot"])
            self.assertEqual(sha256_bytes(hosts.read_bytes()), orig_sha)

    def test_windows_command_builders(self) -> None:
        self.assertEqual(build_dns_flush_command("win32"), ["ipconfig", "/flushdns"])
        self.assertEqual(build_dns_flush_command("darwin"), ["dscacheutil", "-flushcache"])

        fw = build_windows_firewall_commands(split_tls_port=9443, socks5_port=2086)
        self.assertIn("netsh", fw["apply"][0])
        self.assertIn("localport=9443,2086", fw["apply"])
        self.assertIn("delete", fw["rollback"])

        proxy = build_windows_proxy_plan(split_tls_port=9443, socks5_port=2086)
        self.assertIn("portproxy", proxy["portproxy_apply"])
        self.assertIn("portproxy", proxy["portproxy_rollback"])
        self.assertTrue(proxy["requires_admin"])

        ca_user = build_ca_trust_commands(r"C:\ca.pem", platform_name="win32", scope="user")
        self.assertFalse(ca_user["requires_admin"])
        self.assertIn("-user", ca_user["apply"])
        self.assertIn("-delstore", ca_user["rollback"])

        ca_machine = build_ca_trust_commands(r"C:\ca.pem", platform_name="win32", scope="machine")
        self.assertTrue(ca_machine["requires_admin"])
        self.assertNotIn("-user", ca_machine["apply"])

        with self.assertRaises(ValueError):
            build_ca_trust_commands(r"C:\ca.pem", platform_name="win32", scope="invalid")

    def test_windows_doctor_and_install_hints(self) -> None:
        cfg = SkydivingConfig()
        env = {
            "SystemRoot": r"C:\Windows",
            "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local",
            "APPDATA": r"C:\Users\Alice\AppData\Roaming",
            "ProgramFiles": r"C:\Program Files",
        }
        doc = run_doctor(cfg, platform_name="win32", env=env)
        self.assertEqual(doc["status"], "ok")
        self.assertTrue(doc["environment"]["is_windows"])
        self.assertFalse(doc["environment"]["is_macos"])
        self.assertEqual(doc["environment"]["hosts_file"], r"C:\Windows\System32\drivers\etc\hosts")
        self.assertIn("ChatGPT", doc["environment"]["skydive_install"]["store_package_hint"])
        self.assertIn("ipconfig_available", doc["environment"])
        self.assertIn("netsh_available", doc["environment"])
        self.assertIn("certutil_available", doc["environment"])
        self.assertTrue(any("Administrator" in n for n in doc["notes"]))

        install_win = detect_skydive_install("win32", env)
        self.assertEqual(install_win["platform"], "win32")

    def test_windows_powershell_scripts_structure(self) -> None:
        scripts_dir = Path(__file__).resolve().parents[1] / "scripts"
        for name in ("install_windows.ps1", "uninstall_windows.ps1", "doctor_windows.ps1"):
            path = scripts_dir / name
            self.assertTrue(path.is_file(), f"missing {name}")
            content = path.read_text(encoding="utf-8")
            self.assertEqual(content.count("{"), content.count("}"), f"unbalanced braces in {name}")
            self.assertEqual(content.count("("), content.count(")"), f"unbalanced parens in {name}")
            self.assertNotIn("gemini-4-neon", content)
            self.assertNotIn("gemini-helium", content)
            self.assertNotRegex(content, re.compile(r"sk-[A-Za-z0-9]{16,}"))
        install_txt = (scripts_dir / "install_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("SupportsShouldProcess", install_txt)
        self.assertIn("Dry-run complete", install_txt)
        uninstall_txt = (scripts_dir / "uninstall_windows.ps1").read_text(encoding="utf-8")
        self.assertIn("SupportsShouldProcess", uninstall_txt)
        self.assertIn("rollback", uninstall_txt)


if __name__ == "__main__":
    unittest.main()
