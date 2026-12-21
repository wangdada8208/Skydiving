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
        cfg.dual_model.primary.provider = "openai"
        cfg.dual_model.primary.model = "gpt-5.4"
        env = {
            "SystemRoot": r"C:\Windows",
            "LOCALAPPDATA": r"C:\Users\Alice\AppData\Local",
            "APPDATA": r"C:\Users\Alice\AppData\Roaming",
            "ProgramFiles": r"C:\Program Files",
            "OPENAI_API_KEY": "sk-real-windows-test-key-1234",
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

    def test_windows_ipv6_portproxy_and_ca_root_cn_and_linux_ca_commands(self) -> None:
        from unittest.mock import patch

        proxy = build_windows_proxy_plan(split_tls_port=9443, socks5_port=2086)
        self.assertIn("v6tov4", proxy["portproxy_v6_apply"])
        self.assertIn("listenaddress=::1", proxy["portproxy_v6_apply"])
        self.assertIn("connectport=9443", proxy["portproxy_v6_apply"])
        self.assertIn("v6tov4", proxy["portproxy_v6_rollback"])
        self.assertIn("listenaddress=::1", proxy["portproxy_v6_rollback"])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            hosts.write_bytes(b"127.0.0.1 localhost\r\n")
            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                split_tls_port=9443,
                socks5_port=2086,
                target_platform="win32",
            )
            plan = mgr.plan()
            self.assertIn(proxy["portproxy_apply"], plan.post_apply_commands)
            self.assertIn(proxy["portproxy_v6_apply"], plan.post_apply_commands)
            self.assertIn(proxy["portproxy_rollback"], plan.rollback_commands)
            self.assertIn(proxy["portproxy_v6_rollback"], plan.rollback_commands)

        ca_win = build_ca_trust_commands(r"C:\ca.pem", platform_name="win32", scope="user")
        self.assertIn("Skydiving Local Root CA", ca_win["rollback"])

        with patch("skydiving.platform_ops.shutil.which", side_effect=lambda name: "/usr/sbin/update-ca-certificates" if name == "update-ca-certificates" else None):
            ca_deb = build_ca_trust_commands("/tmp/ca.pem", platform_name="linux", scope="machine")
            self.assertTrue(ca_deb["requires_admin"])
            self.assertIn("update-ca-certificates", " ".join(ca_deb["apply"]))
            self.assertIn("update-ca-certificates", " ".join(ca_deb["rollback"]))

        with patch("skydiving.platform_ops.shutil.which", side_effect=lambda name: "/usr/bin/update-ca-trust" if name == "update-ca-trust" else None):
            ca_rhel = build_ca_trust_commands("/tmp/ca.pem", platform_name="linux", scope="machine")
            self.assertIn("update-ca-trust extract", " ".join(ca_rhel["apply"]))
            self.assertIn("update-ca-trust extract", " ".join(ca_rhel["rollback"]))

    def test_windows_and_linux_ca_trust_install_and_verify(self) -> None:
        import subprocess
        from unittest.mock import patch
        from skydiving.certs import install_ca_system_trust, verify_cert_system_trust

        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            leaf_p = Path(td) / "chatgpt.com.pem"
            ca_p.write_text("dummy-ca", encoding="utf-8")
            leaf_p.write_text("dummy-leaf", encoding="utf-8")

            # Windows verify: missing certutil
            with patch("skydiving.certs.shutil.which", return_value=None):
                res_missing = verify_cert_system_trust(ca_p, platform_name="win32")
            self.assertFalse(res_missing["checked"])
            self.assertIsNone(res_missing["trusted"])
            self.assertEqual(res_missing["reason"], "certutil_missing")

            # Windows install (user scope) + verify success
            calls: list[list[str]] = []

            def _win_ok(cmd: list[str], **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout="CertUtil: -verify command completed successfully.\n", stderr="")

            with patch("skydiving.certs.shutil.which", side_effect=lambda n: "certutil" if n == "certutil" else None), patch(
                "skydiving.certs.subprocess.run", side_effect=_win_ok
            ):
                res_win = install_ca_system_trust(ca_p, scope="user", platform_name="win32")
            self.assertEqual(res_win["status"], "trusted")
            self.assertTrue(res_win["trusted"])
            self.assertIn("-addstore", calls[0])
            self.assertIn("-user", calls[0])
            self.assertIn("-verify", calls[1])

            # Windows install (machine scope) elevation failure -> actionable hint
            def _win_denied(cmd: list[str], **kwargs):
                return subprocess.CompletedProcess(cmd, 5, stdout="", stderr="Access is denied.")

            with patch("skydiving.certs.shutil.which", return_value="certutil"), patch(
                "skydiving.certs.subprocess.run", side_effect=_win_denied
            ):
                res_denied = install_ca_system_trust(ca_p, scope="machine", platform_name="win32")
            self.assertEqual(res_denied["status"], "install_failed")
            self.assertFalse(res_denied["trusted"])
            self.assertIn("Administrator", res_denied["hint"])
            self.assertIn("--scope user", res_denied["hint"])

            # Linux verify: openssl verify with -verify_hostname
            linux_calls: list[list[str]] = []

            def _linux_verify(cmd: list[str], **kwargs):
                linux_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout=f"{leaf_p}: OK\n", stderr="")

            with patch("skydiving.certs.shutil.which", side_effect=lambda n: "/usr/bin/openssl" if n == "openssl" else None), patch(
                "skydiving.certs.subprocess.run", side_effect=_linux_verify
            ):
                res_lv = verify_cert_system_trust(leaf_p, host="chatgpt.com", platform_name="linux")
            self.assertTrue(res_lv["checked"])
            self.assertTrue(res_lv["trusted"])
            self.assertIn("-verify_hostname", linux_calls[0])
            self.assertIn("chatgpt.com", linux_calls[0])

            # Linux install: missing tools -> checked=False, trusted=None
            with patch("skydiving.certs.shutil.which", return_value=None):
                res_lmiss = install_ca_system_trust(ca_p, platform_name="linux")
            self.assertEqual(res_lmiss["status"], "ca_tool_missing")
            self.assertFalse(res_lmiss["checked"])
            self.assertIsNone(res_lmiss["trusted"])

            # Linux install: permission error writing anchor -> install_failed with sudo hint
            with patch("skydiving.certs.shutil.which", side_effect=lambda n: "/usr/sbin/update-ca-certificates" if n == "update-ca-certificates" else None), patch(
                "skydiving.certs.shutil.copy2", side_effect=PermissionError("Permission denied")
            ), patch("pathlib.Path.mkdir"):
                res_lperm = install_ca_system_trust(ca_p, platform_name="linux")
            self.assertEqual(res_lperm["status"], "install_failed")
            self.assertFalse(res_lperm["trusted"])
            self.assertIn("sudo", res_lperm["hint"])

            # Linux install: full success path
            with patch(
                "skydiving.certs.shutil.which",
                side_effect=lambda n: {"update-ca-certificates": "/usr/sbin/update-ca-certificates", "openssl": "/usr/bin/openssl"}.get(n),
            ), patch("pathlib.Path.mkdir"), patch("skydiving.certs.shutil.copy2"), patch(
                "skydiving.certs._chmod_public"
            ), patch("skydiving.certs.subprocess.run", return_value=subprocess.CompletedProcess(["ok"], 0, stdout="OK\n", stderr="")):
                res_lok = install_ca_system_trust(ca_p, platform_name="linux")
            self.assertEqual(res_lok["status"], "trusted")
            self.assertTrue(res_lok["trusted"])

    def test_atomic_leaf_cert_preserves_existing_key_on_sign_failure_and_alpn(self) -> None:
        import shutil
        import socket
        import ssl
        import subprocess
        import threading
        from unittest.mock import patch
        from skydiving.certs import create_ssl_context_for_host, ensure_host_leaf_cert, ensure_local_ca

        if not shutil.which("openssl"):
            self.skipTest("openssl required")

        with tempfile.TemporaryDirectory() as td:
            ca_p = Path(td) / "skydiving-ca.pem"
            ensure_local_ca(ca_p, apply=True)
            leaf_p = Path(td) / "chatgpt.com.pem"
            leaf_key_p = Path(td) / "chatgpt.com-key.pem"
            sentinel_key = "ORIGINAL-KEY-MUST-SURVIVE"
            leaf_key_p.write_text(sentinel_key, encoding="utf-8")
            leaf_p.write_text("INVALID-CERT-TRIGGERS-REGEN", encoding="utf-8")

            real_run = subprocess.run

            def _fail_x509(cmd: list[str], *args, **kwargs):
                if len(cmd) >= 2 and cmd[1] == "x509" and "-req" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="simulated sign failure")
                return real_run(cmd, *args, **kwargs)

            with patch("skydiving.certs.subprocess.run", side_effect=_fail_x509):
                res = ensure_host_leaf_cert("chatgpt.com", ca_p, apply=True)
            self.assertEqual(res["status"], "sign_failed")
            self.assertEqual(leaf_key_p.read_text(encoding="utf-8"), sentinel_key)

            # Now generate cleanly and verify create_ssl_context_for_host negotiates http/1.1 ALPN
            srv_ctx = create_ssl_context_for_host("chatgpt.com", ca_p)
            ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            ls.settimeout(5.0)
            ls.bind(("127.0.0.1", 0))
            ls.listen(1)
            port = int(ls.getsockname()[1])
            negotiated: list[str | None] = []
            server_errors: list[BaseException] = []

            def _accept() -> None:
                try:
                    c, _ = ls.accept()
                    with c:
                        c.settimeout(5.0)
                        with srv_ctx.wrap_socket(c, server_side=True) as ts:
                            negotiated.append(ts.selected_alpn_protocol())
                            # Complete a bidirectional exchange so TLS 1.3 post-handshake
                            # NewSessionTicket records are flushed and drained before close
                            # (prevents WinError 10053 TCP RST abort on Windows loopback).
                            if ts.recv(16):
                                ts.sendall(b"pong")
                except BaseException as exc:  # pragma: no cover - surfaced by assertion below
                    server_errors.append(exc)

            t = threading.Thread(target=_accept, daemon=True)
            t.start()
            try:
                cli_ctx = ssl.create_default_context(cafile=str(ca_p))
                cli_ctx.set_alpn_protocols(["h2", "http/1.1"])
                with socket.create_connection(("127.0.0.1", port), timeout=5.0) as raw:
                    with cli_ctx.wrap_socket(raw, server_hostname="chatgpt.com") as ts:
                        self.assertEqual(ts.selected_alpn_protocol(), "http/1.1")
                        ts.sendall(b"ping")
                        self.assertEqual(ts.recv(16), b"pong")
            finally:
                ls.close()
                t.join(timeout=5.0)
            self.assertEqual(server_errors, [])
            self.assertEqual(negotiated, ["http/1.1"])

    def test_doctor_and_e2e_check_verify_ca_trust_on_windows_and_linux(self) -> None:
        import subprocess
        from unittest.mock import patch
        from skydiving.doctor import run_skydive_e2e_check

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ca_p = root / "certs" / "skydiving-ca.pem"
            ca_p.parent.mkdir(parents=True, exist_ok=True)
            ca_p.write_text("dummy-ca", encoding="utf-8")
            hosts = root / "hosts"
            hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")

            cfg = SkydivingConfig()
            cfg.routing.ca_cert_path = str(ca_p)
            cfg.routing.hosts_file = str(hosts)
            cfg.routing.state_dir = str(root / "state")
            cfg.trace.dir = str(root / "traces")

            # Windows doctor: certutil -verify passes -> ca_trusted is True (not None)
            with patch("skydiving.certs.shutil.which", side_effect=lambda n: "certutil" if n == "certutil" else None), patch(
                "skydiving.certs.subprocess.run",
                return_value=subprocess.CompletedProcess(["certutil"], 0, stdout="CertUtil: -verify command completed successfully.\n", stderr=""),
            ):
                doc_win = run_doctor(cfg, platform_name="win32", env={})
            self.assertIs(doc_win["environment"]["ca_trusted"], True)

            # Linux e2e-check: openssl verify fails -> ca_trust status is 'fail' (not 'warn' skipped)
            with patch("skydiving.certs.shutil.which", side_effect=lambda n: "/usr/bin/openssl" if n == "openssl" else None), patch(
                "skydiving.certs.subprocess.run",
                return_value=subprocess.CompletedProcess(["openssl"], 2, stdout="", stderr="error 18 at 0 depth lookup: self-signed certificate"),
            ), patch("skydiving.doctor.resolve_real_ips", return_value=["104.18.32.47"]):
                e2e_linux = run_skydive_e2e_check(cfg, platform_name="linux", env={}, allow_doh=False)
            by_id = {c["id"]: c for c in e2e_linux["checks"]}
            self.assertEqual(by_id["ca_trust"]["status"], "fail")
            self.assertIn("sudo skydiving ca-trust --apply", by_id["ca_trust"]["hint"])

    def test_windows_route_manager_executes_netsh_and_rolls_back_on_failure(self) -> None:
        import subprocess
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            hosts = root / "hosts"
            original = UTF8_BOM + b"127.0.0.1 localhost\r\n"
            hosts.write_bytes(original)

            mgr = TransactionalRouteManager(
                state_dir=root / "state",
                hosts_file=hosts,
                target_hosts=("chatgpt.com",),
                split_tls_port=8443,
                socks5_port=1086,
                target_platform="win32",
            )

            # 1) Apply executes netsh portproxy (v4/v6), firewall, and ipconfig /flushdns
            apply_cmds: list[list[str]] = []

            def _ok_run(cmd: list[str], **kwargs):
                apply_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("skydiving.routes.subprocess.run", side_effect=_ok_run):
                applied = mgr.apply(dry_run=False, execute_platform_commands=True)

            self.assertEqual(applied["status"], "applied")
            self.assertTrue(any("v4tov4" in c and "add" in c for c in apply_cmds), apply_cmds)
            self.assertTrue(any("v6tov4" in c and "add" in c for c in apply_cmds), apply_cmds)
            self.assertTrue(any("firewall" in c and "add" in c for c in apply_cmds), apply_cmds)
            self.assertTrue(any("ipconfig" in c and "/flushdns" in c for c in apply_cmds), apply_cmds)

            # 2) Rollback executes delete commands and restores hosts
            rb_cmds: list[list[str]] = []

            def _rb_run(cmd: list[str], **kwargs):
                rb_cmds.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("skydiving.routes.subprocess.run", side_effect=_rb_run):
                rb = mgr.rollback(dry_run=False, execute_platform_commands=True)

            self.assertEqual(rb["status"], "rolled_back")
            self.assertEqual(hosts.read_bytes(), original)
            self.assertTrue(any("v4tov4" in c and "delete" in c for c in rb_cmds), rb_cmds)
            self.assertTrue(any("v6tov4" in c and "delete" in c for c in rb_cmds), rb_cmds)
            self.assertTrue(any("firewall" in c and "delete" in c for c in rb_cmds), rb_cmds)
            self.assertTrue(any("ipconfig" in c and "/flushdns" in c for c in rb_cmds), rb_cmds)

            # 3) Failure during netsh apply automatically rolls back hosts and rules
            fail_cmds: list[list[str]] = []

            def _fail_on_fw(cmd: list[str], **kwargs):
                fail_cmds.append(list(cmd))
                if "firewall" in cmd and "add" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="Access is denied.")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with patch("skydiving.routes.subprocess.run", side_effect=_fail_on_fw):
                with self.assertRaises(RuntimeError):
                    mgr.apply(dry_run=False, execute_platform_commands=True)

            self.assertEqual(hosts.read_bytes(), original)
            self.assertTrue(any("v4tov4" in c and "delete" in c for c in fail_cmds), fail_cmds)

    def test_windows_tray_and_cmd_launchers_wave4_fixes(self) -> None:
        scripts_dir = Path(__file__).resolve().parents[1] / "scripts"
        ps1_path = scripts_dir / "Skydiving_Tray.ps1"
        raw = ps1_path.read_bytes()
        # UTF-8 BOM MUST be preserved for Windows PowerShell 5.1 CJK compatibility
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"), "Skydiving_Tray.ps1 must keep UTF-8 BOM")
        ps1 = raw.decode("utf-8-sig")

        self.assertEqual(ps1.count("{"), ps1.count("}"), "unbalanced braces in Skydiving_Tray.ps1")
        self.assertEqual(ps1.count("("), ps1.count(")"), "unbalanced parens in Skydiving_Tray.ps1")

        # Separate stdout/stderr log files
        self.assertIn("service.out.log", ps1)
        self.assertIn("service.err.log", ps1)
        # Python -> py resolver
        self.assertIn("Resolve-PythonExe", ps1)
        self.assertIn("Get-Command py", ps1)
        # Aligned Windows config path (%APPDATA%\Skydiving)
        self.assertIn("$env:APPDATA", ps1)
        # Explicit PYTHONPATH propagation for elevated commands
        self.assertIn("PYTHONPATH", ps1)
        # Shared version constant, no stale hardcoded 0.1.7
        self.assertIn("$script:TrayVersion", ps1)
        self.assertNotIn('"0.1.7"', ps1)
        # Retired native settings form; replaced by async runspaces + Web Control Panel + skydiving update
        self.assertNotIn("Show-SettingsDialog", ps1)
        self.assertNotIn("$VoicePresetKeys", ps1)
        self.assertNotIn("Build-VoicePresetUrl", ps1)
        self.assertIn("[powershell]::Create()", ps1)
        self.assertIn("BeginInvoke()", ps1)
        self.assertIn("skydiving update --check", ps1)
        self.assertIn("skydiving update --apply", ps1)
        self.assertNotIn("explorer.exe", ps1)
        # Live status & Control Panel menu item
        self.assertIn("/healthz", ps1)
        self.assertIn("Open Control Panel", ps1)

        # Primary and stop .cmd launchers fall back to py -3 / py; Start_Skydiving.cmd delegates to Skydiving.cmd
        for cmd_name in ("Skydiving.cmd", "Stop_Skydiving.cmd"):
            cmd_txt = (scripts_dir / cmd_name).read_text(encoding="utf-8")
            self.assertIn("where py", cmd_txt)
            self.assertIn("PY_CMD", cmd_txt)
        start_shim = (scripts_dir / "Start_Skydiving.cmd").read_text(encoding="utf-8")
        self.assertIn("Skydiving.cmd", start_shim)


if __name__ == "__main__":
    unittest.main()
