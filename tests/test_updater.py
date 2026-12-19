import http.client
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from skydiving import __version__
from skydiving.config import SkydivingConfig
from skydiving.server import create_server
from skydiving.updater import (
    apply_update,
    check_update,
    is_newer_version,
    parse_semver,
    safe_extract_zip,
)


class _FakeResp:
    def __init__(self, payload: dict):
        self._buf = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._buf

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class TestUpdater(unittest.TestCase):
    def test_semver_parse_and_compare(self) -> None:
        self.assertEqual(parse_semver("v0.1.0"), (0, 1, 0))
        self.assertEqual(parse_semver("1.2.3-rc1"), (1, 2, 3))
        self.assertTrue(is_newer_version("v0.2.0", "0.1.0"))
        self.assertTrue(is_newer_version("1.0.0", "0.9.9"))
        self.assertFalse(is_newer_version("v0.1.0", "0.1.0"))
        self.assertFalse(is_newer_version("0.0.9", "0.1.0"))
        with self.assertRaises(ValueError):
            parse_semver("invalid")

    def test_check_update_available_and_offline_fallback(self) -> None:
        fake = {
            "tag_name": "v9.9.9",
            "html_url": "https://github.com/wangdada8208/Skydiving/releases/tag/v9.9.9",
            "assets": [
                {"name": "Skydiving-macOS.zip", "browser_download_url": "https://example.com/mac.zip"},
                {"name": "Skydiving-Windows.zip", "browser_download_url": "https://example.com/win.zip"},
            ],
        }
        with patch("urllib.request.urlopen", return_value=_FakeResp(fake)):
            res = check_update(current_version=__version__, platform_name="darwin")
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["update_available"])
            self.assertEqual(res["latest_version"], "9.9.9")
            self.assertEqual(res["asset_name"], "Skydiving-macOS.zip")
            self.assertEqual(res["asset_url"], "https://example.com/mac.zip")

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            off = check_update(current_version="0.1.0")
            self.assertEqual(off["status"], "offline_or_error")
            self.assertFalse(off["update_available"])
            self.assertIn("offline", off["error"])

    def test_safe_extract_rejects_zip_slip(self) -> None:
        for bad_name in ("../evil.txt", "a/../../evil.txt", "/etc/passwd", "C:\\Windows\\evil.dll"):
            with tempfile.TemporaryDirectory() as tmp:
                zp = Path(tmp) / "bad.zip"
                with zipfile.ZipFile(zp, "w") as zf:
                    zf.writestr(bad_name, "boom")
                with self.assertRaises(ValueError):
                    safe_extract_zip(zp, Path(tmp) / "dest")

    def test_safe_extract_preserves_user_config_and_backs_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            (root / "config").mkdir(parents=True)
            (root / "src").mkdir(parents=True)
            (root / "config/skydiving.toml").write_text("user_custom = true\n", encoding="utf-8")
            (root / ".env").write_text("OPENAI_API_KEY=keep-me\n", encoding="utf-8")
            (root / "src/old.py").write_text("old\n", encoding="utf-8")

            zp = Path(tmp) / "rel.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("Skydiving-Windows/config/skydiving.toml", "default = false\n")
                zf.writestr("Skydiving-Windows/.env", "OVERWRITE=bad\n")
                zf.writestr("Skydiving-Windows/src/old.py", "new\n")
                zf.writestr("Skydiving-Windows/src/added.py", "added\n")

            bkp = Path(tmp) / "backup"
            out = safe_extract_zip(zp, root, backup_dir=bkp)
            self.assertEqual((root / "config/skydiving.toml").read_text(encoding="utf-8"), "user_custom = true\n")
            self.assertEqual((root / ".env").read_text(encoding="utf-8"), "OPENAI_API_KEY=keep-me\n")
            self.assertEqual((root / "src/old.py").read_text(encoding="utf-8"), "new\n")
            self.assertTrue((root / "src/added.py").is_file())
            self.assertEqual((bkp / "src/old.py").read_text(encoding="utf-8"), "old\n")
            self.assertIn("config/skydiving.toml", out["skipped_user_files"])
            self.assertIn(".env", out["skipped_user_files"])

    def test_apply_update_dry_run(self) -> None:
        fake = {
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/wangdada8208/Skydiving/releases/tag/v2.0.0",
            "assets": [{"name": "Skydiving-macOS.zip", "browser_download_url": "https://example.com/mac.zip"}],
        }
        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", return_value=_FakeResp(fake)):
            res = apply_update(tmp, dry_run=True, current_version="0.1.0", platform_name="darwin")
            self.assertEqual(res["status"], "dry_run")
            self.assertEqual(res["mode"], "archive")
            self.assertEqual(res["latest_version"], "2.0.0")

    def test_ui_update_endpoint_and_origin_guard(self) -> None:
        fake = {"tag_name": "v0.1.0", "html_url": "https://example.com/r", "assets": []}
        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", return_value=_FakeResp(fake)):
            cfg = SkydivingConfig()
            cfg.server.port = 0
            cfg.trace.dir = str(Path(tmp) / "traces")
            cfg.routing.state_dir = str(Path(tmp) / "state")
            cfg.routing.hosts_file = str(Path(tmp) / "hosts")
            srv = create_server(cfg, config_path=Path(tmp) / "skydiving.toml", env_path=Path(tmp) / ".env")
            port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("GET", "/skydiving/ui/api/update")
                r = conn.getresponse()
                d = json.loads(r.read().decode("utf-8"))
                self.assertEqual(r.status, 200)
                self.assertEqual(d["status"], "ok")
                self.assertFalse(d["update_available"])

                conn.request(
                    "POST",
                    "/skydiving/ui/api/update",
                    body=b'{"dry_run":true}',
                    headers={"Content-Type": "application/json", "Origin": "https://evil.example"},
                )
                r_bad = conn.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 403)
            finally:
                conn.close()
                srv.shutdown()
                srv.server_close()

    def test_semver_prerelease_ordering(self) -> None:
        self.assertTrue(is_newer_version("0.4.0", "0.4.0-rc.1"))
        self.assertFalse(is_newer_version("0.4.0-rc.1", "0.4.0"))
        self.assertTrue(is_newer_version("0.4.0-rc.2", "0.4.0-rc.1"))
        self.assertTrue(is_newer_version("0.4.0-rc.10", "0.4.0-rc.2"))
        self.assertTrue(is_newer_version("0.4.0-alpha.1", "0.4.0-alpha"))
        self.assertTrue(is_newer_version("0.4.0-beta", "0.4.0-alpha.1"))
        self.assertFalse(is_newer_version("0.4.0-rc.1", "0.4.0-rc.1"))

    def test_linux_platform_returns_no_asset_and_unsupported_platform(self) -> None:
        fake = {
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/wangdada8208/Skydiving/releases/tag/v2.0.0",
            "assets": [
                {"name": "Skydiving-macOS.zip", "browser_download_url": "https://example.com/mac.zip"},
                {"name": "Skydiving-Windows.zip", "browser_download_url": "https://example.com/win.zip"},
            ],
        }
        with patch("urllib.request.urlopen", return_value=_FakeResp(fake)):
            res = check_update(current_version="0.1.0", platform_name="linux")
            self.assertEqual(res["status"], "ok")
            self.assertTrue(res["update_available"])
            self.assertIsNone(res["asset_name"])
            self.assertIsNone(res["asset_url"])

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", return_value=_FakeResp(fake)):
            applied = apply_update(tmp, dry_run=False, current_version="0.1.0", platform_name="linux")
            self.assertEqual(applied["status"], "unsupported_platform")
            self.assertEqual(applied["mode"], "archive")

    def test_safe_extract_rolls_back_on_mid_extraction_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src/a.py").write_text("original-a\n", encoding="utf-8")
            (root / "src/b.py").write_text("original-b\n", encoding="utf-8")

            zp = Path(tmp) / "rel.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("Skydiving-Windows/src/a.py", "updated-a\n")
                zf.writestr("Skydiving-Windows/src/new_file.py", "newly-created\n")
                zf.writestr("Skydiving-Windows/src/b.py", "updated-b\n")

            real_open = open

            def _flaky_open(file, mode="r", *args, **kwargs):
                if "w" in mode and Path(file).name == "b.py":
                    raise PermissionError("file locked by another process")
                return real_open(file, mode, *args, **kwargs)

            with patch("builtins.open", side_effect=_flaky_open):
                with self.assertRaises(PermissionError):
                    safe_extract_zip(zp, root, backup_dir=Path(tmp) / "bkp")

            # Original files restored, newly created file removed
            self.assertEqual((root / "src/a.py").read_text(encoding="utf-8"), "original-a\n")
            self.assertEqual((root / "src/b.py").read_text(encoding="utf-8"), "original-b\n")
            self.assertFalse((root / "src/new_file.py").exists())

    def test_apply_update_catches_oserror_and_reports_rolled_back(self) -> None:
        fake = {
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/wangdada8208/Skydiving/releases/tag/v2.0.0",
            "assets": [{"name": "Skydiving-Windows.zip", "browser_download_url": "https://example.com/win.zip"}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "app"
            (root / "src").mkdir(parents=True)
            (root / "src/a.py").write_text("original-a\n", encoding="utf-8")

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("Skydiving-Windows/src/a.py", "new-a\n")
                zf.writestr("Skydiving-Windows/src/fail.py", "boom\n")
            zip_bytes = buf.getvalue()

            def _fake_urlopen(req, timeout=10.0):
                url = req.full_url if hasattr(req, "full_url") else str(req)
                if url.endswith("win.zip"):
                    return io.BytesIO(zip_bytes)
                return _FakeResp(fake)

            real_open = open

            def _flaky_open(file, mode="r", *args, **kwargs):
                if "w" in mode and Path(file).name == "fail.py":
                    raise PermissionError("locked")
                return real_open(file, mode, *args, **kwargs)

            with patch("urllib.request.urlopen", side_effect=_fake_urlopen), patch(
                "builtins.open", side_effect=_flaky_open
            ):
                res = apply_update(root, dry_run=False, current_version="0.1.0", platform_name="win32")

            self.assertEqual(res["status"], "error")
            self.assertTrue(res["rolled_back"])
            self.assertIn("locked", res["error"])
            self.assertEqual((root / "src/a.py").read_text(encoding="utf-8"), "original-a\n")
            self.assertFalse((root / "src/fail.py").exists())

    def test_macos_app_bundle_atomic_replacement_and_rollback(self) -> None:
        fake = {
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/wangdada8208/Skydiving/releases/tag/v2.0.0",
            "assets": [{"name": "Skydiving-macOS.zip", "browser_download_url": "https://example.com/mac.zip"}],
        }

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Skydiving.app/Contents/Info.plist", "<plist>v2.0.0</plist>")
            zf.writestr("Skydiving.app/Contents/MacOS/skydiving-menubar", "new-binary")
            zf.writestr("Skydiving.app/Contents/Resources/app/src/main.py", "new-main")
            zf.writestr("Skydiving.app/Contents/Resources/app/config/skydiving.toml", "default-toml")
        zip_bytes = buf.getvalue()

        def _fake_urlopen(req, timeout=10.0):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url.endswith("mac.zip"):
                return io.BytesIO(zip_bytes)
            return _FakeResp(fake)

        # 1) Happy path: replaces whole .app bundle atomically, preserves user files, no nested .app
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "Skydiving.app"
            app_root = bundle / "Contents" / "Resources" / "app"
            (bundle / "Contents" / "MacOS").mkdir(parents=True)
            (app_root / "src").mkdir(parents=True)
            (app_root / "config").mkdir(parents=True)
            (app_root / "state").mkdir(parents=True)
            (bundle / "Contents" / "Info.plist").write_text("<plist>v0.3.7</plist>", encoding="utf-8")
            (bundle / "Contents" / "MacOS" / "skydiving-menubar").write_text("old-binary", encoding="utf-8")
            (app_root / "src" / "main.py").write_text("old-main", encoding="utf-8")
            (app_root / "config" / "skydiving.toml").write_text("user-config = true\n", encoding="utf-8")
            (app_root / ".env").write_text("OPENAI_API_KEY=keep\n", encoding="utf-8")
            (app_root / "state" / "journal.json").write_text('{"ok":true}', encoding="utf-8")

            with patch("urllib.request.urlopen", side_effect=_fake_urlopen), patch("skydiving.updater.subprocess.run"):
                res = apply_update(app_root, dry_run=False, current_version="0.3.7", platform_name="darwin")

            self.assertEqual(res["status"], "updated")
            self.assertEqual(res["mode"], "archive")
            self.assertTrue(res["bundle_replaced"])
            self.assertEqual((bundle / "Contents" / "Info.plist").read_text(encoding="utf-8"), "<plist>v2.0.0</plist>")
            self.assertEqual((bundle / "Contents" / "MacOS" / "skydiving-menubar").read_text(encoding="utf-8"), "new-binary")
            self.assertEqual((app_root / "src" / "main.py").read_text(encoding="utf-8"), "new-main")
            self.assertEqual((app_root / "config" / "skydiving.toml").read_text(encoding="utf-8"), "user-config = true\n")
            self.assertEqual((app_root / ".env").read_text(encoding="utf-8"), "OPENAI_API_KEY=keep\n")
            self.assertEqual((app_root / "state" / "journal.json").read_text(encoding="utf-8"), '{"ok":true}')
            # No nested Skydiving.app inside Contents/Resources/app
            self.assertFalse((app_root / "Skydiving.app").exists())
            self.assertTrue(Path(res["backup_dir"]).is_dir())

        # 2) Swap failure on second os.rename rolls back to original bundle
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "Skydiving.app"
            app_root = bundle / "Contents" / "Resources" / "app"
            (bundle / "Contents" / "MacOS").mkdir(parents=True)
            (app_root / "src").mkdir(parents=True)
            (bundle / "Contents" / "Info.plist").write_text("<plist>v0.3.7</plist>", encoding="utf-8")
            (bundle / "Contents" / "MacOS" / "skydiving-menubar").write_text("old-binary", encoding="utf-8")

            real_rename = __import__("os").rename
            rename_calls = 0

            def _fail_second_rename(src, dst):
                nonlocal rename_calls
                rename_calls += 1
                if rename_calls == 2:
                    raise OSError("simulated rename failure")
                return real_rename(src, dst)

            with patch("urllib.request.urlopen", side_effect=_fake_urlopen), patch(
                "skydiving.updater.os.rename", side_effect=_fail_second_rename
            ):
                res_fail = apply_update(app_root, dry_run=False, current_version="0.3.7", platform_name="darwin")

            self.assertEqual(res_fail["status"], "error")
            self.assertTrue(res_fail["rolled_back"])
            self.assertEqual((bundle / "Contents" / "Info.plist").read_text(encoding="utf-8"), "<plist>v0.3.7</plist>")
            self.assertEqual((bundle / "Contents" / "MacOS" / "skydiving-menubar").read_text(encoding="utf-8"), "old-binary")


if __name__ == "__main__":
    unittest.main()
