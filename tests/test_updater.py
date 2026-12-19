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


if __name__ == "__main__":
    unittest.main()
