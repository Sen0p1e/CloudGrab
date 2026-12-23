from __future__ import annotations

import errno
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import avscan  # noqa: E402


class ScanPathTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name in ("pending", "staging", "results"):
            (self.root / name).mkdir()
        self.sample = self.root / "sample.bin"
        self.sample.write_bytes(b"sample")
        self.patches = [
            mock.patch.object(avscan, "SCAN_DIR", self.root),
            mock.patch.object(avscan, "AV_SCAN_ENABLED", True),
            mock.patch.object(avscan, "AV_SCAN_TIMEOUT", 0.2),
            mock.patch.object(avscan, "POLL_INTERVAL", 0.01),
            mock.patch.object(
                avscan.uuid, "uuid4", return_value=SimpleNamespace(hex="deadbeef")
            ),
        ]
        for patch in self.patches:
            patch.start()

    def tearDown(self) -> None:
        for patch in reversed(self.patches):
            patch.stop()
        self.tmp.cleanup()

    def _write_result(self, payload: dict) -> Path:
        path = self.root / "results" / "deadbeef.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_reads_verdict_and_keeps_result_file(self) -> None:
        result_path = self._write_result({"clean": True, "verdict": "clean"})
        result = avscan.scan_path(self.sample)
        self.assertTrue(result.clean)
        self.assertEqual(result.verdict, "clean")
        self.assertEqual(result.warning, "")
        # The webapp user must not delete root-owned verdicts.
        self.assertTrue(result_path.exists())

    def test_reads_password_warning(self) -> None:
        self._write_result({
            "clean": True,
            "verdict": "password-protected — пропущен по политике",
            "warning": "password-protected",
        })
        result = avscan.scan_path(self.sample)
        self.assertTrue(result.clean)
        self.assertEqual(result.warning, "password-protected")

    def test_handoff_renames_inside_pending_even_with_separate_mounts(self) -> None:
        self._write_result({"clean": True, "verdict": "clean"})
        real_replace = avscan.os.replace

        def replace_only_same_directory(source, destination):
            if Path(source).parent != Path(destination).parent:
                raise OSError(errno.EXDEV, "Invalid cross-device link")
            self.assertEqual(list((self.root / "pending").glob("*__*")), [])
            return real_replace(source, destination)

        with mock.patch.object(avscan.os, "replace", side_effect=replace_only_same_directory):
            result = avscan.scan_path(self.sample)
        self.assertTrue(result.clean)
        self.assertEqual((self.root / "pending" / "deadbeef__sample.bin").read_bytes(), b"sample")
        self.assertFalse((self.root / "pending" / "upload-deadbeef").exists())

    def test_failed_copy_does_not_publish_partial_file(self) -> None:
        with mock.patch.object(avscan.shutil, "copyfileobj", side_effect=OSError("disk full")):
            result = avscan.scan_path(self.sample)
        self.assertFalse(result.clean)
        self.assertIn("не удалось передать", result.verdict)
        self.assertEqual(list((self.root / "pending").iterdir()), [])

    def test_scan_disabled(self) -> None:
        with mock.patch.object(avscan, "AV_SCAN_ENABLED", False):
            result = avscan.scan_path(self.sample)
        self.assertTrue(result.clean)
        self.assertEqual(result.verdict, "scan disabled")

    def test_corrupt_verdict_is_fail_closed(self) -> None:
        (self.root / "results" / "deadbeef.json").write_text(
            "{not json", encoding="utf-8"
        )
        result = avscan.scan_path(self.sample)
        self.assertFalse(result.clean)
        self.assertIn("повреждённый ответ", result.verdict)


if __name__ == "__main__":
    unittest.main()
