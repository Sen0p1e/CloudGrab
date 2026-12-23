from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import scan_watcher  # noqa: E402

COUNTERS = (
    "Scanned objects",
    "Total detected objects",
    "Infected objects and other objects",
    "Disinfected objects",
    "Moved to Backup",
    "Removed objects",
    "Non-disinfected objects",
    "Scan errors",
    "Password-protected objects",
    "Skipped objects",
    "Detected by Cloud Sandbox",
)


def _report(**overrides: int) -> str:
    values = {name: 0 for name in COUNTERS}
    values["Scanned objects"] = 1
    values.update(overrides)
    return "\n".join(f"{name:<36}: {count}" for name, count in values.items())


def _run(*, stdout: str = "", stderr: str = "", returncode: int = 0) -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


def _scan(response: SimpleNamespace) -> tuple[bool, str]:
    with mock.patch.object(scan_watcher.subprocess, "run", return_value=response):
        return scan_watcher.scan_file("kesl-control", Path("/tmp/sample.bin"), 10.0)


class ScanFileTests(unittest.TestCase):
    def test_clean_report(self) -> None:
        response = _run(stdout=_report())
        with mock.patch.object(scan_watcher.subprocess, "run", return_value=response) as run:
            clean, verdict = scan_watcher.scan_file(
                "kesl-control", Path("/tmp/sample.bin"), 10.0
            )
        self.assertTrue(clean)
        self.assertEqual(verdict, "clean")
        self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")
        self.assertEqual(run.call_args.kwargs["env"]["LANG"], "C")

    def test_partial_report_is_fail_closed(self) -> None:
        clean, verdict = _scan(_run(stdout="Scanned objects: 1\n"))
        self.assertFalse(clean)
        self.assertIn("неполный отчёт", verdict)

    def test_duplicate_counter_is_fail_closed(self) -> None:
        clean, verdict = _scan(_run(stdout=_report() + "\nScanned objects: 0\n"))
        self.assertFalse(clean)
        self.assertIn("не распознан", verdict)

    def test_negative_counter_is_fail_closed(self) -> None:
        clean, verdict = _scan(_run(stdout=_report(**{"Scan errors": -1})))
        self.assertFalse(clean)
        self.assertIn("не распознан", verdict)

    def test_eicar_is_blocked(self) -> None:
        clean, verdict = _scan(_run(
            stdout=_report(
                **{
                    "Total detected objects": 1,
                    "Infected objects and other objects": 1,
                    "Moved to Backup": 1,
                    "Removed objects": 1,
                }
            ),
            returncode=72,
        ))
        self.assertFalse(clean)
        self.assertIn("обнаружена угроза", verdict)
        self.assertIn("Total detected objects=1", verdict)

    def test_password_protected_allowed_by_default(self) -> None:
        with mock.patch.object(scan_watcher, "ALLOW_PASSWORD_PROTECTED", True):
            clean, verdict = _scan(_run(stdout=_report(**{"Password-protected objects": 1})))
        self.assertTrue(clean)
        self.assertIn("password-protected", verdict)

    def test_password_protected_can_be_blocked(self) -> None:
        with mock.patch.object(scan_watcher, "ALLOW_PASSWORD_PROTECTED", False):
            clean, verdict = _scan(_run(stdout=_report(**{"Password-protected objects": 1})))
        self.assertFalse(clean)
        self.assertIn("защищён паролем", verdict)

    def test_password_plus_scan_error_is_blocked(self) -> None:
        with mock.patch.object(scan_watcher, "ALLOW_PASSWORD_PROTECTED", True):
            clean, verdict = _scan(_run(stdout=_report(
                **{"Password-protected objects": 1, "Scan errors": 1}
            )))
        self.assertFalse(clean)
        self.assertIn("Scan errors=1", verdict)

    def test_password_plus_detection_is_blocked(self) -> None:
        with mock.patch.object(scan_watcher, "ALLOW_PASSWORD_PROTECTED", True):
            clean, verdict = _scan(_run(stdout=_report(
                **{"Password-protected objects": 1, "Total detected objects": 1}
            )))
        self.assertFalse(clean)
        self.assertIn("обнаружена угроза", verdict)

    def test_skipped_objects_are_blocked(self) -> None:
        clean, verdict = _scan(_run(stdout=_report(**{"Skipped objects": 1})))
        self.assertFalse(clean)
        self.assertIn("Skipped objects=1", verdict)

    def test_zero_scanned_objects_is_blocked(self) -> None:
        clean, verdict = _scan(_run(stdout=_report(**{"Scanned objects": 0})))
        self.assertFalse(clean)
        self.assertIn("не просканировал", verdict)

    def test_moved_and_disinfected_are_blocked_without_threat_counter(self) -> None:
        clean, verdict = _scan(_run(stdout=_report(
            **{"Moved to Backup": 1, "Disinfected objects": 1}
        )))
        self.assertFalse(clean)
        self.assertIn("Moved to Backup=1", verdict)
        self.assertIn("Disinfected objects=1", verdict)

    def test_invalid_path_stderr(self) -> None:
        clean, verdict = _scan(_run(
            stderr="Invalid path to file\n", returncode=1
        ))
        self.assertFalse(clean)
        self.assertIn("не найден", verdict)

    def test_protection_disabled_stderr(self) -> None:
        clean, verdict = _scan(_run(
            stderr="Task error. Protection is disabled\n", returncode=65
        ))
        self.assertFalse(clean)
        self.assertIn("защита KESL отключена", verdict)

    def test_empty_report_is_fail_closed(self) -> None:
        clean, verdict = _scan(_run(returncode=1))
        self.assertFalse(clean)
        self.assertIn("не распознан", verdict)

    def test_exit_code_fallback_is_opt_in(self) -> None:
        with mock.patch.object(scan_watcher, "ALLOW_EXIT_CODE_FALLBACK", False):
            self.assertFalse(_scan(_run(returncode=0))[0])
        with mock.patch.object(scan_watcher, "ALLOW_EXIT_CODE_FALLBACK", True):
            clean, verdict = _scan(_run(returncode=0))
        self.assertTrue(clean)
        self.assertIn("fallback", verdict)

    def test_timeout(self) -> None:
        with mock.patch.object(
            scan_watcher.subprocess,
            "run",
            side_effect=scan_watcher.subprocess.TimeoutExpired("kesl-control", 10),
        ):
            clean, verdict = scan_watcher.scan_file(
                "kesl-control", Path("/tmp/sample.bin"), 10.0
            )
        self.assertFalse(clean)
        self.assertIn("таймаут", verdict)


class ReportParsingTests(unittest.TestCase):
    def test_unknown_labels_are_ignored(self) -> None:
        parsed = scan_watcher._parse_kesl_report("Random line: 99\nFoo: 1\n")
        self.assertEqual(parsed, {})

    def test_russian_aliases(self) -> None:
        parsed = scan_watcher._parse_kesl_report(
            "Просканировано объектов : 1\n"
            "Ошибки сканирования : 0\n"
            "Объекты, защищенные паролем : 1\n"
        )
        self.assertEqual(parsed["Scanned objects"], 1)
        self.assertEqual(parsed["Scan errors"], 0)
        self.assertEqual(parsed["Password-protected objects"], 1)


class PreflightTests(unittest.TestCase):
    GOOD = """
Application status: OK
File Threat Protection: Available and running
Application databases loaded: Yes
Application license information: The key is valid
License expiration date: 2099-01-01 00:00:00
"""

    def _check(self, response: SimpleNamespace) -> tuple[bool, str]:
        with mock.patch.object(scan_watcher.subprocess, "run", return_value=response):
            return scan_watcher.check_kesl_ready("kesl-control")

    def test_ready(self) -> None:
        clean, reason = self._check(_run(stdout=self.GOOD))
        self.assertTrue(clean)
        self.assertIn("готов", reason)

    def test_expired_license(self) -> None:
        clean, reason = self._check(_run(stdout=self.GOOD.replace(
            "2099-01-01 00:00:00", "2000-01-01 00:00:00"
        )))
        self.assertFalse(clean)
        self.assertIn("истекла", reason)

    def test_protection_unavailable(self) -> None:
        clean, reason = self._check(_run(stdout=self.GOOD.replace(
            "Available and running", "Unavailable due to license issue"
        )))
        self.assertFalse(clean)
        self.assertIn("File Threat Protection", reason)

    def test_databases_not_loaded(self) -> None:
        clean, reason = self._check(_run(stdout=self.GOOD.replace(
            "Application databases loaded: Yes",
            "Application databases loaded: No",
        )))
        self.assertFalse(clean)
        self.assertIn("базы", reason)

    def test_bad_application_status(self) -> None:
        clean, reason = self._check(_run(stdout=self.GOOD.replace(
            "Application status: OK", "Application status: Error"
        )))
        self.assertFalse(clean)
        self.assertIn("Application status", reason)

    def test_missing_file_threat_protection_line(self) -> None:
        clean, reason = self._check(_run(stdout="Application status: OK\n"))
        self.assertFalse(clean)
        self.assertIn("File Threat Protection", reason)

    def test_nonzero_exit(self) -> None:
        clean, reason = self._check(_run(stdout="", returncode=1))
        self.assertFalse(clean)
        self.assertIn("код 1", reason)


class ProcessPendingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.pending = self.root / "pending"
        self.results = self.root / "results"
        self.pending.mkdir()
        self.results.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _pending_file(self, request_id: str = "abc", name: str = "file.txt") -> Path:
        path = self.pending / f"{request_id}__{name}"
        path.write_bytes(b"sample")
        return path

    def test_writes_verdict_and_removes_pending(self) -> None:
        pending_file = self._pending_file()
        with mock.patch.object(
            scan_watcher, "scan_file", return_value=(True, "clean")
        ) as scan:
            scan_watcher.process_pending(
                self.pending, self.results, "kesl-control", 10.0, True, "готов"
            )
        scan.assert_called_once()
        scanned_path = scan.call_args.args[1]
        self.assertEqual(scanned_path.parent.name, "watcher-work")
        self.assertNotEqual(scanned_path, pending_file)
        self.assertFalse(scanned_path.exists())
        self.assertEqual(
            json.loads((self.results / "abc.json").read_text(encoding="utf-8")),
            {"clean": True, "verdict": "clean"},
        )
        self.assertFalse(pending_file.exists())
        self.assertEqual(list(self.results.glob("*.tmp")), [])

    def test_password_warning_is_published(self) -> None:
        self._pending_file()
        with mock.patch.object(
            scan_watcher,
            "scan_file",
            return_value=(True, "password-protected — пропущен по политике"),
        ):
            scan_watcher.process_pending(
                self.pending, self.results, "kesl-control", 10.0, True, "готов"
            )
        payload = json.loads((self.results / "abc.json").read_text(encoding="utf-8"))
        self.assertTrue(payload["clean"])
        self.assertEqual(payload["warning"], "password-protected")

    def test_failed_preflight_blocks_without_scanning(self) -> None:
        self._pending_file()
        with mock.patch.object(scan_watcher, "scan_file") as scan:
            scan_watcher.process_pending(
                self.pending,
                self.results,
                "kesl-control",
                10.0,
                False,
                "лицензия истекла",
            )
        scan.assert_not_called()
        payload = json.loads((self.results / "abc.json").read_text(encoding="utf-8"))
        self.assertFalse(payload["clean"])
        self.assertIn("антивирус не готов", payload["verdict"])
        self.assertIn("лицензия истекла", payload["verdict"])

    def test_symlink_pending_entry_is_blocked_without_scanning_target(self) -> None:
        target = self.root / "secret.txt"
        target.write_text("secret", encoding="utf-8")
        pending_link = self.pending / "abc__link.txt"
        pending_link.symlink_to(target)
        with mock.patch.object(scan_watcher, "scan_file") as scan:
            scan_watcher.process_pending(
                self.pending, self.results, "kesl-control", 10.0, True, "готов"
            )
        scan.assert_not_called()
        payload = json.loads((self.results / "abc.json").read_text(encoding="utf-8"))
        self.assertFalse(payload["clean"])
        self.assertIn("небезопасный", payload["verdict"])
        self.assertEqual(target.read_text(encoding="utf-8"), "secret")
        self.assertFalse(pending_link.exists())

    def test_existing_result_skips_scan_and_cleans_pending(self) -> None:
        pending_file = self._pending_file()
        (self.results / "abc.json").write_text(
            '{"clean": true, "verdict": "clean"}', encoding="utf-8"
        )
        with mock.patch.object(scan_watcher, "scan_file") as scan:
            scan_watcher.process_pending(
                self.pending, self.results, "kesl-control", 10.0, True, "готов"
            )
        scan.assert_not_called()
        self.assertFalse(pending_file.exists())

    def test_unfinished_upload_is_not_scanned_and_has_longer_sweep_grace(self) -> None:
        upload = self.pending / "upload-abc"
        upload.write_bytes(b"partial")
        with mock.patch.object(scan_watcher, "scan_file") as scan:
            scan_watcher.process_pending(
                self.pending, self.results, "kesl-control", 10.0, True, "готов"
            )
        scan.assert_not_called()
        old = scan_watcher.time.time() - 7200
        scan_watcher.os.utime(upload, (old, old))
        scan_watcher.sweep_stale(self.pending, self.results)
        self.assertTrue(upload.exists())
        older = scan_watcher.time.time() - 90000
        scan_watcher.os.utime(upload, (older, older))
        scan_watcher.sweep_stale(self.pending, self.results)
        self.assertFalse(upload.exists())


if __name__ == "__main__":
    unittest.main()
