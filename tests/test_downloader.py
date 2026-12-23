from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import downloader  # noqa: E402


def _page(*, upload_id: str = "Demo1", files: int = 1, status: int = 0,
          timeout: int | None = None, extra: str = "") -> str:
    if timeout is None:
        timeout = int(dt.datetime.now(dt.timezone.utc).timestamp()) + 3600
    return f"""
<html><script>
var UPLOADID = '{upload_id}';
var UTIMEOUT = {timeout};
var USTATUS = {status};
var UFILES = {files};
</script>
<ul>
{extra}
</ul></html>
"""


def _file_li(file_id: str, name: str, url: str) -> str:
    return (
        f'<li id="{file_id}" data-fsize="10" class="fileDownload dragout" '
        f'data-downloadurl="application/octet-stream:{name}:{url}">'
        f'{name}</li>'
    )


class PageValidationTests(unittest.TestCase):
    def test_parses_every_file_and_keeps_referer(self) -> None:
        page = _page(files=2, extra=(
            _file_li("111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111")
            + _file_li("222", "two.bin", "https://drop3.dropmefile.com/dl/Demo1/222")
        ))
        jobs = downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

        self.assertEqual([j.file_name for j in jobs], ["one.txt", "two.bin"])
        self.assertEqual([j.direct_url for j in jobs], [
            "https://drop3.dropmefiles.com/dl/Demo1/111",
            "https://drop3.dropmefile.com/dl/Demo1/222",
        ])
        self.assertTrue(all(j.referer == "https://dropmefiles.com/Demo1" for j in jobs))
        self.assertTrue(all(j.source == "dropmefiles" for j in jobs))

    def test_filename_with_colon_is_parsed_then_made_windows_safe(self) -> None:
        value = "application/octet-stream:report:final.txt:https://drop3.dropmefiles.com/dl/Demo1/111"
        parsed = downloader._parse_dropmefiles_downloadurl(value)
        self.assertEqual(parsed, (
            "application/octet-stream",
            "report:final.txt",
            "https://drop3.dropmefiles.com/dl/Demo1/111",
        ))
        page = _page(extra=_file_li(
            "111", "report:final.txt", "https://drop3.dropmefiles.com/dl/Demo1/111"
        ))
        jobs = downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")
        self.assertEqual(jobs[0].file_name, "report_final.txt")

    def test_count_mismatch_fails_closed(self) -> None:
        page = _page(files=3, extra=_file_li(
            "111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111"
        ))
        with self.assertRaises(downloader.DropMeFilesError):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_untrusted_cdn_host_cannot_inflate_count(self) -> None:
        page = _page(files=1, extra=(
            _file_li("111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111")
            + _file_li("222", "evil.txt", "https://evil.example/dl/Demo1/222")
        ))
        jobs = downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")
        self.assertEqual([j.file_name for j in jobs], ["one.txt"])

    def test_expired_by_timestamp(self) -> None:
        past = int(dt.datetime.now(dt.timezone.utc).timestamp()) - 60
        page = _page(timeout=past, extra=_file_li(
            "111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111"
        ))
        with self.assertRaisesRegex(downloader.DropMeFilesError, "истёк"):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_removed_by_status(self) -> None:
        page = _page(status=1, extra=_file_li(
            "111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111"
        ))
        with self.assertRaisesRegex(downloader.DropMeFilesError, "удалены"):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_zero_files(self) -> None:
        page = _page(files=0)
        with self.assertRaises(downloader.DropMeFilesError):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_password_protected_rejected(self) -> None:
        page = _page(extra=_file_li(
            "111", "one.txt", "https://drop3.dropmefiles.com/dl/Demo1/111"
        )).replace("</ul>", '<div id="passwordForm"></div></ul>')
        with self.assertRaisesRegex(downloader.DropMeFilesError, "парол"):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_missing_upload_id(self) -> None:
        page = _page().replace("var UPLOADID = 'Demo1';", "")
        with self.assertRaises(downloader.DropMeFilesError):
            downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")

    def test_names_are_sanitized(self) -> None:
        page = _page(extra=_file_li(
            "111", "../../etc/passwd", "https://drop3.dropmefiles.com/dl/Demo1/111"
        ))
        jobs = downloader.parse_dropmefiles_page(page, "https://dropmefiles.com/Demo1")
        self.assertNotIn("..", jobs[0].file_name)
        self.assertNotIn("/", jobs[0].file_name)


class FilenameSanitizerTests(unittest.TestCase):
    def test_html_display_size_after_extension_is_removed(self) -> None:
        for raw, expected in (
            ("Отчёт.pdf (12 МБ)", "Отчёт.pdf"),
            ("archive.zip (1,5 ГБ)", "archive.zip"),
            ("tool.exe (1 024 KB)", "tool.exe"),
            ("picture.png(300 bytes)", "picture.png"),
            ("file.docx\u00a0(23,4\u202fКБ)", "file.docx"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(downloader.sanitize_filename(raw), expected)

    def test_non_size_parentheses_are_preserved(self) -> None:
        for name in (
            "report (2024).pdf", "report.pdf (signed)",
            "archive (2 МБ).zip", "report.pdf (12 cm)",
        ):
            with self.subTest(name=name):
                self.assertEqual(downloader.sanitize_filename(name), name)

    def test_html_narod_attachment_label_keeps_windows_extension(self) -> None:
        html = '<a class="narod-attachment" href="https://example.org/report.pdf">report.pdf (2 МБ)</a>'
        items = downloader.extract_attachments(html)
        self.assertEqual(len(items), 1)
        self.assertEqual(downloader.make_unique_name(items[0].name, set()), "report.pdf")

    def test_narod_html_raw_byte_count_after_extension_is_removed(self) -> None:
        html = (
            '<a class="narod-attachment" href="https://example.org/document">'
            'Пример вложения.pdf <span>(2944026)</span></a>'
        )
        items = downloader.extract_attachments(html)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].name, "Пример вложения.pdf")
        self.assertEqual(items[0].source, "narod-attachment")
        self.assertEqual(
            downloader.safe_arcname(downloader.make_unique_name(items[0].name, set())),
            "Пример вложения.pdf",
        )

    def test_numeric_parentheses_outside_narod_are_preserved(self) -> None:
        self.assertEqual(
            downloader.sanitize_filename("report.pdf (2024)"), "report.pdf (2024)"
        )

    def test_windows_invalid_characters_and_backslashes(self) -> None:
        self.assertEqual(downloader.sanitize_filename(r"..\..\evil.txt"), "evil.txt")
        self.assertEqual(
            downloader.sanitize_filename('a<b>c:d"e|f?g*.txt'),
            "a_b_c_d_e_f_g_.txt",
        )

    def test_trailing_dots_and_spaces_removed(self) -> None:
        self.assertEqual(downloader.sanitize_filename("report.txt... "), "report.txt")

    def test_reserved_device_names(self) -> None:
        self.assertEqual(downloader.sanitize_filename("CON.txt"), "_CON.txt")
        self.assertEqual(downloader.sanitize_filename("lpt9"), "_lpt9")
        self.assertEqual(downloader.sanitize_filename("AUX .txt"), "_AUX .txt")
        self.assertEqual(downloader.sanitize_filename("com1.log"), "_com1.log")

    def test_empty_falls_back(self) -> None:
        for name in ("", ".", "..", "   "):
            with self.subTest(name=name):
                self.assertEqual(downloader.sanitize_filename(name), "file")

    def test_long_names_are_truncated_to_utf8_limit(self) -> None:
        name = downloader.sanitize_filename("a" * 500 + ".txt")
        self.assertLessEqual(
            len(name.encode("utf-8")), downloader.MAX_FILENAME_BYTES
        )
        self.assertTrue(name.endswith(".txt"))

    def test_long_unicode_names_are_truncated_without_broken_utf8(self) -> None:
        name = downloader.sanitize_filename("д" * 500 + ".pdf")
        self.assertLessEqual(
            len(name.encode("utf-8")), downloader.MAX_FILENAME_BYTES
        )
        self.assertTrue(name.endswith(".pdf"))
        name.encode("utf-8")  # must not raise


class UrlValidationTests(unittest.TestCase):
    def test_is_dropmefiles(self) -> None:
        self.assertTrue(downloader.is_dropmefiles("https://dropmefiles.com/Demo1"))
        self.assertTrue(downloader.is_dropmefiles("https://www.dropmefiles.com/Demo1"))
        self.assertFalse(downloader.is_dropmefiles("https://dropmefiles.com.evil.example/Demo1"))
        self.assertFalse(downloader.is_dropmefiles("https://example.com/Demo1"))
        self.assertFalse(downloader.is_dropmefiles("not a url"))

    def test_page_url_normalizes(self) -> None:
        self.assertEqual(
            downloader._dropmefiles_page_url("https://www.dropmefiles.com/Demo1/?utm=1#x"),
            "https://dropmefiles.com/Demo1",
        )

    def test_page_url_rejects_unsupported_forms(self) -> None:
        for url in (
            "https://dropmefiles.com/",
            "https://dropmefiles.com/g/abcde",
            "https://dropmefiles.com/Demo1/extra",
            "https://dropmefiles.com/too-long",
        ):
            with self.subTest(url=url):
                with self.assertRaises(downloader.DropMeFilesError):
                    downloader._dropmefiles_page_url(url)


class _FakeResponse:
    def __init__(self, *, status: int = 200, headers: dict | None = None,
                 chunks: list[bytes] | None = None) -> None:
        self.status_code = status
        self.headers = headers or {}
        self._chunks = chunks or []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 1024):
        yield from self._chunks


class _FakeSession:
    def __init__(self, response: _FakeResponse) -> None:
        self.response = response
        self.calls: list[dict] = []

    def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.response


class YandexResolveTests(unittest.TestCase):
    URL = "https://disk.yandex.ru/d/example"

    def _api_response(self, status: int, payload):
        response = mock.Mock(status_code=status)
        response.json.return_value = payload
        return response

    def test_api_success(self) -> None:
        response = self._api_response(200, {"href": "https://downloader.disk.yandex.ru/file"})
        with mock.patch.object(downloader, "request_get", return_value=response):
            href = downloader.yandex_direct(mock.Mock(), self.URL)
        self.assertEqual(href, "https://downloader.disk.yandex.ru/file")

    def test_api_error_is_reported_without_server_text(self) -> None:
        response = self._api_response(404, {
            "error": "DiskPublicResourceNotFoundError",
            "description": "secret token from public key",
        })
        with mock.patch.object(downloader, "request_get", return_value=response):
            with self.assertRaises(downloader.YandexResolveError) as caught:
                downloader.yandex_direct(mock.Mock(), self.URL)
        self.assertIn("HTTP 404 (DiskPublicResourceNotFoundError)", str(caught.exception))
        self.assertNotIn("secret", str(caught.exception))

    def test_api_success_without_href_is_reported(self) -> None:
        response = self._api_response(200, {"href": None})
        with mock.patch.object(downloader, "request_get", return_value=response):
            with self.assertRaisesRegex(downloader.YandexResolveError, "не вернул href"):
                downloader.yandex_direct(mock.Mock(), self.URL)

    def test_resolve_job_propagates_safe_api_error(self) -> None:
        from extractor import AttachmentLink

        response = self._api_response(403, {"error": "Forbidden"})
        with mock.patch.object(downloader, "request_get", return_value=response):
            jobs, failed = downloader.resolve_jobs([
                AttachmentLink(url=self.URL, name="test.bin", source="test")
            ])
        self.assertEqual(jobs, [])
        self.assertIn("HTTP 403 (Forbidden)", failed[0][1])


class MailruStockTests(unittest.TestCase):
    URL = "https://cloud.mail.ru/stock/demo-stock-bundle"
    ID = "demo-stock-bundle"

    def _page(self, *, host="cloclo-stock4.datacloudmail.ru", items=None, count=None):
        if items is None:
            items = [{
                "type": "file", "bundle": self.ID,
                "name": "report final.pdf",
                "stockId": self.ID + "/file123/report final.pdf",
                "dwl_token": "signed-test-token",
                "virus_scan": "pass",
            }]
        dispatcher = {"stock": {"url": f"https://{host}/stock/"}}
        folder = {
            "bundle": "/", "count": {"folders": 0, "files": len(items) if count is None else count},
            "list": items, "dwl_exp": 4_000_000_000,
        }
        return (
            "<script>window.cloudSettings="
            + json.dumps({"dispatcher": dispatcher, "folder": folder})
            + ";</script>"
        )

    def test_resolves_stock_with_signed_cdn_url_and_original_name(self) -> None:
        jobs = downloader.parse_mailru_stock_page(self._page(), self.URL)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0].file_name, "report final.pdf")
        self.assertEqual(jobs[0].source, "mailru-stock")
        self.assertEqual(jobs[0].referer, "https://cloud.mail.ru/")
        self.assertEqual(
            jobs[0].direct_url,
            "https://cloclo-stock4.datacloudmail.ru/stock/get/"
            "signed-test-token/report%20final.pdf",
        )

    def test_resolves_multiple_current_stock_files_without_stock_id(self) -> None:
        items = [
            {
                "type": "file", "bundle": self.ID,
                "id": f"file-{index}", "stock": f"stock-{index}",
                "name": f"report {index}.pdf", "dwl_token": f"signed-{index}",
            }
            for index in range(3)
        ]
        jobs = downloader.parse_mailru_stock_page(self._page(items=items), self.URL)
        self.assertEqual(len(jobs), 3)
        for index, job in enumerate(jobs):
            self.assertEqual(job.file_name, f"report {index}.pdf")
            self.assertEqual(
                job.direct_url,
                f"https://cloclo-stock4.datacloudmail.ru/stock/get/"
                f"signed-{index}/report%20{index}.pdf",
            )

    def test_current_stock_files_are_scanned_individually_before_zip(self) -> None:
        items = [
            {
                "type": "file", "bundle": self.ID, "id": f"file-{index}",
                "name": "report.pdf", "dwl_token": f"signed-{index}",
            }
            for index in range(3)
        ]
        response = mock.Mock(status_code=200, url=self.URL, text=self._page(items=items))
        attachment = downloader.AttachmentLink(self.URL, "")
        downloaded = []
        scanned = []

        def fake_download(session, url, destination, **kwargs):
            downloaded.append(url)
            destination.write_bytes(b"PDF")

        def fake_scan(path):
            scanned.append(path.name)
            return downloader.avscan.ScanResult(
                clean=path.name != "report__2.pdf",
                verdict="clean" if path.name != "report__2.pdf" else "infected",
            )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.zip"
            with (
                mock.patch.object(downloader, "request_get", return_value=response),
                mock.patch.object(downloader, "stream_download", side_effect=fake_download),
                mock.patch.object(downloader.avscan, "scan_path", side_effect=fake_scan),
            ):
                result = downloader.grab_from_attachments_to_zip([attachment], str(out))
            self.assertEqual(result.queued, 3)
            self.assertEqual(len(downloaded), 3)
            self.assertEqual(scanned, ["report.pdf", "report__2.pdf", "report__3.pdf"])
            self.assertEqual(result.saved_files, ["report.pdf", "report__3.pdf"])
            self.assertEqual(len(result.av_blocked), 1)
            with zipfile.ZipFile(out) as archive:
                self.assertEqual(set(archive.namelist()), {
                    "report.pdf", "report__3.pdf", "_report.json",
                })

    def test_incomplete_stock_list_is_rejected(self) -> None:
        with self.assertRaisesRegex(downloader.MailruStockError, "неполный"):
            downloader.parse_mailru_stock_page(self._page(count=2), self.URL)

    def test_untrusted_stock_dispatcher_is_rejected(self) -> None:
        with self.assertRaisesRegex(downloader.MailruStockError, "недоверенный"):
            downloader.parse_mailru_stock_page(self._page(host="127.0.0.1"), self.URL)

    def test_stock_id_must_belong_to_shared_bundle(self) -> None:
        page = self._page(items=[{
            "type": "file", "bundle": self.ID, "name": "x.pdf",
            "stockId": "other-bundle/file/x.pdf", "dwl_token": "signed",
        }])
        with self.assertRaisesRegex(downloader.MailruStockError, "отсутствует ID"):
            downloader.parse_mailru_stock_page(page, self.URL)

    def test_missing_signed_token_blocks_stock_download(self) -> None:
        item = {
            "type": "file", "bundle": self.ID, "name": "x.pdf",
            "stockId": self.ID + "/file/x.pdf", "dwl_token": "",
        }
        with self.assertRaisesRegex(downloader.MailruStockError, "токен"):
            downloader.parse_mailru_stock_page(self._page(items=[item]), self.URL)

    def test_stock_download_error_does_not_leak_signed_token(self) -> None:
        attachment = downloader.AttachmentLink(self.URL, "")
        job = downloader.parse_mailru_stock_page(self._page(), self.URL)[0]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.zip"
            with (
                mock.patch.object(downloader, "resolve_jobs", return_value=([job], [])),
                mock.patch.object(downloader, "stream_download", side_effect=downloader.requests.ConnectionError(job.direct_url)),
            ):
                result = downloader.grab_from_attachments_to_zip([attachment], str(out))
            self.assertEqual(len(result.failed), 1)
            self.assertNotIn("signed-test-token", str(result.failed))
            with zipfile.ZipFile(out) as archive:
                self.assertNotIn("signed-test-token", archive.read("_report.json").decode("utf-8"))

    def test_resolve_jobs_uses_stock_page_instead_of_generic_download(self) -> None:
        response = mock.Mock(status_code=200, url=self.URL, text=self._page())
        attachment = downloader.AttachmentLink(self.URL, "")
        with mock.patch.object(downloader, "request_get", return_value=response):
            jobs, failed = downloader.resolve_jobs([attachment])
        self.assertEqual(failed, [])
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0].source, "mailru-stock")


class StreamDownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dest = Path(self.tmp.name) / "out.bin"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_success_writes_file_and_passes_referer(self) -> None:
        session = _FakeSession(_FakeResponse(
            headers={"Content-Type": "application/octet-stream", "Content-Length": "6"},
            chunks=[b"abc", b"def"],
        ))
        downloader.stream_download(
            session, "https://drop3.dropmefiles.com/dl/Demo1/1",
            self.dest, referer="https://dropmefiles.com/Demo1",
        )
        self.assertEqual(self.dest.read_bytes(), b"abcdef")
        self.assertEqual(session.calls[0]["headers"], {"Referer": "https://dropmefiles.com/Demo1"})

    def test_truncated_body_raises_and_leaves_no_file(self) -> None:
        session = _FakeSession(_FakeResponse(
            headers={"Content-Type": "application/octet-stream", "Content-Length": "10"},
            chunks=[b"abc"],
        ))
        with self.assertRaisesRegex(IOError, "неполная загрузка"):
            downloader.stream_download(session, "https://drop3.dropmefiles.com/x", self.dest)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.dest.parent.iterdir()), [])

    def test_existing_file_is_untouched_on_failure(self) -> None:
        self.dest.write_bytes(b"OLD")
        session = _FakeSession(_FakeResponse(
            headers={"Content-Type": "application/octet-stream", "Content-Length": "10"},
            chunks=[b"abc"],
        ))
        with self.assertRaises(IOError):
            downloader.stream_download(session, "https://drop3.dropmefiles.com/x", self.dest)
        self.assertEqual(self.dest.read_bytes(), b"OLD")

    def test_html_error_page_is_rejected(self) -> None:
        session = _FakeSession(_FakeResponse(
            headers={"Content-Type": "text/html; charset=UTF-8"},
            chunks=[b"<html>expired</html>"],
        ))
        with self.assertRaisesRegex(IOError, "HTML"):
            downloader.stream_download(session, "https://drop3.dropmefiles.com/x", self.dest)
        self.assertFalse(self.dest.exists())

    def test_cdn_404_reports_host_but_not_private_url_token(self) -> None:
        response = _FakeResponse(status=404)
        response.url = "https://cloclo59.datacloudmail.ru/get/token-secret/file"
        session = _FakeSession(response)
        with self.assertRaisesRegex(IOError, "HTTP 404 при скачивании с cloclo59.datacloudmail.ru") as error:
            downloader.stream_download(session, "https://cloud.mail.ru/public/file", self.dest)
        self.assertNotIn("token-secret", str(error.exception))
        self.assertFalse(self.dest.exists())

    def test_html_with_attachment_disposition_is_allowed(self) -> None:
        session = _FakeSession(_FakeResponse(
            headers={
                "Content-Type": "text/html",
                "Content-Disposition": 'attachment; filename="page.html"',
            },
            chunks=[b"<html>file</html>"],
        ))
        downloader.stream_download(session, "https://drop3.dropmefiles.com/x", self.dest)
        self.assertEqual(self.dest.read_bytes(), b"<html>file</html>")


class SafeHttpTests(unittest.TestCase):
    def test_any_public_host_and_mailru_cdn_redirect_are_allowed(self) -> None:
        first = _FakeResponse(status=302, headers={
            "Location": "https://cloclo59.datacloudmail.ru/download"
        })
        second = _FakeResponse(status=200)

        class QueueSession:
            def __init__(self):
                self.responses = [first, second]
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                return self.responses.pop(0)

        session = QueueSession()
        self.assertIs(downloader.request_get(
            session, "https://cloud.mail.ru/public/abcd", None
        ), second)
        self.assertEqual(session.calls[1], "https://cloclo59.datacloudmail.ru/download")

    def test_direct_public_url_is_queued_for_av_scan(self) -> None:
        attachment = downloader.AttachmentLink("https://example.org/file.bin", "")
        jobs, failed = downloader.resolve_jobs([attachment])
        self.assertEqual(failed, [])
        self.assertEqual(jobs[0].file_name, "file.bin")

    def test_session_uses_pinned_adapter_not_environment_proxy(self) -> None:
        session = downloader.build_session()
        self.assertFalse(session.trust_env)
        self.assertIsInstance(session.adapters["https://"], downloader.PublicHTTPAdapter)

    def test_redirect_to_untrusted_host_is_not_followed(self) -> None:
        session = _FakeSession(_FakeResponse(
            status=302,
            headers={"Location": "http://127.0.0.1/private"},
        ))
        with self.assertRaisesRegex(IOError, "неразрешённый хост"):
            downloader.request_get(
                session,
                "https://dropmefiles.com/Demo1",
                {"dropmefiles.com"},
                timeout=1,
            )
        self.assertEqual(len(session.calls), 1)
        self.assertFalse(session.calls[0]["allow_redirects"])

    def test_redirect_to_trusted_cdn_is_followed(self) -> None:
        first = _FakeResponse(
            status=302,
            headers={"Location": "https://drop3.dropmefiles.com/dl/file"},
        )
        second = _FakeResponse(status=200)

        class QueueSession:
            def __init__(self):
                self.responses = [first, second]
                self.calls = []

            def get(self, url, **kwargs):
                self.calls.append(url)
                return self.responses.pop(0)

        session = QueueSession()
        response = downloader.request_get(
            session,
            "https://dropmefiles.com/Demo1",
            {"dropmefiles.com"},
            timeout=1,
        )
        self.assertIs(response, second)
        self.assertEqual(
            session.calls,
            [
                "https://dropmefiles.com/Demo1",
                "https://drop3.dropmefiles.com/dl/file",
            ],
        )

    def test_final_response_url_is_validated(self) -> None:
        response = _FakeResponse(status=200)
        response.url = "http://127.0.0.1/internal"
        session = _FakeSession(response)
        with self.assertRaisesRegex(IOError, "конечный URL"):
            downloader.request_get(
                session,
                "https://dropmefiles.com/Demo1",
                {"dropmefiles.com"},
            )

    def test_unique_redirects_are_bounded(self) -> None:
        class RedirectSession:
            def __init__(self):
                self.calls = 0

            def get(self, url, **kwargs):
                self.calls += 1
                return _FakeResponse(
                    status=302,
                    headers={"Location": f"/redirect/{self.calls}"},
                )

        session = RedirectSession()
        with (
            mock.patch.object(downloader, "HTTP_MAX_REDIRECTS", 2),
            self.assertRaisesRegex(IOError, "слишком много"),
        ):
            downloader.request_get(
                session,
                "https://dropmefiles.com/start",
                {"dropmefiles.com"},
            )
        self.assertEqual(session.calls, 3)

    def test_transient_connection_error_is_retried(self) -> None:
        class FlakySession(_FakeSession):
            def get(self, url, **kwargs):
                self.calls.append({"url": url, **kwargs})
                if len(self.calls) == 1:
                    raise downloader.requests.ConnectionError("temporary")
                return self.response

        session = FlakySession(_FakeResponse(status=200))
        with (
            mock.patch.object(downloader, "HTTP_RETRIES", 2),
            mock.patch.object(downloader.time, "sleep") as sleep,
        ):
            response = downloader.request_get(
                session,
                "https://dropmefiles.com/Demo1",
                {"dropmefiles.com"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(session.calls), 2)
        sleep.assert_called_once()

    def test_mailru_filename_url_encoding(self) -> None:
        payload = {
            "list": [
                {
                    "type": "file",
                    "name": "a?#%.txt",
                    "weblink": "folder/a?#%.txt",
                }
            ]
        }
        with mock.patch.object(
            downloader, "mailru_list_dir", return_value=payload
        ):
            files = downloader.mailru_collect_files(
                object(), "folder", "https://cloc.cloud.mail.ru"
            )
        self.assertEqual(
            files[0][0],
            "https://cloc.cloud.mail.ru/folder/a%3F%23%25.txt",
        )

    def test_mailru_file_weblink_is_resource_id_not_parent_directory(self) -> None:
        payload = {"list": [{
            "type": "file", "name": "sample.pdf", "weblink": "Demo/fixture-id",
        }]}
        with mock.patch.object(downloader, "mailru_list_dir", return_value=payload):
            files = downloader.mailru_collect_files(
                object(), "Demo/fixture-id",
                "https://cloclo55.cloud.mail.ru/public/token/g/no",
            )
        self.assertEqual(files, [(
            "https://cloclo55.cloud.mail.ru/public/token/g/no/Demo/fixture-id",
            "sample.pdf",
        )])

    def test_mailru_nested_folder_uses_resource_weblink(self) -> None:
        def list_dir(_session, path, **_kwargs):
            if path == "AbCd/root":
                return {"list": [{"type": "folder", "name": "folder", "weblink": "AbCd/dir-id"}]}
            self.assertEqual(path, "AbCd/dir-id")
            return {"list": [{"type": "file", "name": "report.pdf", "weblink": "AbCd/file-id"}]}

        with mock.patch.object(downloader, "mailru_list_dir", side_effect=list_dir):
            files = downloader.mailru_collect_files(
                object(), "AbCd/root", "https://cloc.cloud.mail.ru/public/key/g/no"
            )
        self.assertEqual(files, [(
            "https://cloc.cloud.mail.ru/public/key/g/no/AbCd/file-id",
            "report.pdf",
        )])

    def test_mailru_base_url_must_be_trusted(self) -> None:
        attachment = downloader.AttachmentLink(
            "https://cloud.mail.ru/public/AbCd/123", "file"
        )
        with mock.patch.object(
            downloader,
            "mailru_base_url_from_public_page",
            return_value="http://127.0.0.1/internal",
        ):
            jobs, failed = downloader.resolve_jobs([attachment])
        self.assertEqual(jobs, [])
        self.assertIn("untrusted host", failed[0][1])


class ZipPackingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.out = self.dir / "out.zip"
        self.report = self.dir / "_report.json"
        self.report.write_text('{"saved_files": ["good.txt"]}', encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_zip_contains_only_saved_files_and_report(self) -> None:
        (self.dir / "good.txt").write_text("good", encoding="utf-8")
        (self.dir / "stray.txt").write_text("must not leak", encoding="utf-8")

        downloader.pack_zip_from_saved_files(
            self.out, self.dir, ["good.txt"], self.report
        )

        with zipfile.ZipFile(self.out) as archive:
            self.assertEqual(sorted(archive.namelist()), ["_report.json", "good.txt"])
            self.assertEqual(archive.read("good.txt"), b"good")

    def test_missing_saved_file_fails_before_creating_zip(self) -> None:
        with self.assertRaisesRegex(IOError, "не найдены"):
            downloader.pack_zip_from_saved_files(
                self.out, self.dir, ["missing.txt"], self.report
            )
        self.assertFalse(self.out.exists())

    def test_unsafe_names_are_rejected(self) -> None:
        for bad in (
            "../evil.txt",
            "/etc/passwd",
            "..",
            "",
            "..\\..\\Windows\\Startup\\x.exe",
            "a/b.txt",
            "a\\b.txt",
            "CON.txt",
            "trailing. ",
        ):
            with self.subTest(name=bad):
                with self.assertRaisesRegex(IOError, "недопустимое имя"):
                    downloader.pack_zip_from_saved_files(
                        self.out, self.dir, [bad], self.report
                    )
                self.assertFalse(self.out.exists())

    def test_safe_arcname_accepts_sanitized_name(self) -> None:
        self.assertEqual(downloader.safe_arcname("report.txt"), "report.txt")
        self.assertEqual(
            downloader.safe_arcname(downloader.sanitize_filename("CON.txt")),
            "_CON.txt",
        )

    def test_report_name_is_reserved_and_names_are_casefold_unique(self) -> None:
        used = set()
        first = downloader.make_unique_name("Report.TXT", used)
        second = downloader.make_unique_name("report.txt", used)
        report = downloader.make_unique_name("_report.json", used)
        self.assertNotEqual(first.casefold(), second.casefold())
        self.assertNotEqual(report.casefold(), "_report.json")

    def test_duplicate_casefold_zip_names_are_rejected(self) -> None:
        (self.dir / "A.txt").write_text("a", encoding="utf-8")
        (self.dir / "a.TXT").write_text("b", encoding="utf-8")
        with self.assertRaisesRegex(IOError, "дубликат"):
            downloader.pack_zip_from_saved_files(
                self.out, self.dir, ["A.txt", "a.TXT"], self.report
            )
        self.assertFalse(self.out.exists())

    def test_downloaded_report_name_cannot_replace_real_report(self) -> None:
        (self.dir / "_report.json").write_text("fake", encoding="utf-8")
        with self.assertRaisesRegex(IOError, "зарезервированное"):
            downloader.pack_zip_from_saved_files(
                self.out, self.dir, ["_report.json"], self.report
            )
        self.assertFalse(self.out.exists())

    def test_overlong_saved_name_is_rejected(self) -> None:
        bad = "a" * (downloader.MAX_FILENAME_BYTES + 1)
        with self.assertRaisesRegex(IOError, "недопустимое имя"):
            downloader.pack_zip_from_saved_files(
                self.out, self.dir, [bad], self.report
            )
        self.assertFalse(self.out.exists())


class ZipInvariantTests(unittest.TestCase):
    def test_zip_equals_saved_files_plus_report(self) -> None:
        jobs = [
            downloader.ResolvedJob("u1", "https://drop3.dropmefiles.com/1", "a.txt", "dropmefiles"),
            downloader.ResolvedJob("u2", "https://drop3.dropmefiles.com/2", "b.txt", "dropmefiles"),
            downloader.ResolvedJob("u3", "https://drop3.dropmefiles.com/3", "c.txt", "dropmefiles"),
        ]
        attachments = [
            downloader.AttachmentLink("u1", "one"),
            downloader.AttachmentLink("u2", "two"),
            downloader.AttachmentLink("u3", "three"),
        ]

        def fake_stream(session, url, destination, referer=None, allowed_hosts=None) -> None:
            if url.endswith("/3"):
                raise IOError("connection lost")
            destination.write_bytes(f"data:{url}".encode())

        def fake_scan(path):
            if path.name == "b.txt":
                return SimpleNamespace(
                    clean=False, verdict="обнаружена угроза", warning=""
                )
            return SimpleNamespace(clean=True, verdict="clean", warning="")

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.zip"
            with (
                mock.patch.object(downloader, "resolve_jobs", return_value=(jobs, [])),
                mock.patch.object(downloader, "build_session", return_value=object()),
                mock.patch.object(downloader, "stream_download", side_effect=fake_stream),
                mock.patch.object(downloader.avscan, "scan_path", side_effect=fake_scan),
            ):
                result = downloader.grab_from_attachments_to_zip(
                    attachments, str(out)
                )

            self.assertEqual(result.saved_files, ["a.txt"])
            self.assertEqual(result.queued, 3)
            self.assertEqual(result.discovered, 3)
            self.assertEqual(len(result.failed), 2)
            self.assertEqual([item["file_name"] for item in result.av_blocked], ["b.txt"])

            with zipfile.ZipFile(out) as archive:
                self.assertEqual(
                    sorted(archive.namelist()), ["_report.json", "a.txt"]
                )
                report = json.loads(archive.read("_report.json"))

        self.assertEqual(report["saved_files"], ["a.txt"])
        self.assertEqual(report["queued_downloads"], 3)
        self.assertEqual(report["discovered_links"], 3)
        self.assertEqual(len(report["failed"]), 2)
        self.assertEqual(
            [item["file_name"] for item in report["av_blocked"]], ["b.txt"]
        )
        self.assertEqual(report["av_warnings"], [])

    def test_password_protected_warning_is_reported(self) -> None:
        jobs = [
            downloader.ResolvedJob("u1", "https://drop3.dropmefiles.com/1", "protected.zip", "dropmefiles"),
        ]
        attachments = [downloader.AttachmentLink("u1", "one")]

        def fake_stream(session, url, destination, referer=None, allowed_hosts=None) -> None:
            destination.write_bytes(b"data")

        def fake_scan(path):
            return SimpleNamespace(
                clean=True,
                verdict="password-protected — пропущен по политике, содержимое не проверено",
                warning="password-protected",
            )

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out.zip"
            with (
                mock.patch.object(downloader, "resolve_jobs", return_value=(jobs, [])),
                mock.patch.object(downloader, "build_session", return_value=object()),
                mock.patch.object(downloader, "stream_download", side_effect=fake_stream),
                mock.patch.object(downloader.avscan, "scan_path", side_effect=fake_scan),
            ):
                result = downloader.grab_from_attachments_to_zip(
                    attachments, str(out)
                )

            self.assertEqual(result.saved_files, ["protected.zip"])
            self.assertEqual(result.av_blocked, [])
            self.assertEqual(len(result.av_warnings), 1)
            self.assertEqual(
                result.av_warnings[0]["warning"], "password-protected"
            )

            with zipfile.ZipFile(out) as archive:
                report = json.loads(archive.read("_report.json"))

        self.assertEqual(
            [item["file_name"] for item in report["av_warnings"]],
            ["protected.zip"],
        )


if __name__ == "__main__":
    unittest.main()
