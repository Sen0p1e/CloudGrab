import contextlib
import io
import unittest
from unittest import mock

import diagnose_stock
from downloader import ResolvedJob


class StockDiagnosticTests(unittest.TestCase):
    def test_error_preview_is_bounded_and_hides_signed_key(self) -> None:
        url = "https://cloud.mail.ru/stock/example"
        job = ResolvedJob(
            url,
            "https://cdn.datacloudmail.ru/stock/get/private-token/file.pdf",
            "file.pdf",
            "mailru-stock",
        )
        response = mock.MagicMock()
        response.status_code = 400
        response.url = job.direct_url
        response.headers = {"Content-Type": "text/html"}
        response.__enter__.return_value = response
        response.iter_content.return_value = iter([b"invalid private-token", b"other"])
        output = io.StringIO()
        with (
            mock.patch.object(diagnose_stock.sys, "argv", ["diagnose_stock.py", url]),
            mock.patch.object(diagnose_stock, "build_session"),
            mock.patch.object(diagnose_stock, "resolve_mailru_stock", return_value=[job]),
            mock.patch.object(diagnose_stock, "request_get", return_value=response),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(diagnose_stock.main(), 0)
        self.assertIn("HTTP: 400", output.getvalue())
        self.assertIn("invalid <redacted>", output.getvalue())
        self.assertNotIn("private-token", output.getvalue())
        self.assertIn("/stock/get/<redacted>/file.pdf", output.getvalue())
        response.iter_content.assert_called_once_with(chunk_size=512)


if __name__ == "__main__":
    unittest.main()
