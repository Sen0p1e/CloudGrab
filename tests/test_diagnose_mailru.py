import contextlib
import io
import unittest
from unittest import mock

import diagnose_mailru


class MailruDiagnosticTests(unittest.TestCase):
    def test_shows_cdn_404_without_reading_file_body(self):
        response = mock.MagicMock()
        response.status_code = 404
        response.url = "https://cloclo59.datacloudmail.ru/get/file?token=secret"
        response.__enter__.return_value = response
        out = io.StringIO()
        with (
            mock.patch.object(diagnose_mailru.sys, "argv", ["diagnose_mailru.py", "https://cloud.mail.ru/public/Demo/fixture-id"]),
            mock.patch.object(diagnose_mailru, "build_session"),
            mock.patch.object(diagnose_mailru, "mailru_base_url_from_public_page", return_value="https://cloc.cloud.mail.ru/get"),
            mock.patch.object(diagnose_mailru, "mailru_list_dir", return_value={"list": [{"type": "file", "name": "test.txt", "weblink": "Demo/fixture-id/test.txt"}]}),
            mock.patch.object(diagnose_mailru, "mailru_collect_files", return_value=[("https://cloc.cloud.mail.ru/get/Demo/fixture-id/test.txt?token=secret", "test.txt")]),
            mock.patch.object(diagnose_mailru, "request_get", return_value=response),
            contextlib.redirect_stdout(out),
        ):
            self.assertEqual(diagnose_mailru.main(), 0)
        text = out.getvalue()
        self.assertIn("status: 404", text)
        self.assertIn("cloclo59.datacloudmail.ru", text)
        self.assertNotIn("secret", text)
        response.iter_content.assert_not_called()


if __name__ == "__main__":
    unittest.main()
