from __future__ import annotations

import unittest
from unittest import mock

import notify


class NotifyPayloadTests(unittest.TestCase):
    def test_zabbix_value_contains_ip_user_and_url(self) -> None:
        with (
            mock.patch.object(notify, "ZABBIX_ENABLED", True),
            mock.patch.object(
                notify,
                "_send_zabbix_packet",
                return_value=(True, '{"response":"success"}'),
            ) as send,
        ):
            notify.notify_download_request(
                "198.51.100.50", "demo.user", "https://dropmefiles.com/Demo1"
            )

        payload = send.call_args.args[0]
        self.assertEqual(
            payload["data"][0]["value"],
            "198.51.100.50 | demo.user | https://dropmefiles.com/Demo1",
        )

    def test_multiple_links_use_one_packet(self) -> None:
        with (
            mock.patch.object(notify, "ZABBIX_ENABLED", True),
            mock.patch.object(
                notify,
                "_send_zabbix_packet",
                return_value=(True, '{"response":"success"}'),
            ) as send,
        ):
            notify.notify_download_requests(
                "198.51.100.50",
                "demo.user",
                ["https://example/1", "https://example/2"],
            )

        send.assert_called_once()
        payload = send.call_args.args[0]
        self.assertEqual(len(payload["data"]), 2)
        self.assertEqual(
            [item["value"] for item in payload["data"]],
            [
                "198.51.100.50 | demo.user | https://example/1",
                "198.51.100.50 | demo.user | https://example/2",
            ],
        )

    def test_failed_item_is_not_treated_as_success(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "failed to process"):
            notify._validate_zabbix_response(
                '{"response":"success","info":"processed: 0; failed: 1; total: 1"}',
                1,
            )

    def test_malformed_json_is_not_treated_as_success(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "malformed JSON"):
            notify._validate_zabbix_response("not json", 1)

    def test_disabled_notify_sends_nothing(self) -> None:
        with (
            mock.patch.object(notify, "ZABBIX_ENABLED", False),
            mock.patch.object(notify, "_send_zabbix_packet") as send,
        ):
            notify.notify_download_request("198.51.100.50", "demo.user", "https://x")
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
