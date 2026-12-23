import socket
import unittest
from unittest import mock

import safe_http


class PublicAddressTests(unittest.TestCase):
    def test_public_dns_answer_is_used(self):
        with mock.patch.object(safe_http.socket, "getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        ]):
            self.assertEqual(safe_http.public_address("example.org"), "8.8.8.8")

    def test_mixed_public_and_private_answers_fail_closed(self):
        with mock.patch.object(safe_http.socket, "getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]):
            self.assertIsNone(safe_http.public_address("example.org"))

    def test_new_connection_pins_ip_without_changing_tls_hostname(self):
        connection = safe_http.PublicHTTPSConnection("example.org", 443)
        with (
            mock.patch.object(safe_http, "public_address", return_value="8.8.8.8"),
            mock.patch.object(safe_http.socket_connection, "create_connection", return_value="socket") as connect,
        ):
            self.assertEqual(connection._new_conn(), "socket")
            self.assertEqual(connection.host, "example.org")
            connect.assert_called_once()
            self.assertEqual(connect.call_args.args[0], ("8.8.8.8", 443))

    def test_private_connection_fails_before_socket(self):
        connection = safe_http.PublicHTTPConnection("example.org", 80)
        with (
            mock.patch.object(safe_http, "public_address", return_value=None),
            mock.patch.object(safe_http.socket_connection, "create_connection") as connect,
        ):
            with self.assertRaises(safe_http.NewConnectionError):
                connection._new_conn()
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
