import socket
import unittest
from unittest.mock import patch

from vulnscanner.web_target import validate_web_target


class TestWebTargetValidation(unittest.TestCase):
    @patch("vulnscanner.web_target.socket.getaddrinfo")
    def test_accepts_public_target(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]

        target = validate_web_target("https://example.com")

        self.assertEqual(target, "https://example.com")

    @patch("vulnscanner.web_target.socket.getaddrinfo")
    def test_rejects_loopback_target(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))
        ]

        with self.assertRaisesRegex(ValueError, "cannot target private"):
            validate_web_target("http://example.test")

    @patch("vulnscanner.web_target.socket.getaddrinfo")
    def test_rejects_private_target(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.10", 80))
        ]

        with self.assertRaisesRegex(ValueError, "cannot target private"):
            validate_web_target("http://example.test")

    @patch("vulnscanner.web_target.socket.getaddrinfo")
    def test_rejects_mixed_public_private_resolution(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.20", 443)),
        ]

        with self.assertRaisesRegex(ValueError, "cannot target private"):
            validate_web_target("https://example.test")

    @patch("vulnscanner.web_target.socket.getaddrinfo")
    def test_rejects_unresolvable_hostname(self, mock_getaddrinfo):
        mock_getaddrinfo.side_effect = socket.gaierror("not found")

        with self.assertRaisesRegex(ValueError, "could not be resolved"):
            validate_web_target("https://missing.example")


if __name__ == "__main__":
    unittest.main()
