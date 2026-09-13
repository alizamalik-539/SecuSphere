import unittest
from unittest.mock import Mock, patch

import requests

from vulnscanner.http_client import HttpClientError
from vulnscanner.web_http import fetch_public_url


class TestWebHttp(unittest.TestCase):
    @patch("vulnscanner.web_http.validate_web_target")
    @patch("vulnscanner.web_http.requests.get")
    def test_returns_public_response_without_redirect(
        self,
        mock_get,
        mock_validate,
    ):
        mock_validate.return_value = "https://example.com"
        response = Mock(status_code=200, headers={})
        mock_get.return_value = response

        result = fetch_public_url("https://example.com")

        self.assertIs(result, response)
        mock_validate.assert_called_once_with("https://example.com")
        mock_get.assert_called_once_with(
            "https://example.com",
            timeout=10,
            allow_redirects=False,
        )

    @patch("vulnscanner.web_http.validate_web_target")
    @patch("vulnscanner.web_http.requests.get")
    def test_relative_redirect_is_revalidated(
        self,
        mock_get,
        mock_validate,
    ):
        mock_validate.side_effect = [
            "https://example.com/start",
            "https://example.com/login",
        ]
        redirect = Mock(
            status_code=302,
            headers={"Location": "/login"},
        )
        final = Mock(status_code=200, headers={})
        mock_get.side_effect = [redirect, final]

        result = fetch_public_url("https://example.com/start")

        self.assertIs(result, final)
        self.assertEqual(mock_validate.call_count, 2)
        mock_validate.assert_any_call("https://example.com/login")

    @patch("vulnscanner.web_http.validate_web_target")
    @patch("vulnscanner.web_http.requests.get")
    def test_redirect_to_private_target_is_rejected(
        self,
        mock_get,
        mock_validate,
    ):
        mock_validate.side_effect = [
            "https://example.com",
            ValueError("private target rejected"),
        ]
        mock_get.return_value = Mock(
            status_code=302,
            headers={"Location": "http://127.0.0.1/admin"},
        )

        with self.assertRaisesRegex(
            ValueError,
            "private target rejected",
        ):
            fetch_public_url("https://example.com")

        self.assertEqual(mock_get.call_count, 1)

    @patch("vulnscanner.web_http.validate_web_target")
    @patch("vulnscanner.web_http.requests.get")
    def test_too_many_redirects_are_rejected(
        self,
        mock_get,
        mock_validate,
    ):
        mock_validate.side_effect = lambda url: url
        mock_get.return_value = Mock(
            status_code=302,
            headers={"Location": "/next"},
        )

        with self.assertRaisesRegex(
            HttpClientError,
            "Too many redirects",
        ):
            fetch_public_url(
                "https://example.com",
                max_redirects=2,
            )

        self.assertEqual(mock_get.call_count, 3)

    @patch("vulnscanner.web_http.validate_web_target")
    @patch("vulnscanner.web_http.requests.get")
    def test_network_error_is_wrapped(
        self,
        mock_get,
        mock_validate,
    ):
        mock_validate.return_value = "https://example.com"
        mock_get.side_effect = requests.RequestException("boom")

        with self.assertRaisesRegex(
            HttpClientError,
            "Unable to reach target",
        ):
            fetch_public_url("https://example.com")


if __name__ == "__main__":
    unittest.main()
