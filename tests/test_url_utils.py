import unittest

from vulnscanner.url_utils import validate_url


class TestValidateUrl(unittest.TestCase):

    def test_accepts_http_url(self):
        result = validate_url(
            "http://example.com"
        )

        self.assertEqual(
            result,
            "http://example.com",
        )

    def test_accepts_https_url(self):
        result = validate_url(
            "https://example.com/path"
        )

        self.assertEqual(
            result,
            "https://example.com/path",
        )

    def test_strips_whitespace(self):
        result = validate_url(
            "  https://example.com  "
        )

        self.assertEqual(
            result,
            "https://example.com",
        )

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            validate_url(
                "ftp://example.com"
            )

    def test_rejects_missing_hostname(self):
        with self.assertRaises(ValueError):
            validate_url(
                "https://"
            )


if __name__ == "__main__":
    unittest.main()
