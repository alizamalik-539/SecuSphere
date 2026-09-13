import unittest

from vulnscanner.checks.sqli import (
    LocalLabOnlyError as SQLiLocalLabOnlyError,
    check_dvwa_sqli,
)
from vulnscanner.checks.xss import (
    LocalLabOnlyError as XSSLocalLabOnlyError,
    check_dvwa_reflected_xss,
)


class TestActiveLabGuards(unittest.TestCase):

    def test_sqli_rejects_external_target(self):
        with self.assertRaises(
            SQLiLocalLabOnlyError
        ):
            check_dvwa_sqli(
                object(),
                "http://example.com",
            )

    def test_sqli_rejects_localhost_lookalike(self):
        with self.assertRaises(
            SQLiLocalLabOnlyError
        ):
            check_dvwa_sqli(
                object(),
                "http://localhost.evil.com",
            )

    def test_xss_rejects_external_target(self):
        with self.assertRaises(
            XSSLocalLabOnlyError
        ):
            check_dvwa_reflected_xss(
                object(),
                "http://example.com",
            )

    def test_xss_rejects_localhost_lookalike(self):
        with self.assertRaises(
            XSSLocalLabOnlyError
        ):
            check_dvwa_reflected_xss(
                object(),
                "http://localhost.evil.com",
            )


if __name__ == "__main__":
    unittest.main()
