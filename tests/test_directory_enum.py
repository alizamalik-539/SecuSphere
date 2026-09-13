import unittest
from unittest.mock import patch

import requests

from vulnscanner.directory_enum import (
    classify_status,
    enumerate_directories,
)


class FakeResponse:

    def __init__(
        self,
        status_code,
        headers=None,
    ):
        self.status_code = status_code
        self.headers = headers or {}


class TestDirectoryEnumeration(unittest.TestCase):

    def test_status_classification(self):
        self.assertEqual(
            classify_status(200),
            "Accessible",
        )
        self.assertEqual(
            classify_status(302),
            "Redirect",
        )
        self.assertEqual(
            classify_status(403),
            "Restricted",
        )
        self.assertEqual(
            classify_status(404),
            "Not Found",
        )
        self.assertEqual(
            classify_status(500),
            "Other",
        )

    @patch(
        "vulnscanner.directory_enum.requests.get"
    )
    def test_enumeration_builds_results(
        self,
        mock_get,
    ):
        mock_get.side_effect = [
            FakeResponse(200),
            FakeResponse(
                302,
                {
                    "Location": "/login.php"
                },
            ),
            FakeResponse(403),
            FakeResponse(404),
        ]

        results = enumerate_directories(
            "http://127.0.0.1:4280/login.php",
            paths=[
                "/admin/",
                "/docs/",
                "/config/",
                "/missing/",
            ],
        )

        self.assertEqual(
            len(results),
            4,
        )

        self.assertEqual(
            results[0].url,
            "http://127.0.0.1:4280/admin/",
        )
        self.assertEqual(
            results[0].classification,
            "Accessible",
        )

        self.assertEqual(
            results[1].classification,
            "Redirect",
        )
        self.assertEqual(
            results[1].location,
            "/login.php",
        )

        self.assertEqual(
            results[2].classification,
            "Restricted",
        )

        self.assertEqual(
            results[3].classification,
            "Not Found",
        )

    @patch(
        "vulnscanner.directory_enum.requests.get"
    )
    def test_network_error_is_skipped(
        self,
        mock_get,
    ):
        mock_get.side_effect = [
            requests.RequestException(
                "connection failed"
            ),
            FakeResponse(200),
        ]

        results = enumerate_directories(
            "http://127.0.0.1:4280",
            paths=[
                "/broken/",
                "/working/",
            ],
        )

        self.assertEqual(
            len(results),
            1,
        )
        self.assertEqual(
            results[0].path,
            "/working/",
        )


if __name__ == "__main__":
    unittest.main()
