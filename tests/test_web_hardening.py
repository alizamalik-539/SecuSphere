import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from vulnscanner.web_api import (
    MAX_SCAN_REQUEST_BYTES,
    _RATE_LIMIT_STATE,
    app,
)


client = TestClient(app)


class TestWebHardening(unittest.TestCase):
    def setUp(self):
        _RATE_LIMIT_STATE.clear()

    def tearDown(self):
        _RATE_LIMIT_STATE.clear()

    def test_security_headers_are_present(self):
        response = client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers.get("x-content-type-options"),
            "nosniff",
        )
        self.assertEqual(
            response.headers.get("x-frame-options"),
            "DENY",
        )
        self.assertEqual(
            response.headers.get("referrer-policy"),
            "no-referrer",
        )
        self.assertIn(
            "default-src 'self'",
            response.headers.get("content-security-policy", ""),
        )

    def test_api_responses_disable_caching(self):
        response = client.get("/api/scans/history")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.headers.get("cache-control"),
            "no-store",
        )

    def test_large_scan_request_is_rejected(self):
        oversized = "x" * (MAX_SCAN_REQUEST_BYTES + 1)

        response = client.post(
            "/api/scans",
            content=oversized,
            headers={
                "content-type": "application/json",
            },
        )

        self.assertEqual(response.status_code, 413)

    def test_unknown_scan_fields_are_rejected(self):
        response = client.post(
            "/api/scans",
            json={
                "target": "https://example.com",
                "ai": False,
                "unexpected": True,
            },
        )

        self.assertEqual(response.status_code, 422)

    def test_report_cleanup_keeps_newest_directories(self):
        from vulnscanner import web_api

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            for index in range(4):
                scan_dir = root / f"scan-{index}"
                scan_dir.mkdir()
                marker = scan_dir / "marker.txt"
                marker.write_text(
                    json.dumps({"index": index}),
                    encoding="utf-8",
                )

            dirs = sorted(root.iterdir())

            for index, scan_dir in enumerate(dirs):
                timestamp = 1000 + index
                scan_dir.touch()
                marker = scan_dir / "marker.txt"
                marker.touch()
                import os
                os.utime(scan_dir, (timestamp, timestamp))

            with patch.object(web_api, "REPORTS_DIR", root), patch.object(
                web_api,
                "REPORT_RETENTION",
                2,
            ):
                web_api._cleanup_old_reports()

            remaining = sorted(path.name for path in root.iterdir())

        self.assertEqual(
            remaining,
            ["scan-2", "scan-3"],
        )


if __name__ == "__main__":
    unittest.main()
