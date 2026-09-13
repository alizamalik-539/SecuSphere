import tempfile
import unittest
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from fastapi.testclient import TestClient

import vulnscanner.web_api as web_api


client = TestClient(web_api.app)


class TestWebDownloads(unittest.TestCase):
    def test_html_report_download(self):
        scan_id = uuid4()

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(web_api, "REPORTS_DIR", Path(temp_dir)):
                path = Path(temp_dir) / str(scan_id) / "report.html"
                path.parent.mkdir(parents=True)
                path.write_text("<html>report</html>", encoding="utf-8")

                response = client.get(
                    f"/api/scans/{scan_id}/report.html"
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertEqual(response.text, "<html>report</html>")
        self.assertIn("attachment", response.headers["content-disposition"])

    def test_json_report_download(self):
        scan_id = uuid4()

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(web_api, "REPORTS_DIR", Path(temp_dir)):
                path = Path(temp_dir) / str(scan_id) / "report.json"
                path.parent.mkdir(parents=True)
                path.write_text('{"ok": true}', encoding="utf-8")

                response = client.get(
                    f"/api/scans/{scan_id}/report.json"
                )

        self.assertEqual(response.status_code, 200)
        self.assertIn("application/json", response.headers["content-type"])
        self.assertEqual(response.json(), {"ok": True})
        self.assertIn("attachment", response.headers["content-disposition"])

    def test_missing_report_returns_404(self):
        scan_id = uuid4()

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(web_api, "REPORTS_DIR", Path(temp_dir)):
                response = client.get(
                    f"/api/scans/{scan_id}/report.html"
                )

        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()["detail"], "Report not found")


if __name__ == "__main__":
    unittest.main()
