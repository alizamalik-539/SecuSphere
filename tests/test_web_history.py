import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from vulnscanner.web_api import app


client = TestClient(app)


class TestWebHistory(unittest.TestCase):
    def test_empty_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "vulnscanner.web_api.REPORTS_DIR",
                Path(tmp),
            ):
                response = client.get(
                    "/api/scans/history"
                )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"scans": []},
        )

    def test_history_reads_saved_reports_newest_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_id = uuid4()
            second_id = uuid4()

            first_dir = root / str(first_id)
            second_dir = root / str(second_id)
            first_dir.mkdir()
            second_dir.mkdir()

            first_payload = {
                "target": "https://first.example/",
                "generated_at": "2026-09-15T09:00:00+00:00",
                "total_findings": 1,
                "risk_summary": {
                    "Critical": 0,
                    "High": 0,
                    "Medium": 1,
                    "Low": 0,
                    "Informational": 0,
                },
                "findings": [
                    {
                        "ai_explanation": None,
                    }
                ],
            }

            second_payload = {
                "target": "https://second.example/",
                "generated_at": "2026-09-15T10:00:00+00:00",
                "total_findings": 2,
                "risk_summary": {
                    "Critical": 0,
                    "High": 1,
                    "Medium": 1,
                    "Low": 0,
                    "Informational": 0,
                },
                "findings": [
                    {
                        "ai_explanation": "AI explanation",
                    },
                    {
                        "ai_explanation": None,
                    },
                ],
            }

            (first_dir / "report.json").write_text(
                json.dumps(first_payload),
                encoding="utf-8",
            )
            (second_dir / "report.json").write_text(
                json.dumps(second_payload),
                encoding="utf-8",
            )

            with patch(
                "vulnscanner.web_api.REPORTS_DIR",
                root,
            ):
                response = client.get(
                    "/api/scans/history?limit=10"
                )

        self.assertEqual(response.status_code, 200)
        scans = response.json()["scans"]
        self.assertEqual(len(scans), 2)
        self.assertEqual(
            scans[0]["scan_id"],
            str(second_id),
        )
        self.assertEqual(
            scans[0]["target"],
            "https://second.example/",
        )
        self.assertEqual(
            scans[0]["ai_enriched"],
            1,
        )
        self.assertEqual(
            scans[0]["risk_summary"]["High"],
            1,
        )
        self.assertEqual(
            scans[0]["downloads"]["html"],
            f"/api/scans/{second_id}/report.html",
        )

    def test_delete_saved_scan_removes_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scan_id = uuid4()
            scan_dir = root / str(scan_id)
            scan_dir.mkdir()
            (scan_dir / "report.json").write_text(
                "{}",
                encoding="utf-8",
            )
            (scan_dir / "report.html").write_text(
                "<html></html>",
                encoding="utf-8",
            )

            with patch(
                "vulnscanner.web_api.REPORTS_DIR",
                root,
            ):
                response = client.delete(
                    f"/api/scans/{scan_id}"
                )

            self.assertEqual(response.status_code, 200)
            self.assertEqual(
                response.json(),
                {
                    "status": "deleted",
                    "scan_id": str(scan_id),
                },
            )
            self.assertFalse(scan_dir.exists())

    def test_delete_unknown_saved_scan_returns_404(self):
        with tempfile.TemporaryDirectory() as tmp:
            scan_id = uuid4()

            with patch(
                "vulnscanner.web_api.REPORTS_DIR",
                Path(tmp),
            ):
                response = client.delete(
                    f"/api/scans/{scan_id}"
                )

        self.assertEqual(response.status_code, 404)

    def test_history_limit_validation(self):
        response = client.get(
            "/api/scans/history?limit=0"
        )

        self.assertEqual(response.status_code, 422)


if __name__ == "__main__":
    unittest.main()
