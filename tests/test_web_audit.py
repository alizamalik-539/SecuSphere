import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from vulnscanner import web_api


class TestWebAudit(unittest.TestCase):
    def test_completed_active_scan_is_written_to_audit_log(self):
        scan_id = uuid4()
        request = web_api.ScanRequest(
            target="http://127.0.0.1:4280/login.php",
            mode="authorized_active",
            active_profile="dvwa",
            authorization_confirmed=True,
            ai=False,
        )

        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(web_api, "REPORTS_DIR", Path(tmp)):
                web_api._append_audit_event(
                    scan_id,
                    request,
                    "http://127.0.0.1:4280/login.php",
                    13,
                )

                audit_path = Path(tmp) / "audit.jsonl"
                self.assertTrue(audit_path.is_file())

                event = json.loads(
                    audit_path.read_text(encoding="utf-8").strip()
                )

        self.assertEqual(event["event"], "scan_completed")
        self.assertEqual(event["scan_id"], str(scan_id))
        self.assertEqual(event["mode"], "authorized_active")
        self.assertEqual(event["active_profile"], "dvwa")
        self.assertTrue(event["authorization_confirmed"])
        self.assertEqual(event["total_findings"], 13)
        self.assertIn("+00:00", event["timestamp"])


if __name__ == "__main__":
    unittest.main()
