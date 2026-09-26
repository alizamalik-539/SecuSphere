import json
import unittest
from unittest.mock import Mock, patch

from vulnscanner.wpscan import (
    WPScanExecutionError,
    parse_wpscan_output,
    run_wpscan_docker,
    validate_wpscan_lab_target,
    wpscan_data_to_findings,
)



class TestWPScanLabGuard(unittest.TestCase):
    def test_accepts_local_wordpress_lab(self):
        validate_wpscan_lab_target(
            "http://127.0.0.1:8081/wp-login.php"
        )

    def test_rejects_external_target(self):
        with self.assertRaises(WPScanExecutionError):
            validate_wpscan_lab_target(
                "https://example.com"
            )

    def test_rejects_wrong_local_port(self):
        with self.assertRaises(WPScanExecutionError):
            validate_wpscan_lab_target(
                "http://127.0.0.1:4280"
            )

    def test_rejects_localhost_lookalike(self):
        with self.assertRaises(WPScanExecutionError):
            validate_wpscan_lab_target(
                "http://localhost.evil.com:8081"
            )

class TestWPScanParser(unittest.TestCase):
    def test_parse_valid_json(self):
        data = parse_wpscan_output(
            json.dumps(
                {
                    "target_url": "http://wordpress/",
                    "interesting_findings": [],
                }
            )
        )

        self.assertEqual(
            data["target_url"],
            "http://wordpress/",
        )

    def test_rejects_invalid_json(self):
        with self.assertRaises(WPScanExecutionError):
            parse_wpscan_output("not-json")

    def test_rejects_unconfigured_wordpress(self):
        with self.assertRaises(WPScanExecutionError):
            parse_wpscan_output(
                json.dumps(
                    {
                        "not_fully_configured":
                            "WordPress is in install mode"
                    }
                )
            )


class TestWPScanFindingConversion(unittest.TestCase):
    def test_convert_interesting_findings(self):
        data = {
            "interesting_findings": [
                {
                    "url": "http://wordpress/xmlrpc.php",
                    "to_s": "XML-RPC seems to be enabled",
                    "type": "xmlrpc",
                    "found_by": "Direct Access",
                    "confidence": 100,
                    "interesting_entries": [],
                },
                {
                    "url": "http://wordpress/readme.html",
                    "to_s": "WordPress readme found",
                    "type": "readme",
                    "found_by": "Direct Access",
                    "confidence": 100,
                    "interesting_entries": [],
                },
            ]
        }

        findings = wpscan_data_to_findings(data)

        self.assertEqual(len(findings), 2)
        self.assertEqual(
            findings[0].title,
            "WordPress XML-RPC Enabled",
        )
        self.assertEqual(
            findings[0].severity,
            "Informational",
        )
        self.assertEqual(
            findings[1].title,
            "WordPress Readme Exposed",
        )
        self.assertEqual(
            findings[1].severity,
            "Low",
        )

    def test_convert_theme_metadata(self):
        data = {
            "interesting_findings": [],
            "main_theme": {
                "slug": "twentytwentyfive",
                "location": (
                    "http://wordpress/wp-content/themes/"
                    "twentytwentyfive/"
                ),
                "outdated": False,
                "version": {
                    "number": "1.5",
                    "confidence": 80,
                },
            },
        }

        findings = wpscan_data_to_findings(data)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].title,
            "WordPress Theme Detected: twentytwentyfive",
        )
        self.assertEqual(
            findings[0].severity,
            "Informational",
        )
        self.assertIn(
            "version: 1.5",
            findings[0].evidence,
        )

    def test_outdated_plugin_is_low_severity(self):
        data = {
            "interesting_findings": [],
            "plugins": {
                "example-plugin": {
                    "location": (
                        "http://wordpress/wp-content/plugins/"
                        "example-plugin/"
                    ),
                    "outdated": True,
                    "version": {
                        "number": "1.0",
                        "confidence": 100,
                    },
                }
            },
        }

        findings = wpscan_data_to_findings(data)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].severity,
            "Low",
        )


class TestWPScanDockerRunner(unittest.TestCase):
    def test_runner_success(self):
        completed = Mock(
            returncode=0,
            stdout=json.dumps(
                {
                    "target_url": "http://wordpress/",
                    "interesting_findings": [
                        {
                            "url": (
                                "http://wordpress/readme.html"
                            ),
                            "type": "readme",
                            "found_by": "Direct Access",
                            "confidence": 100,
                            "interesting_entries": [],
                        }
                    ],
                }
            ),
            stderr="",
        )

        with patch(
            "vulnscanner.wpscan.subprocess.run",
            return_value=completed,
        ) as mocked_run:
            findings = run_wpscan_docker(
                "http://wordpress",
                docker_network="wordpress_default",
            )

        self.assertEqual(len(findings), 1)

        command = mocked_run.call_args.args[0]

        self.assertIn(
            "wpscanteam/wpscan:latest",
            command,
        )
        self.assertIn(
            "wordpress_default",
            command,
        )
        self.assertIn(
            "--format",
            command,
        )

    def test_runner_failure(self):
        completed = Mock(
            returncode=1,
            stdout="",
            stderr="WPScan failed",
        )

        with patch(
            "vulnscanner.wpscan.subprocess.run",
            return_value=completed,
        ):
            with self.assertRaises(WPScanExecutionError):
                run_wpscan_docker(
                    "http://wordpress",
                )


if __name__ == "__main__":
    unittest.main()
