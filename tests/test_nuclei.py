import json
import unittest

from vulnscanner.nuclei import NucleiResult, parse_nuclei_line


class TestNucleiParser(unittest.TestCase):
    def test_parse_nuclei_line(self):
        line = json.dumps(
            {
                "template-id": "php-detect",
                "info": {
                    "name": "PHP Detect",
                    "severity": "info",
                    "classification": {
                        "cwe-id": ["CWE-200"]
                    },
                },
                "url": "http://127.0.0.1/login.php",
                "matched-at": "http://127.0.0.1/login.php",
                "extracted-results": ["8.5.10"],
            }
        )

        result = parse_nuclei_line(line)

        self.assertIsInstance(result, NucleiResult)
        self.assertEqual(result.template_id, "php-detect")
        self.assertEqual(result.name, "PHP Detect")
        self.assertEqual(result.severity, "info")
        self.assertEqual(result.extracted_results, ["8.5.10"])
        self.assertEqual(result.cwe_ids, ["CWE-200"])

    def test_missing_optional_fields(self):
        line = json.dumps(
            {
                "template-id": "example",
                "info": {
                    "name": "Example",
                    "severity": "low",
                },
            }
        )

        result = parse_nuclei_line(line)

        self.assertEqual(result.url, "")
        self.assertEqual(result.matched_at, "")
        self.assertEqual(result.extracted_results, [])
        self.assertEqual(result.cwe_ids, [])


if __name__ == "__main__":
    unittest.main()

class TestNucleiOutputParser(unittest.TestCase):
    def test_parse_multiple_results(self):
        output = "\n".join(
            [
                json.dumps(
                    {
                        "template-id": "php-detect",
                        "info": {
                            "name": "PHP Detect",
                            "severity": "info",
                        },
                        "url": "http://127.0.0.1/login.php",
                    }
                ),
                json.dumps(
                    {
                        "template-id": "example-low",
                        "info": {
                            "name": "Example Finding",
                            "severity": "low",
                        },
                        "url": "http://127.0.0.1/",
                    }
                ),
            ]
        )

        from vulnscanner.nuclei import parse_nuclei_output

        results = parse_nuclei_output(output)

        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].template_id, "php-detect")
        self.assertEqual(results[1].severity, "low")


class TestNucleiFindingConversion(unittest.TestCase):
    def test_convert_result_to_finding(self):
        from vulnscanner.nuclei import nuclei_result_to_finding

        result = NucleiResult(
            template_id="example-template",
            name="Example Finding",
            severity="high",
            url="http://127.0.0.1/",
            matched_at="http://127.0.0.1/",
            extracted_results=["example"],
            cwe_ids=["CWE-200"],
        )

        finding = nuclei_result_to_finding(result)

        self.assertEqual(finding.title, "Example Finding")
        self.assertEqual(finding.severity, "High")
        self.assertEqual(finding.confidence, "Medium")
        self.assertEqual(finding.cwe, "CWE-200")
        self.assertEqual(finding.category, "Nuclei")
        self.assertIn("example-template", finding.evidence)
        self.assertIn("example", finding.evidence)

    def test_info_severity_mapping(self):
        from vulnscanner.nuclei import nuclei_result_to_finding

        result = NucleiResult(
            template_id="php-detect",
            name="PHP Detect",
            severity="info",
            url="http://127.0.0.1/",
            matched_at="http://127.0.0.1/",
            extracted_results=["8.5.10"],
            cwe_ids=[],
        )

        finding = nuclei_result_to_finding(result)

        self.assertEqual(finding.severity, "Informational")

class TestNucleiDockerRunner(unittest.TestCase):
    def test_run_nuclei_docker_success(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock, patch

        from vulnscanner.nuclei import run_nuclei_docker

        nuclei_json = json.dumps(
            {
                "template-id": "php-detect",
                "info": {
                    "name": "PHP Detect",
                    "severity": "info",
                },
                "url": "http://127.0.0.1/login.php",
                "matched-at": "http://127.0.0.1/login.php",
                "extracted-results": ["8.5.10"],
            }
        )

        completed = Mock(
            returncode=0,
            stdout=nuclei_json,
            stderr="",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "vulnscanner.nuclei.subprocess.run",
                return_value=completed,
            ):
                findings = run_nuclei_docker(
                    target_url="http://127.0.0.1/login.php",
                    template_path="http/technologies/php-detect.yaml",
                    docker_network="dvwa_dvwa",
                    templates_host_dir=Path(temp_dir),
                )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "PHP Detect")
        self.assertEqual(findings[0].severity, "Informational")

    def test_run_nuclei_docker_failure(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock, patch

        from vulnscanner.nuclei import (
            NucleiExecutionError,
            run_nuclei_docker,
        )

        completed = Mock(
            returncode=1,
            stdout="",
            stderr="Nuclei failed",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "vulnscanner.nuclei.subprocess.run",
                return_value=completed,
            ):
                with self.assertRaises(NucleiExecutionError):
                    run_nuclei_docker(
                        target_url="http://127.0.0.1/",
                        template_path="example.yaml",
                        templates_host_dir=Path(temp_dir),
                    )


class TestDockerContainerIp(unittest.TestCase):
    def test_get_docker_container_ip(self):
        from unittest.mock import Mock, patch

        from vulnscanner.nuclei import get_docker_container_ip

        docker_output = json.dumps(
            [
                {
                    "NetworkSettings": {
                        "Networks": {
                            "dvwa_dvwa": {
                                "IPAddress": "172.19.0.3"
                            }
                        }
                    }
                }
            ]
        )

        completed = Mock(
            returncode=0,
            stdout=docker_output,
            stderr="",
        )

        with patch(
            "vulnscanner.nuclei.subprocess.run",
            return_value=completed,
        ):
            ip_address = get_docker_container_ip()

        self.assertEqual(ip_address, "172.19.0.3")

    def test_run_nuclei_docker_multiple_templates(self):
        import tempfile
        from pathlib import Path
        from unittest.mock import Mock, patch

        from vulnscanner.nuclei import run_nuclei_docker

        completed = Mock(
            returncode=0,
            stdout="",
            stderr="",
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "vulnscanner.nuclei.subprocess.run",
                return_value=completed,
            ) as mocked_run:
                run_nuclei_docker(
                    target_url="http://127.0.0.1/",
                    template_path=[
                        "http/technologies/php-detect.yaml",
                        "http/miscellaneous/robots-txt-endpoint.yaml",
                    ],
                    templates_host_dir=Path(temp_dir),
                )

        command = mocked_run.call_args.args[0]

        self.assertEqual(command.count("-t"), 2)
        self.assertIn(
            "/root/nuclei-templates/http/technologies/php-detect.yaml",
            command,
        )
        self.assertIn(
            "/root/nuclei-templates/http/miscellaneous/robots-txt-endpoint.yaml",
            command,
        )
