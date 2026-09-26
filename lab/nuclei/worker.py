import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8788
TARGET = "http://dvwa-dvwa-1/"
SCAN_TIMEOUT = 90

TEMPLATES = [
    "/root/nuclei-templates/http/technologies/php-detect.yaml",
    "/root/nuclei-templates/http/technologies/apache/apache-detect.yaml",
    "/root/nuclei-templates/http/miscellaneous/robots-txt-endpoint.yaml",
    "/root/nuclei-templates/http/exposures/configs/phpinfo-files.yaml",
]


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return

    def do_GET(self):
        if self.path != "/health":
            self.send_json(404, {"error": "Not found"})
            return

        self.send_json(
            200,
            {
                "status": "ok",
                "service": "nuclei-worker",
                "target": TARGET,
            },
        )

    def do_POST(self):
        if self.path != "/scan":
            self.send_json(404, {"error": "Not found"})
            return

        command = [
            "nuclei",
            "-duc",
            "-u",
            TARGET,
        ]

        for template in TEMPLATES:
            command.extend(["-t", template])

        command.extend(
            [
                "-fr",
                "-timeout",
                "3",
                "-jsonl",
                "-silent",
            ]
        )

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SCAN_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            self.send_json(
                504,
                {"error": "Nuclei scan timed out"},
            )
            return
        except OSError as exc:
            self.send_json(
                500,
                {
                    "error": "Unable to start Nuclei",
                    "details": str(exc),
                },
            )
            return

        if completed.returncode != 0:
            self.send_json(
                502,
                {
                    "error": "Nuclei execution failed",
                    "details": (
                        completed.stderr.strip()
                        or completed.stdout.strip()
                        or f"exit code {completed.returncode}"
                    ),
                },
            )
            return

        results = []

        try:
            for line in completed.stdout.splitlines():
                line = line.strip()
                if line:
                    results.append(json.loads(line))
        except json.JSONDecodeError:
            self.send_json(
                502,
                {"error": "Nuclei returned invalid JSONL"},
            )
            return

        self.send_json(
            200,
            {
                "status": "completed",
                "target": TARGET,
                "results": results,
            },
        )


server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)

try:
    server.serve_forever()
except KeyboardInterrupt:
    pass
finally:
    server.server_close()
