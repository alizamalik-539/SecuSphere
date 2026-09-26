import json
import os
import shutil
import time
from collections import defaultdict, deque
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Literal
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from vulnscanner.http_client import HttpClientError
from vulnscanner.scanner import ScanOptions, run_scan
from vulnscanner.web_http import fetch_public_url
from vulnscanner.web_active import (
    AuthorizedActiveScanError,
    fetch_local_lab_url,
    run_authorized_active_profile,
    validate_authorized_active_target,
)


WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_DIR = WEB_DIR / "static"
INDEX_FILE = WEB_DIR / "index.html"
REPORTS_DIR = Path.cwd() / "reports" / "web"

MAX_SCAN_REQUEST_BYTES = int(
    os.getenv("WEB_MAX_REQUEST_BYTES", "8192")
)
SCAN_RATE_LIMIT = int(
    os.getenv("WEB_SCAN_RATE_LIMIT", "30")
)
SCAN_RATE_WINDOW_SECONDS = int(
    os.getenv("WEB_SCAN_RATE_WINDOW_SECONDS", "60")
)
REPORT_RETENTION = int(
    os.getenv("WEB_REPORT_RETENTION", "50")
)

_RATE_LIMIT_STATE: dict[str, deque[float]] = defaultdict(deque)
_RATE_LIMIT_LOCK = Lock()
_AUDIT_LOG_LOCK = Lock()


app = FastAPI(
    title="AI Web Vulnerability Scanner API",
    version="1.1.0-web-mvp",
)

app.mount(
    "/static",
    StaticFiles(directory=STATIC_DIR),
    name="static",
)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(
        min_length=8,
        max_length=2048,
    )
    ai: bool = False
    mode: Literal["passive", "authorized_active"] = "passive"
    active_profile: Literal[
        "dvwa",
        "second_order",
        "nuclei",
        "wpscan",
    ] | None = None
    authorization_confirmed: bool = False


def _apply_security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    return response


def _rate_limit_exceeded(client_key: str) -> bool:
    now = time.monotonic()
    cutoff = now - SCAN_RATE_WINDOW_SECONDS

    with _RATE_LIMIT_LOCK:
        attempts = _RATE_LIMIT_STATE[client_key]

        while attempts and attempts[0] <= cutoff:
            attempts.popleft()

        if len(attempts) >= SCAN_RATE_LIMIT:
            return True

        attempts.append(now)
        return False


def _append_audit_event(
    scan_id: UUID,
    request: "ScanRequest",
    final_url: str,
    total_findings: int,
) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "scan_completed",
        "scan_id": str(scan_id),
        "mode": request.mode,
        "active_profile": request.active_profile,
        "authorization_confirmed": request.authorization_confirmed,
        "target": request.target,
        "final_url": final_url,
        "ai_enabled": request.ai,
        "total_findings": total_findings,
    }

    audit_path = REPORTS_DIR / "audit.jsonl"

    with _AUDIT_LOG_LOCK:
        with audit_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")


def _cleanup_old_reports() -> None:
    if REPORT_RETENTION <= 0 or not REPORTS_DIR.is_dir():
        return

    scan_dirs = [
        path
        for path in REPORTS_DIR.iterdir()
        if path.is_dir()
    ]

    scan_dirs.sort(
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    for old_dir in scan_dirs[REPORT_RETENTION:]:
        shutil.rmtree(old_dir, ignore_errors=True)


@app.middleware("http")
async def web_security_middleware(
    request: Request,
    call_next,
) -> Response:
    if request.method == "POST" and request.url.path == "/api/scans":
        content_length = request.headers.get("content-length")

        if content_length is not None:
            try:
                request_size = int(content_length)
            except ValueError:
                request_size = MAX_SCAN_REQUEST_BYTES + 1

            if request_size > MAX_SCAN_REQUEST_BYTES:
                return _apply_security_headers(
                    JSONResponse(
                        status_code=413,
                        content={
                            "detail": "Scan request body is too large"
                        },
                    )
                )

        client_key = (
            request.client.host
            if request.client is not None
            else "unknown"
        )

        if _rate_limit_exceeded(client_key):
            response = JSONResponse(
                status_code=429,
                content={
                    "detail": "Too many scan requests. Try again shortly."
                },
            )
            response.headers["Retry-After"] = str(
                SCAN_RATE_WINDOW_SECONDS
            )
            return _apply_security_headers(response)

    response = await call_next(request)

    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    return _apply_security_headers(response)


def _report_path(scan_id: UUID, filename: str) -> Path:
    return REPORTS_DIR / str(scan_id) / filename


def _scan_dir(scan_id: UUID) -> Path:
    return REPORTS_DIR / str(scan_id)


def _download_report(
    scan_id: UUID,
    filename: str,
    media_type: str,
) -> FileResponse:
    path = _report_path(scan_id, filename)

    if not path.is_file():
        raise HTTPException(
            status_code=404,
            detail="Report not found",
        )

    extension = path.suffix

    return FileResponse(
        path,
        media_type=media_type,
        filename=f"vulnerability-scan-{scan_id}{extension}",
    )


def _history_item(scan_dir: Path) -> dict | None:
    try:
        scan_id = UUID(scan_dir.name)
    except ValueError:
        return None

    report_path = scan_dir / "report.json"

    if not report_path.is_file():
        return None

    try:
        report = json.loads(
            report_path.read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError):
        return None

    findings = report.get("findings", [])

    if not isinstance(findings, list):
        findings = []

    ai_enriched = sum(
        1
        for finding in findings
        if isinstance(finding, dict)
        and finding.get("ai_explanation")
    )

    risk_summary = report.get("risk_summary", {})

    if not isinstance(risk_summary, dict):
        risk_summary = {}

    return {
        "scan_id": str(scan_id),
        "target": report.get("target", ""),
        "generated_at": report.get("generated_at"),
        "total_findings": report.get(
            "total_findings",
            len(findings),
        ),
        "risk_summary": risk_summary,
        "ai_enriched": ai_enriched,
        "downloads": {
            "html": f"/api/scans/{scan_id}/report.html",
            "json": f"/api/scans/{scan_id}/report.json",
        },
    }


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(INDEX_FILE)


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
    }


@app.get("/api/scans/history")
def scan_history(
    limit: int = Query(default=10, ge=1, le=50),
) -> dict:
    if not REPORTS_DIR.is_dir():
        return {"scans": []}

    items = []

    for scan_dir in REPORTS_DIR.iterdir():
        if not scan_dir.is_dir():
            continue

        item = _history_item(scan_dir)

        if item is not None:
            items.append(item)

    items.sort(
        key=lambda item: item.get("generated_at") or "",
        reverse=True,
    )

    return {
        "scans": items[:limit],
    }


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: UUID) -> dict[str, str]:
    scan_dir = _scan_dir(scan_id)

    if not scan_dir.is_dir():
        raise HTTPException(
            status_code=404,
            detail="Saved scan not found",
        )

    try:
        shutil.rmtree(scan_dir)
    except OSError as exc:
        raise HTTPException(
            status_code=500,
            detail="Unable to delete saved scan",
        ) from exc

    return {
        "status": "deleted",
        "scan_id": str(scan_id),
    }


@app.post("/api/scans")
def create_scan(request: ScanRequest) -> dict:
    if request.mode == "authorized_active":
        if not request.authorization_confirmed:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Explicit authorization confirmation is required "
                    "for active scans"
                ),
            )

        if request.active_profile is None:
            raise HTTPException(
                status_code=400,
                detail="An active scan profile is required",
            )

    elif request.active_profile is not None:
        raise HTTPException(
            status_code=400,
            detail=(
                "Active scan profiles cannot be used "
                "in passive mode"
            ),
        )

    active_findings = []
    scan_fetcher = fetch_public_url

    if request.mode == "authorized_active":
        try:
            validate_authorized_active_target(
                request.target,
                request.active_profile,
            )

            active_findings = run_authorized_active_profile(
                request.target,
                request.active_profile,
            )

        except ValueError as exc:
            raise HTTPException(
                status_code=400,
                detail=str(exc),
            ) from exc

        except AuthorizedActiveScanError as exc:
            raise HTTPException(
                status_code=502,
                detail=str(exc),
            ) from exc

        scan_fetcher = fetch_local_lab_url

    scan_id = uuid4()
    html_path = _report_path(scan_id, "report.html")
    json_path = _report_path(scan_id, "report.json")

    try:
        result = run_scan(
            request.target,
            ScanOptions(
                enumerate=False,
                ai=request.ai,
                html_report_path=str(html_path),
                json_report_path=str(json_path),
                extra_findings=active_findings,
            ),
            fetcher=scan_fetcher,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except HttpClientError as exc:
        raise HTTPException(
            status_code=502,
            detail=str(exc),
        ) from exc

    if html_path.exists() or json_path.exists():
        _append_audit_event(
            scan_id,
            request,
            result.recon.final_url,
            len(result.findings),
        )
        _cleanup_old_reports()

    return {
        "status": "completed",
        "mode": request.mode,
        "active_profile": request.active_profile,
        "scan_id": str(scan_id),
        "target": result.recon.final_url,
        "summary": {
            "total": len(result.findings),
            **result.risk_counts,
        },
        "ai": {
            "enabled": request.ai,
            "enriched": result.ai_enriched_count,
            "errors": result.ai_errors,
        },
        "recon": {
            "final_url": result.recon.final_url,
            "status_code": result.recon.status_code,
            "scheme": result.recon.scheme,
            "hostname": result.recon.hostname,
            "page_title": result.recon.page_title,
            "links_found": len(result.recon.links),
            "forms_found": len(result.recon.forms),
        },
        "findings": [
            asdict(finding)
            for finding in result.findings
        ],
        "downloads": {
            "html": f"/api/scans/{scan_id}/report.html",
            "json": f"/api/scans/{scan_id}/report.json",
        },
    }


@app.get("/api/scans/{scan_id}/report.html")
def download_html_report(scan_id: UUID) -> FileResponse:
    return _download_report(
        scan_id,
        "report.html",
        "text/html; charset=utf-8",
    )


@app.get("/api/scans/{scan_id}/report.json")
def download_json_report(scan_id: UUID) -> FileResponse:
    return _download_report(
        scan_id,
        "report.json",
        "application/json",
    )
