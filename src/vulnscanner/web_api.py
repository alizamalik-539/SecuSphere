import json
from dataclasses import asdict
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from vulnscanner.http_client import HttpClientError
from vulnscanner.scanner import ScanOptions, run_scan
from vulnscanner.web_http import fetch_public_url


WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_DIR = WEB_DIR / "static"
INDEX_FILE = WEB_DIR / "index.html"
REPORTS_DIR = Path.cwd() / "reports" / "web"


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
    target: str = Field(
        min_length=8,
        max_length=2048,
    )
    ai: bool = False


def _report_path(scan_id: UUID, filename: str) -> Path:
    return REPORTS_DIR / str(scan_id) / filename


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


@app.post("/api/scans")
def create_scan(request: ScanRequest) -> dict:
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
            ),
            fetcher=fetch_public_url,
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

    return {
        "status": "completed",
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
