from dataclasses import asdict
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from vulnscanner.http_client import HttpClientError
from vulnscanner.scanner import ScanOptions, run_scan
from vulnscanner.web_http import fetch_public_url


WEB_DIR = Path(__file__).resolve().parent / "web"
STATIC_DIR = WEB_DIR / "static"
INDEX_FILE = WEB_DIR / "index.html"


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


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(INDEX_FILE)


@app.get("/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
    }


@app.post("/api/scans")
def create_scan(request: ScanRequest) -> dict:
    try:
        result = run_scan(
            request.target,
            ScanOptions(
                enumerate=False,
                ai=False,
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
        "target": result.recon.final_url,
        "summary": {
            "total": len(result.findings),
            **result.risk_counts,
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
    }
