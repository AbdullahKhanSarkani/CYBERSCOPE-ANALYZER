"""Optional FastAPI local API for CYBERSCOPE (strictly bound to 127.0.0.1)."""

from __future__ import annotations

from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from config.settings import load_config
from core.models import ScanProfile
from core.report_engine import generate_pdf_report
from core.scanner_engine import ScannerEngine
from database.database import CyberScopeDB


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=300)
    profile: ScanProfile = ScanProfile.WEBSITE
    authorized: bool = Field(
        ...,
        description="Operator must explicitly confirm written authorization for target.",
    )
    authorized_by: str = "API Analyst"
    scope_note: str = "Authorized local API request"
    port_spec: Optional[str] = None


def create_app() -> FastAPI:
    app = FastAPI(
        title="CYBERSCOPE Local API",
        version="1.0.0",
        description="Authorized, non-destructive security analysis API (loopback only).",
    )
    db = CyberScopeDB()

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "service": "cyberscope", "mode": "authorized-only"}

    @app.get("/api/stats")
    def stats() -> dict:
        return db.get_stats()

    @app.get("/api/scans")
    def list_scans(limit: int = 50, search: str = "") -> dict:
        return {"scans": db.list_scans(limit=min(limit, 200), search=search)}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int) -> dict:
        data = db.get_scan(scan_id)
        if not data:
            raise HTTPException(status_code=404, detail="Scan not found")
        return data

    @app.post("/api/scans")
    def run_scan(req: ScanRequest) -> dict:
        if not req.authorized:
            raise HTTPException(
                status_code=403,
                detail="Explicit authorization confirmation (authorized=true) is required.",
            )
        cfg = load_config()
        engine = ScannerEngine(cfg, db=db)
        try:
            result = engine.run_scan(
                raw_target=req.target,
                profile=req.profile,
                authorized_by=req.authorized_by,
                scope_note=req.scope_note,
                port_spec=req.port_spec,
                persist=True,
            )
            return result.to_dict()
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/scans/{scan_id}/report/pdf")
    def export_pdf(scan_id: int) -> dict:
        data = db.get_scan(scan_id)
        if not data:
            raise HTTPException(status_code=404, detail="Scan not found")
        cfg = load_config()
        path = generate_pdf_report(
            data, analyst_name=cfg.analyst_name, organization=cfg.organization_name
        )
        return {"pdf_path": str(path)}

    return app


app = create_app()
