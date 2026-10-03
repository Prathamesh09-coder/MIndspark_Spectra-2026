"""Scan ingestion endpoints.

POST /api/v1/scans/{scan_id}/ingest — Consumes OWASP dep-scan JSON payload.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Body, HTTPException, Query

from app.api.service import get_platform_state

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("/{scan_id}/ingest")
async def ingest_scan(
    scan_id: str,
    project_id: str = Query(..., description="Project / Tenant identifier"),
    payload: dict[str, Any] = Body(..., description="OWASP dep-scan JSON report"),
) -> dict[str, Any]:
    """Ingest OWASP dep-scan report, normalize findings, and populate graph."""
    state = get_platform_state()
    try:
        result = state.ingest_owasp_report(
            project_id=project_id,
            scan_id=scan_id,
            report_data=payload,
        )
        return result
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
