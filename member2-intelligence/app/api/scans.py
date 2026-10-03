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


@router.get("/{scan_id}")
async def get_scan_endpoint(
    scan_id: str,
    project_id: str = Query(..., description="Project / Tenant identifier"),
) -> dict[str, Any]:
    """Retrieve scan execution metadata strictly isolated by project_id."""
    state = get_platform_state()
    scan = state.get_scan(project_id, scan_id)
    if not scan:
        raise HTTPException(
            status_code=404,
            detail=f"Scan '{scan_id}' not found in project '{project_id}'."
        )
    return scan


@router.get("/{scan_id}/findings")
async def get_scan_findings_endpoint(
    scan_id: str,
    project_id: str = Query(..., description="Project / Tenant identifier"),
) -> list[dict[str, Any]]:
    """Retrieve findings for a scan strictly isolated by project_id."""
    state = get_platform_state()
    scan = state.get_scan(project_id, scan_id)
    if not scan:
        raise HTTPException(
            status_code=404,
            detail=f"Scan '{scan_id}' not found in project '{project_id}'."
        )
    proj_findings = state.findings.get(project_id, {})
    return [f.model_dump() for f in proj_findings.values() if f.scan_id == scan_id]
