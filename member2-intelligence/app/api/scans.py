"""Scan ingestion endpoints.

POST /api/v1/scans/{scan_id}/ingest — Consumes OWASP dep-scan JSON payload.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Body, HTTPException, Query

from app.api.service import get_platform_state

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("")
async def list_scans_endpoint(
    project_id: str | None = Query(None, description="Optional Project filter"),
) -> list[dict[str, Any]]:
    """Retrieve all scans, optionally filtered by project_id."""
    import sqlite3
    state = get_platform_state()
    scans_list: list[dict[str, Any]] = []
    seen_scan_ids: set[str] = set()

    # Authoritative persistence query from ScanManager SQLite DB
    if hasattr(state, "scan_manager") and state.scan_manager:
        try:
            with sqlite3.connect(state.scan_manager.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                if project_id and project_id != "default":
                    cursor.execute("SELECT * FROM scans WHERE project_id = ? ORDER BY start_time DESC", (project_id,))
                else:
                    cursor.execute("SELECT * FROM scans ORDER BY start_time DESC")
                rows = cursor.fetchall()
                for row in rows:
                    s_dict = state.scan_manager._row_to_dict(row)
                    sid = s_dict.get("scan_id")
                    pid = s_dict.get("project_id")
                    if sid:
                        seen_scan_ids.add(sid)

                    findings_for_scan = [
                        f for f in state.findings.get(pid, {}).values()
                        if getattr(f, "scan_id", None) == sid
                    ]
                    s_dict["findings_count"] = len(findings_for_scan)
                    s_dict["started_at"] = s_dict.get("start_time")
                    s_dict["completed_at"] = s_dict.get("end_time")
                    s_dict["summary"] = {
                        "critical": sum(1 for f in findings_for_scan if getattr(f, "severity", None) == "CRITICAL"),
                        "high": sum(1 for f in findings_for_scan if getattr(f, "severity", None) == "HIGH"),
                        "medium": sum(1 for f in findings_for_scan if getattr(f, "severity", None) == "MEDIUM"),
                        "low": sum(1 for f in findings_for_scan if getattr(f, "severity", None) == "LOW"),
                        "total": len(findings_for_scan),
                    }
                    scans_list.append(s_dict)
        except Exception:
            pass

    # Merge with any additional in-memory state.scans
    for sid, s in state.scans.items():
        if sid not in seen_scan_ids:
            if project_id is None or s.get("project_id") == project_id:
                seen_scan_ids.add(sid)
                scans_list.append(s)

    return scans_list


@router.post("/trigger")
async def trigger_scan(
    payload: dict[str, Any] = Body(..., description="Scan trigger parameters"),
) -> dict[str, Any]:
    """Execute authoritative Member 1 scan pipeline and adapt for Member 2."""
    import os
    project_id = payload.get("project_id") or "default"
    project_path = payload.get("project_path") or payload.get("workspace_path") or "."

    # Auto-resolve workspace paths if relative or default
    if project_path in [".", "", "default"]:
        candidates = [
            project_id,
            f"{project_id}-main",
            os.path.join(os.getcwd(), project_id),
            os.path.join(os.getcwd(), f"{project_id}-main"),
            os.path.join("/Users/prathameshnawale/Desktop/END-TO-END SECURITY INTELLIGENCE PLATFORM", project_id),
            os.path.join("/Users/prathameshnawale/Desktop/END-TO-END SECURITY INTELLIGENCE PLATFORM", f"{project_id}-main"),
        ]
        for cand in candidates:
            if os.path.isdir(cand):
                project_path = cand
                break

    state = get_platform_state()
    try:
        scan_id = state.run_scan_pipeline(
            project_path=project_path,
            project_id=project_id,
        )

        scan = state.get_scan(project_id, scan_id)
        return {
            "status": scan.get("status", "COMPLETED") if scan else "COMPLETED",
            "scan_id": scan_id,
            "project_id": project_id,
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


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
    project_id: str | None = Query(None, description="Project / Tenant identifier"),
) -> dict[str, Any]:
    """Retrieve scan execution metadata."""
    state = get_platform_state()
    scan = None
    if project_id and project_id != "default":
        scan = state.get_scan(project_id, scan_id)
    if not scan:
        scan = state.scans.get(scan_id)
        if not scan and hasattr(state, "scan_manager") and state.scan_manager:
            scan = state.scan_manager.get_scan(scan_id)
    if not scan:
        raise HTTPException(
            status_code=404,
            detail=f"Scan '{scan_id}' not found."
        )
    return scan


@router.get("/{scan_id}/findings")
async def get_scan_findings_endpoint(
    scan_id: str,
    project_id: str | None = Query(None, description="Project / Tenant identifier"),
) -> list[dict[str, Any]]:
    """Retrieve findings for a scan."""
    state = get_platform_state()
    scan = None
    if project_id and project_id != "default":
        scan = state.get_scan(project_id, scan_id)
    if not scan:
        scan = state.scans.get(scan_id)
        if not scan and hasattr(state, "scan_manager") and state.scan_manager:
            scan = state.scan_manager.get_scan(scan_id)
    if not scan:
        raise HTTPException(
            status_code=404,
            detail=f"Scan '{scan_id}' not found."
        )
    actual_pid = scan.get("project_id", project_id or "default")
    proj_findings = state.findings.get(actual_pid, {})
    return [f.model_dump() for f in proj_findings.values() if f.scan_id == scan_id]

