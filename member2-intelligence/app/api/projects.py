"""Project-level supply-chain intelligence endpoints.

Endpoints:
- GET /api/v1/projects/{project_id}/risk-context
- GET /api/v1/projects/{project_id}/graph
- GET /api/v1/projects/{project_id}/choke-points
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException

from app.api.service import get_platform_state
from app.intelligence.choke_points import ChokePointEngine

router = APIRouter(prefix="/projects", tags=["projects"])


@router.get("")
async def list_projects() -> list[dict[str, Any]]:
    """List all projects known to the platform with summary metadata."""
    state = get_platform_state()
    projects: list[dict[str, Any]] = []

    # Collect all project IDs from findings and scans
    project_ids = set(state.findings.keys())
    for scan_meta in state.scans.values():
        pid = scan_meta.get("project_id")
        if pid:
            project_ids.add(pid)

    for pid in sorted(project_ids):
        proj_findings = state.findings.get(pid, {})
        # Find the latest scan for this project
        latest_scan_id = None
        latest_scan_time = None
        for sid, smeta in state.scans.items():
            if smeta.get("project_id") == pid:
                scan_time = smeta.get("timestamp") or smeta.get("completed_at")
                if latest_scan_id is None or (scan_time and (latest_scan_time is None or scan_time > latest_scan_time)):
                    latest_scan_id = sid
                    latest_scan_time = scan_time

        sev_counts: dict[str, int] = {}
        for f in proj_findings.values():
            sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        risk_status = "CRITICAL" if sev_counts.get("CRITICAL", 0) > 0 else (
            "HIGH" if sev_counts.get("HIGH", 0) > 0 else (
                "MEDIUM" if sev_counts.get("MEDIUM", 0) > 0 else "OK"
            )
        )

        projects.append({
            "project_id": pid,
            "name": pid,
            "source": "Local Workspace",
            "ecosystem": "Multi-ecosystem",
            "latest_scan_id": latest_scan_id,
            "latest_scan_time": latest_scan_time,
            "risk_status": risk_status,
            "findings_count": len(proj_findings),
            "severity_breakdown": sev_counts,
        })

    return projects


@router.get("/{project_id}")
async def get_project(project_id: str) -> dict[str, Any]:
    """Get single project metadata."""
    state = get_platform_state()
    proj_findings = state.findings.get(project_id, {})

    latest_scan_id = None
    latest_scan_time = None
    for sid, smeta in state.scans.items():
        if smeta.get("project_id") == project_id:
            scan_time = smeta.get("timestamp") or smeta.get("completed_at")
            if latest_scan_id is None or (scan_time and (latest_scan_time is None or scan_time > latest_scan_time)):
                latest_scan_id = sid
                latest_scan_time = scan_time

    sev_counts: dict[str, int] = {}
    for f in proj_findings.values():
        sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    risk_status = "CRITICAL" if sev_counts.get("CRITICAL", 0) > 0 else (
        "HIGH" if sev_counts.get("HIGH", 0) > 0 else (
            "MEDIUM" if sev_counts.get("MEDIUM", 0) > 0 else "OK"
        )
    )

    return {
        "project_id": project_id,
        "name": project_id,
        "source": "Local Workspace",
        "ecosystem": "Multi-ecosystem",
        "latest_scan_id": latest_scan_id,
        "latest_scan_time": latest_scan_time,
        "risk_status": risk_status,
        "findings_count": len(proj_findings),
        "severity_breakdown": sev_counts,
    }


@router.get("/{project_id}/risk-context")
async def get_project_risk_context(project_id: str) -> dict[str, Any]:
    """Summary of project-level security context, total vulnerabilities, and critical choke points."""
    state = get_platform_state()
    findings = list(state.findings.get(project_id, {}).values())
    graph = state.get_or_create_graph(project_id)

    engine = ChokePointEngine(graph)
    choke_points = engine.identify_project_choke_points(project_id, findings)
    critical_chokes = [cp.model_dump() for cp in choke_points if cp.is_choke_point]

    sev_counts: dict[str, int] = {}
    for f in findings:
        sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    return {
        "project_id": project_id,
        "total_findings": len(findings),
        "severity_breakdown": sev_counts,
        "total_graph_nodes": len(graph.nodes),
        "total_graph_edges": len(graph.edges),
        "critical_choke_points": critical_chokes,
    }


@router.get("/{project_id}/graph")
async def get_project_graph(project_id: str) -> dict[str, Any]:
    """Export project graph nodes and edges for visualization."""
    state = get_platform_state()
    graph = state.get_or_create_graph(project_id)

    nodes = []
    for n, data in graph.nodes(data=True):
        nodes.append({
            "id": str(n),
            "label": data.get("label", str(n)),
            "type": data.get("node_type", "UNKNOWN"),
        })

    edges = []
    for u, v, data in graph.edges(data=True):
        edges.append({
            "source": str(u),
            "target": str(v),
            "type": data.get("edge_type", "DEPENDS_ON"),
        })

    return {
        "project_id": project_id,
        "nodes": nodes,
        "edges": edges,
    }


@router.get("/{project_id}/choke-points")
async def get_project_choke_points(project_id: str) -> list[dict[str, Any]]:
    """List all evaluated dependencies and their choke-point status."""
    state = get_platform_state()
    findings = list(state.findings.get(project_id, {}).values())
    graph = state.get_or_create_graph(project_id)

    engine = ChokePointEngine(graph)
    choke_points = engine.identify_project_choke_points(project_id, findings)
    return [cp.model_dump() for cp in choke_points]
