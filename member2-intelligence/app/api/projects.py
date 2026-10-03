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
from app.graph.builder import GraphBuilder
from app.intelligence.choke_points import ChokePointEngine

router = APIRouter(prefix="/projects", tags=["projects"])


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
