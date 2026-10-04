"""Finding intelligence endpoints.

Endpoints:
- POST /api/v1/findings/{finding_id}/analyze
- GET  /api/v1/findings/{finding_id}
- GET  /api/v1/findings/{finding_id}/attack-paths
- GET  /api/v1/findings/{finding_id}/blast-radius
- GET  /api/v1/findings/{finding_id}/choke-points
- GET  /api/v1/findings/{finding_id}/evidence
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException, Query

from app.api.service import get_platform_state
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.contextual_risk import ContextualRiskEngine

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("")
async def list_findings(
    project_id: str | None = Query(None, description="Tenant / Project identifier"),
) -> list[dict[str, Any]]:
    """List all findings, optionally filtered by project_id."""
    state = get_platform_state()
    results = []
    if project_id and project_id != "default":
        proj_findings = state.findings.get(project_id, {})
        for finding in proj_findings.values():
            results.append(finding.model_dump() if hasattr(finding, "model_dump") else finding.__dict__)
    else:
        # Return findings across all projects
        for pid, pfindings in state.findings.items():
            for finding in pfindings.values():
                results.append(finding.model_dump() if hasattr(finding, "model_dump") else finding.__dict__)
    return results


def _find_finding(state: Any, project_id: str | None, finding_id: str):
    """Query finding by finding_id, dynamically resolving owning project if needed."""
    finding = None
    actual_project_id = project_id or "default"

    if project_id and project_id != "default":
        finding = state.find_finding(project_id, finding_id)
        if finding:
            return finding, project_id

    # Check default project
    finding = state.find_finding("default", finding_id)
    if finding:
        return finding, "default"

    # Search across all project finding dictionaries
    for pid, pfindings in state.findings.items():
        if finding_id in pfindings:
            return pfindings[finding_id], pid

    raise HTTPException(
        status_code=404,
        detail=f"Finding '{finding_id}' not found."
    )



@router.post("/{finding_id}/analyze")
async def analyze_finding_endpoint(
    finding_id: str,
    project_id: str = Query("default", description="Tenant / Project identifier"),
) -> dict[str, Any]:
    """Execute end-to-end intelligence analysis for a finding."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    orchestrator = state.get_orchestrator(proj_id)
    all_findings = list(state.findings.get(proj_id, {}).values())

    result = await orchestrator.analyze_finding(finding, all_findings=all_findings)
    return result


@router.get("/{finding_id}")
async def get_finding_endpoint(
    finding_id: str,
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Retrieve normalized finding details."""
    state = get_platform_state()
    finding, _ = _find_finding(state, project_id, finding_id)
    return finding.model_dump()


@router.get("/{finding_id}/attack-paths")
async def get_finding_attack_paths(
    finding_id: str,
    project_id: str = Query("default"),
) -> list[dict[str, Any]]:
    """Retrieve deterministic attack paths leading to finding."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    graph = state.get_or_create_graph(proj_id)
    engine = AttackPathEngine(graph)
    paths = engine.generate_attack_paths_for_finding(finding)
    return [p.model_dump() for p in paths]


@router.get("/{finding_id}/blast-radius")
async def get_finding_blast_radius(
    finding_id: str,
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Calculate blast radius impact of the finding."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    graph = state.get_or_create_graph(proj_id)
    engine = BlastRadiusEngine(graph)
    br = engine.calculate_blast_radius(finding)
    return br.model_dump()


@router.get("/{finding_id}/choke-points")
async def get_finding_choke_point_status(
    finding_id: str,
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Check if the dependency introduced by finding is a structural choke point."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    graph = state.get_or_create_graph(proj_id)
    engine = ChokePointEngine(graph)
    all_findings = list(state.findings.get(proj_id, {}).values())
    choke_points = engine.identify_project_choke_points(proj_id, all_findings)
    match = next((cp for cp in choke_points if cp.purl == finding.purl), None)
    if not match:
        return {"is_choke_point": False, "purl": finding.purl}
    return match.model_dump()


@router.get("/{finding_id}/evidence")
async def get_finding_evidence(
    finding_id: str,
    project_id: str = Query("default"),
) -> list[dict[str, Any]]:
    """Fetch all evidence items supporting this finding."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    evidence_items = state.evidence_store.list_by_finding_in_memory(
        proj_id, finding_id, scan_id=finding.scan_id
    )
    return [e.model_dump() for e in evidence_items]


@router.get("/{finding_id}/risk")
async def get_finding_contextual_risk(
    finding_id: str,
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Calculate deterministic contextual risk prioritization for the finding."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    graph = state.get_or_create_graph(proj_id)

    ap_engine = AttackPathEngine(graph)
    br_engine = BlastRadiusEngine(graph)
    cp_engine = ChokePointEngine(graph)

    paths = ap_engine.generate_attack_paths_for_finding(finding)
    br = br_engine.calculate_blast_radius(finding, attack_paths_count=len(paths))
    all_findings = list(state.findings.get(proj_id, {}).values())
    choke_points = cp_engine.identify_project_choke_points(proj_id, all_findings)
    target_choke = next((cp for cp in choke_points if cp.purl == finding.purl), None)

    risk_engine = ContextualRiskEngine()
    result = risk_engine.evaluate_risk(
        finding=finding,
        attack_paths=paths,
        blast_radius=br,
        choke_point=target_choke,
        project_id=proj_id,
        scan_id=finding.scan_id,
    )
    return result.model_dump()
