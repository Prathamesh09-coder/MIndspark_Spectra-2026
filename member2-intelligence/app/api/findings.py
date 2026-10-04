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
from app.core.logging import get_logger
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.contextual_risk import ContextualRiskEngine

logger = get_logger("api.findings")
router = APIRouter(prefix="/findings", tags=["findings"])


def _find_finding(state: Any, project_id: str, finding_id: str):
    """Strictly query finding within project scope. NEVER search across other projects."""
    finding = state.find_finding(project_id, finding_id)
    if not finding:
        raise HTTPException(
            status_code=404,
            detail=f"Finding '{finding_id}' not found in project '{project_id}'."
        )
    return finding, finding.project_id


def _build_finding_contract(finding: Any, state: Any, proj_id: str) -> dict[str, Any]:
    """Enrich canonical finding with attack paths, blast radius, choke points, and risk metrics."""
    try:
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
        risk_res = risk_engine.evaluate_risk(
            finding=finding,
            attack_paths=paths,
            blast_radius=br,
            choke_point=target_choke,
            project_id=proj_id,
            scan_id=finding.scan_id,
        )

        attack_paths_summary = []
        for p in paths:
            steps = [n.label for n in p.node_details] if p.node_details else p.nodes
            entry_point = p.node_details[0].label if p.node_details else (p.nodes[0] if p.nodes else proj_id)
            target_pkg = (
                p.node_details[-2].label
                if len(p.node_details) > 1
                else (p.node_details[-1].label if p.node_details else finding.package_name)
            )
            attack_paths_summary.append({
                "entry_point": entry_point,
                "component": steps[1] if len(steps) > 1 else entry_point,
                "dependency": steps[-2] if len(steps) > 2 else target_pkg,
                "vulnerable_package": target_pkg,
                "steps": steps,
                "confidence": p.confidence,
                "explanation": p.explanation,
                "path_id": p.path_id,
            })

        reach_str = finding.reachability_status.value if hasattr(finding.reachability_status, "value") else str(finding.reachability_status)
        sev_str = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        tier_str = risk_res.risk_tier.value if hasattr(risk_res.risk_tier, "value") else str(risk_res.risk_tier)

        return {
            "finding_id": finding.finding_id,
            "vulnerability_id": finding.vulnerability_id,
            "project_id": finding.project_id,
            "scan_id": finding.scan_id,
            "package_name": finding.package_name,
            "package_version": finding.package_version,
            "purl": finding.purl,
            "severity": sev_str,
            "cvss_score": finding.cvss,
            "reachability": reach_str.upper(),
            "attack_paths": attack_paths_summary,
            "blast_radius": {
                "affected_projects": 1,
                "affected_packages": getattr(br, "affected_package_count", getattr(br, "total_packages_affected", 0)),
                "affected_components": len(getattr(br, "affected_components", [])),
                "score": getattr(br, "score", getattr(br, "blast_radius_score", 0.0)),
                "description": f"Directly impacts {getattr(br, 'affected_package_count', 0)} package(s) across dependency graph.",
            },
            "choke_points": [{
                "package": cp.package_name,
                "impact_score": cp.centrality_score,
                "affected_dependencies_count": cp.dependent_count,
                "affected_dependencies": cp.dependents,
                "is_single_point_of_failure": cp.is_choke_point,
                "is_choke_point": cp.is_choke_point,
                "purl": cp.purl,
            } for cp in choke_points if cp.is_choke_point],
            "contextual_risk_score": risk_res.risk_score,
            "contextual_risk": {
                "score": risk_res.risk_score,
                "tier": tier_str,
                "explanation": f"Contextual risk tier {tier_str} with score {risk_res.risk_score}.",
                "contributing_factors": [
                    f"CVSS: {finding.cvss or 'N/A'}",
                    f"Reachability: {reach_str}",
                    f"Blast Radius Score: {getattr(br, 'score', getattr(br, 'blast_radius_score', 0.0))}",
                ],
                "confidence": "HIGH" if getattr(risk_res, "confidence_score", 1.0) >= 0.7 else "MEDIUM",
            },
            "fixed_versions": finding.fixed_versions or [],
            "evidence_ids": finding.evidence_ids or [],
            "why_it_matters": f"{finding.vulnerability_id} in {finding.package_name} ({reach_str} reachability)",
            "status": "OPEN",
        }
    except Exception as exc:
        import traceback
        traceback.print_exc()
        logger.error("build_finding_contract_failed", error=str(exc))
        dump = finding.model_dump()
        dump["reachability"] = dump.get("reachability_status", "UNKNOWN")
        dump["attack_paths"] = []
        dump["blast_radius"] = {
            "affected_projects": 1,
            "affected_packages": 1,
            "affected_components": 1,
            "description": "Standard blast radius fallback.",
        }
        return dump


@router.get("")
@router.get("/")
@router.post("")
@router.post("/")
async def list_findings_endpoint(
    project_id: str = Query("default", description="Tenant / Project identifier"),
) -> list[dict[str, Any]]:
    """Retrieve normalized findings conforming to Member2FindingContract."""
    state = get_platform_state()
    findings = state.get_findings_for_project(project_id)
    return [_build_finding_contract(f, state, f.project_id) for f in findings]


@router.post("/{finding_id}/analyze")
@router.get("/{finding_id}/analyze")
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
@router.get("/{finding_id}/")
@router.post("/{finding_id}")
@router.post("/{finding_id}/")
async def get_finding_endpoint(
    finding_id: str,
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Retrieve normalized finding details conforming to Member2FindingContract."""
    state = get_platform_state()
    finding, proj_id = _find_finding(state, project_id, finding_id)
    return _build_finding_contract(finding, state, proj_id)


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
