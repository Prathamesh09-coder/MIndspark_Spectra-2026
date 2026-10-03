"""JEV scoring endpoints.

POST /api/v1/jev/score — Calculates reasoning budget and tier.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException

from app.api.service import get_platform_state
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.jev.router import JEVRouter
from app.schemas.jev import JEVRequest, JEVResult

router = APIRouter(prefix="/jev", tags=["jev"])


@router.post("/score", response_model=JEVResult)
async def score_jev_endpoint(payload: JEVRequest) -> JEVResult:
    """Compute JEV score, tier, and budget allocation for a finding."""
    state = get_platform_state()
    proj_findings = state.findings.get(payload.project_id, {})
    finding = proj_findings.get(payload.finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {payload.finding_id} not found in project.")

    graph = state.get_or_create_graph(payload.project_id)
    ap_engine = AttackPathEngine(graph)
    br_engine = BlastRadiusEngine(graph)

    paths = ap_engine.generate_attack_paths_for_finding(finding)
    br = br_engine.calculate_blast_radius(finding, attack_paths_count=len(paths))

    router = JEVRouter()
    return router.route_finding(finding=finding, attack_paths=paths, blast_radius=br)
