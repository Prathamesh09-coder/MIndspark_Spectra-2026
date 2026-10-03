"""AI analyst and validation endpoints.

POST /api/v1/ai/analyze  — Invokes AI Security Analyst.
POST /api/v1/ai/validate — Deterministically cross-checks AI outputs against evidence.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Body, HTTPException, Query

from app.api.service import get_platform_state
from app.llm.analyst import AISecurityAnalyst
from app.schemas.ai_response import AIAnalystResponse
from app.schemas.validation import ValidationResult
from app.validation.schema_validator import AIResponseValidator

router = APIRouter(prefix="/ai", tags=["ai"])


@router.post("/analyze")
async def ai_analyze_endpoint(
    finding_id: str = Query(...),
    project_id: str = Query("default"),
) -> dict[str, Any]:
    """Execute raw AI analyst pass on finding."""
    state = get_platform_state()
    finding = state.findings.get(project_id, {}).get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")

    graph = state.get_or_create_graph(project_id)
    retriever = state.evidence_store
    analyst = AISecurityAnalyst()

    resp, record = await analyst.analyze_finding(
        finding=finding,
        attack_paths=[],
        blast_radius=None,
        choke_point=None,
        retrieved_evidence=[],
    )
    return {
        "analysis": resp.model_dump(),
        "record_id": record.analysis_id,
        "claims_extracted": len(record.claims),
    }


@router.post("/validate")
async def ai_validate_endpoint(
    finding_id: str = Query(...),
    project_id: str = Query("default"),
    payload: dict[str, Any] = Body(..., description="AI analyst response to validate"),
) -> dict[str, Any]:
    """Deterministically validate an AI response against project evidence and finding facts."""
    state = get_platform_state()
    finding = state.findings.get(project_id, {}).get(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found.")

    try:
        ai_resp = AIAnalystResponse(**payload)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid AI response schema: {exc}")

    validator = AIResponseValidator(state.evidence_store)
    val_result, sanitized = validator.validate_analysis(finding=finding, response=ai_resp)

    return {
        "validation_result": val_result.model_dump(),
        "sanitized_response": sanitized.model_dump(),
    }
