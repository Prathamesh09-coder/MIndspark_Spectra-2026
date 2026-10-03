"""Canonical AI Security Analyst Response Schemas.

Strictly structured response format produced by the LLM analyst.
Never store raw unvalidated LLM output as authoritative data.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import ConfidenceLevel, ValidationStatus


class AIClaim(BaseModel):
    """An individual assertion extracted from or made by the AI response."""
    claim_id: str = Field(..., description="Unique claim identifier")
    finding_id: str
    claim_type: str = Field(..., description="e.g. CVE, VERSION, REACHABILITY, EXPLOITATION, REMEDIATION")
    statement: str = Field(..., description="Verbatim statement")
    cited_evidence_ids: list[str] = Field(default_factory=list)
    validation_status: ValidationStatus = Field(default=ValidationStatus.PASS)
    rejection_reason: str | None = None


class AIAnalystResponse(BaseModel):
    """Structured response from the ChainGuard Security Analyst."""
    summary: str = Field(..., description="High-level summary of the vulnerability finding")
    why_it_matters: str = Field(..., description="Why this finding matters to the developer")
    impact: str = Field(..., description="Potential technical or business impact")
    reachability_explanation: str = Field(..., description="Evidence-backed explanation of reachability")
    attack_path_explanation: str = Field(..., description="Explanation of structural path from entry point")
    blast_radius_explanation: str = Field(..., description="Contextual explanation of affected components")
    recommended_action: str = Field(..., description="Clear remediation action grounded in fixed versions")
    confidence: ConfidenceLevel = Field(default=ConfidenceLevel.UNKNOWN)
    evidence_ids: list[str] = Field(default_factory=list, description="All supporting evidence IDs cited")
    unknowns: list[str] = Field(default_factory=list, description="Explicit list of unknown or unverified factors")


class AIAnalysisRecord(BaseModel):
    """Persisted analysis record including raw model metadata and validated output."""
    analysis_id: str
    finding_id: str
    project_id: str
    model_name: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    raw_response: dict[str, Any] = Field(default_factory=dict)
    validated_response: AIAnalystResponse | None = None
    claims: list[AIClaim] = Field(default_factory=list)
    validation_status: ValidationStatus = Field(default=ValidationStatus.PASS)
