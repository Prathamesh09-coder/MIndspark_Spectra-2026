"""Canonical Contextual Risk Schemas.

Deterministic prioritization derived from Member 1 facts + Member 2 intelligence.
Static graph connectivity is NOT proof of runtime exploitation.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import ContextualRiskTier


class ContextualRiskResult(BaseModel):
    """Deterministic, evidence-grounded contextual risk evaluation for a finding."""

    project_id: str = Field(..., description="Authorized project / tenant identifier")
    scan_id: str = Field(..., description="Authorized scan identifier")
    finding_id: str = Field(..., description="Target finding identifier")
    risk_score: float = Field(..., ge=0.0, le=100.0, description="Normalized deterministic risk score 0.0-100.0")
    risk_tier: ContextualRiskTier = Field(..., description="Risk tier: CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN")
    contributing_signals: dict[str, Any] = Field(
        default_factory=dict,
        description="Explicit breakdown of input signals, weights, and component scores",
    )
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Traceable Member 1 canonical evidence IDs backing this risk evaluation",
    )
    unknown_inputs: list[str] = Field(
        default_factory=list,
        description="Explicit list of unverified or missing telemetry factors",
    )
    unavailable_inputs: list[str] = Field(
        default_factory=list,
        description="Explicit list of inputs unavailable from static dep-scan (e.g. runtime exploit telemetry)",
    )
    explanation: str = Field(..., description="Deterministic factual explanation of risk calculation")
    static_analysis_only: bool = Field(
        default=True,
        description="Indicator that risk is computed from static graph/evidence and is not runtime exploitation proof",
    )
