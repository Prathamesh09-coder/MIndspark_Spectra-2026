"""Canonical JEV (Joint Evaluation Value) Schemas.

Adaptive reasoning budget and routing schemas.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import JEVTier


class JEVRequest(BaseModel):
    finding_id: str
    project_id: str
    severity_override: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class JEVResult(BaseModel):
    finding_id: str
    project_id: str
    jev_score: int = Field(..., ge=0, le=100, description="Normalized score 0-100")
    tier: JEVTier = Field(..., description="Reasoning tier: LOW, MEDIUM, HIGH, DEEP")
    reasoning_budget: float = Field(..., ge=0.0, le=1.0, description="Allocated budget fraction")
    retrieval_depth: int = Field(..., ge=1, description="Number of evidence chunks to retrieve")
    context_window_target: int = Field(..., ge=512, description="Target token context window")
    requires_llm: bool = Field(..., description="Whether an LLM analyst pass is justified")
    reasons: list[str] = Field(default_factory=list, description="Explanations for the score")
    component_scores: dict[str, float] = Field(default_factory=dict, description="Raw feature inputs")
