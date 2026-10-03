"""Canonical Blast Radius Schema.

Represents the downstream structural impact of a finding across components,
services, modules, and endpoints.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class BlastRadiusBase(BaseModel):
    finding_id: str = Field(..., description="Target finding ID")
    project_id: str = Field(..., description="Project / Tenant identifier")
    affected_package_count: int = Field(default=0, ge=0)
    affected_module_count: int = Field(default=0, ge=0)
    affected_service_count: int = Field(default=0, ge=0)
    affected_endpoint_count: int = Field(default=0, ge=0)
    affected_attack_path_count: int = Field(default=0, ge=0)
    affected_components: list[dict[str, Any]] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    evidence_ids: list[str] = Field(default_factory=list)
    score: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="ChainGuard Blast Radius Score (0.0 to 1.0)",
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class BlastRadiusCreate(BlastRadiusBase):
    pass


class BlastRadiusRead(BlastRadiusBase):
    pass
