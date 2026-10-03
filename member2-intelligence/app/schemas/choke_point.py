"""Canonical Choke Point Schema.

Represents dependencies that have disproportionate structural influence in the project graph.
Note: A choke point is NOT inherently malicious; it is a structural architectural bottleneck.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class ChokePointBase(BaseModel):
    package: str = Field(..., description="Package name")
    purl: str = Field(..., description="Package URL (primary identity)")
    project_id: str = Field(..., description="Project / Tenant identifier")
    dependent_count: int = Field(default=0, ge=0)
    service_count: int = Field(default=0, ge=0)
    attack_path_count: int = Field(default=0, ge=0)
    centrality_score: float = Field(default=0.0, ge=0.0)
    vulnerability_count: int = Field(default=0, ge=0)
    risk_context: str = Field(default="", description="Contextual explanation of structural importance")
    is_choke_point: bool = Field(default=False)
    metrics: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ChokePointCreate(ChokePointBase):
    pass


class ChokePointRead(ChokePointBase):
    pass
