"""Canonical Attack Path Schema.

Represents a deterministic traversal from an entry point or application component
down to a vulnerable dependency and CVE.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import ReachabilityStatus


class AttackPathNode(BaseModel):
    node_id: str
    node_type: str
    label: str


class AttackPathEdge(BaseModel):
    source_id: str
    target_id: str
    edge_type: str


class AttackPathBase(BaseModel):
    path_id: str = Field(..., description="Unique attack path identifier")
    project_id: str = Field(..., description="Project / Tenant identifier")
    finding_id: str = Field(..., description="Target finding ID")
    nodes: list[str] = Field(default_factory=list, description="Ordered list of node IDs along path")
    node_details: list[AttackPathNode] = Field(default_factory=list, description="Descriptive node details")
    edges: list[dict[str, Any]] = Field(default_factory=list, description="Edges traversed")
    evidence_ids: list[str] = Field(default_factory=list, description="Evidence confirming reachability / path")
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Deterministic path confidence")
    reachability_status: ReachabilityStatus = Field(default=ReachabilityStatus.UNKNOWN)
    explanation: str = Field(default="", description="Structural explanation of the path")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AttackPathCreate(AttackPathBase):
    pass


class AttackPathRead(AttackPathBase):
    pass
