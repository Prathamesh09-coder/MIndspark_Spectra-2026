"""Canonical Graph Schemas.

Represents nodes and edges in the dependency and attack path graph.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import EdgeType, NodeType


class GraphNodeBase(BaseModel):
    node_id: str = Field(..., description="Stable node ID (e.g. PURL, endpoint route, CVE)")
    project_id: str = Field(..., description="Project / Tenant identifier")
    node_type: NodeType = Field(..., description="Type of graph node")
    label: str = Field(..., description="Human-readable node label")
    properties: dict[str, Any] = Field(default_factory=dict, description="Metadata associated with node")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GraphNodeCreate(GraphNodeBase):
    pass


class GraphNodeRead(GraphNodeBase):
    pass


class GraphEdgeBase(BaseModel):
    edge_id: str = Field(..., description="Edge identifier")
    project_id: str = Field(..., description="Project / Tenant identifier")
    source_id: str = Field(..., description="Source node ID")
    target_id: str = Field(..., description="Target node ID")
    edge_type: EdgeType = Field(..., description="Relationship type")
    properties: dict[str, Any] = Field(default_factory=dict, description="Edge metadata")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class GraphEdgeCreate(GraphEdgeBase):
    pass


class GraphEdgeRead(GraphEdgeBase):
    pass


class GraphData(BaseModel):
    """Container for serializing graph subgraphs."""
    nodes: list[GraphNodeRead] = Field(default_factory=list)
    edges: list[GraphEdgeRead] = Field(default_factory=list)
