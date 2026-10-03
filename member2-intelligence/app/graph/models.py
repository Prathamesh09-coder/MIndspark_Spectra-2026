"""Graph domain models for in-memory and persisted graph representations.

Primary package identity is PURL.
Deterministic IDs are strictly maintained across node and edge types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.schemas.enums import EdgeType, NodeType


@dataclass
class DomainNode:
    """Represents a discrete entity in the supply chain knowledge graph."""
    node_id: str
    project_id: str
    node_type: NodeType
    label: str
    properties: dict[str, Any] = field(default_factory=dict)


@dataclass
class DomainEdge:
    """Represents a relationship connecting two nodes."""
    edge_id: str
    project_id: str
    source_id: str
    target_id: str
    edge_type: EdgeType
    properties: dict[str, Any] = field(default_factory=dict)
