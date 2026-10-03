"""Canonical Vectorless RAG Schemas.

Models for deterministic retrieval requests and reranked evidence search results.
No vector or embedding dependencies.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import EvidenceSourceType


class RAGQuery(BaseModel):
    query: str = Field(..., description="User query or context prompt")
    project_id: str = Field(..., description="Tenant / Project identifier for mandatory isolation")
    finding_id: str | None = Field(default=None, description="Optional finding ID to anchor search")
    scan_id: str | None = Field(default=None, description="Optional scan ID to filter search")
    top_k: int = Field(default=10, ge=1, le=100)
    metadata_filters: dict[str, Any] = Field(default_factory=dict)


class EvidenceSearchResult(BaseModel):
    evidence_id: str = Field(..., description="ID of the retrieved evidence")
    score: float = Field(..., ge=0.0, le=1.0, description="Normalized deterministic retrieval score")
    reason: str = Field(..., description="Deterministic scoring explanation")
    source: str = Field(..., description="Evidence source name / origin")
    source_type: EvidenceSourceType = Field(..., description="Evidence source type")
    content: str = Field(..., description="Factual evidence content")
    package: str | None = None
    version: str | None = None
    purl: str | None = None
    vulnerability_id: str | None = None
    finding_id: str | None = None
    scan_id: str | None = None
    project_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RAGSearchResponse(BaseModel):
    query: str
    project_id: str
    total_results: int
    results: list[EvidenceSearchResult] = Field(default_factory=list)
    retrieval_method: str = Field(default="vectorless", description="Retrieval method (vectorless)")
    query_type: str = Field(default="GENERAL_SECURITY_QUERY", description="Classified query intent")
    ranking_explanation: dict[str, Any] = Field(default_factory=dict, description="Scoring weights explanation")
