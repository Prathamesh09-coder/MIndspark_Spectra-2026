"""SQLAlchemy ORM Models for ChainGuard Member 2 Security Intelligence.

ARCHITECTURAL PRINCIPLE:
Member 1 is authoritative for:
- Canonical Projects
- Canonical Scans & Scan Lifecycle
- Canonical Findings & Vulnerabilities
- Canonical Package Dependencies & Edges
- Canonical Evidence & Evidence Identity
- Canonical Security Evidence Graph

Member 2 owns ONLY its derived intelligence artifacts and analysis models:
- attack_paths
- blast_radius
- choke_points
- rag_queries
- jev_decisions
- ai_analyses
- ai_claims
- validation_results

Canonical models (Project, Scan, FindingModel, DependencyModel, DependencyEdgeModel,
GraphNodeModel, GraphEdgeModel, EvidenceModel) are strictly deactivated/removed from
Member 2 persistence. Member 2 accesses Member 1 data exclusively via read-only intelligence
views (FindingReadModel, DependencyReadModel, EvidenceReadModel).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    JSON,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base

# ── Read-Only Intelligence Views (Derived from Member 1 Data) ─────────────
from app.schemas.finding import FindingBase as FindingReadModel
from app.schemas.dependency import DependencyBase as DependencyReadModel
from app.schemas.evidence import EvidenceBase as EvidenceReadModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_str() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Intelligence Artifacts (Member 2 Owned Persistence) ───────────────────

class AttackPathModel(Base):
    __tablename__ = "attack_paths"

    path_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    nodes: Mapped[list[str]] = mapped_column(JSON, default=list)
    edges: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    reachability_status: Mapped[str] = mapped_column(String(32), default="UNKNOWN")
    explanation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class BlastRadiusModel(Base):
    __tablename__ = "blast_radius"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    affected_package_count: Mapped[int] = mapped_column(Integer, default=0)
    affected_module_count: Mapped[int] = mapped_column(Integer, default=0)
    affected_service_count: Mapped[int] = mapped_column(Integer, default=0)
    affected_endpoint_count: Mapped[int] = mapped_column(Integer, default=0)
    affected_attack_path_count: Mapped[int] = mapped_column(Integer, default=0)
    affected_components: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ChokePointModel(Base):
    __tablename__ = "choke_points"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    package: Mapped[str] = mapped_column(String(255), nullable=False)
    purl: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    dependent_count: Mapped[int] = mapped_column(Integer, default=0)
    service_count: Mapped[int] = mapped_column(Integer, default=0)
    attack_path_count: Mapped[int] = mapped_column(Integer, default=0)
    centrality_score: Mapped[float] = mapped_column(Float, default=0.0)
    vulnerability_count: Mapped[int] = mapped_column(Integer, default=0)
    risk_context: Mapped[str] = mapped_column(Text, default="")
    is_choke_point: Mapped[bool] = mapped_column(Boolean, default=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ── RAG, JEV, AI & Validation Persistence ─────────────────────────────────

class RAGQueryModel(Base):
    __tablename__ = "rag_queries"

    query_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    query_text: Mapped[str] = mapped_column(Text, nullable=False)
    retrieved_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    scores: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class JEVDecisionModel(Base):
    __tablename__ = "jev_decisions"

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    jev_score: Mapped[int] = mapped_column(Integer, nullable=False)
    tier: Mapped[str] = mapped_column(String(32), nullable=False)
    reasoning_budget: Mapped[float] = mapped_column(Float, default=0.5)
    retrieval_depth: Mapped[int] = mapped_column(Integer, default=5)
    context_window_target: Mapped[int] = mapped_column(Integer, default=4096)
    requires_llm: Mapped[bool] = mapped_column(Boolean, default=False)
    reasons: Mapped[list[str]] = mapped_column(JSON, default=list)
    component_scores: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AIAnalysisModel(Base):
    __tablename__ = "ai_analyses"

    analysis_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    model_name: Mapped[str] = mapped_column(String(128), default="")
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    raw_response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    validated_response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    validation_status: Mapped[str] = mapped_column(String(32), default="PASS")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    claims: Mapped[list[AIClaimModel]] = relationship("AIClaimModel", back_populates="analysis", cascade="all, delete-orphan")


class AIClaimModel(Base):
    __tablename__ = "ai_claims"

    claim_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    analysis_id: Mapped[str] = mapped_column(String(64), ForeignKey("ai_analyses.analysis_id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    claim_type: Mapped[str] = mapped_column(String(64), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    cited_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    validation_status: Mapped[str] = mapped_column(String(32), default="PASS")
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    analysis: Mapped[AIAnalysisModel] = relationship("AIAnalysisModel", back_populates="claims")


class ValidationResultModel(Base):
    __tablename__ = "validation_results"

    validation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    overall_status: Mapped[str] = mapped_column(String(32), default="PASS")
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    rejected_claims: Mapped[list[str]] = mapped_column(JSON, default=list)
    remediation_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_coverage: Mapped[float] = mapped_column(Float, default=1.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ContextualRiskModel(Base):
    """Derived contextual risk prioritization for a finding.

    Persists Member 2 intelligence results without creating duplicate canonical storage.
    """
    __tablename__ = "contextual_risks"

    risk_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    scan_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    contributing_signals: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    unknown_inputs: Mapped[list[str]] = mapped_column(JSON, default=list)
    unavailable_inputs: Mapped[list[str]] = mapped_column(JSON, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    static_analysis_only: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


__all__ = [
    # Active Member 2 Intelligence Persistence Models:
    "AttackPathModel",
    "BlastRadiusModel",
    "ChokePointModel",
    "RAGQueryModel",
    "JEVDecisionModel",
    "AIAnalysisModel",
    "AIClaimModel",
    "ValidationResultModel",
    "ContextualRiskModel",
    # Read-Only Intelligence Views:
    "FindingReadModel",
    "DependencyReadModel",
    "EvidenceReadModel",
]
