"""SQLAlchemy ORM Models for ChainGuard.

Defines tables for:
- projects
- scans
- findings
- dependencies
- dependency_edges
- graph_nodes
- graph_edges
- attack_paths
- blast_radius
- choke_points
- evidence
- rag_queries
- jev_decisions
- ai_analyses
- ai_claims
- validation_results

Includes indexes for:
project_id, scan_id, finding_id, purl, vulnerability_id, package_name, package_version.
Enforces project isolation.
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

def utcnow() -> datetime:
    return datetime.now(timezone.utc)

def utcnow_str() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Projects & Scans ──────────────────────────────────────────────────────

class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    scans: Mapped[list[Scan]] = relationship("Scan", back_populates="project", cascade="all, delete-orphan")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_tool: Mapped[str] = mapped_column(String(64), default="owasp-dep-scan")
    status: Mapped[str] = mapped_column(String(32), default="COMPLETED")
    scan_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    project: Mapped[Project] = relationship("Project", back_populates="scans")
    findings: Mapped[list[FindingModel]] = relationship("FindingModel", back_populates="scan", cascade="all, delete-orphan")


# ── Findings & Dependencies ───────────────────────────────────────────────

class FindingModel(Base):
    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(64), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    package_version: Mapped[str] = mapped_column(String(64), default="", index=True)
    ecosystem: Mapped[str] = mapped_column(String(64), default="generic")
    purl: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    vulnerability_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), default="UNKNOWN")
    cvss: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source: Mapped[str] = mapped_column(String(64), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    affected_versions: Mapped[list[str]] = mapped_column(JSON, default=list)
    fixed_versions: Mapped[list[str]] = mapped_column(JSON, default=list)
    reachability_status: Mapped[str] = mapped_column(String(32), default="UNKNOWN")
    reachability_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    license: Mapped[str] = mapped_column(String(255), default="")
    evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    dependency_paths: Mapped[list[list[str]]] = mapped_column(JSON, default=list)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    scan: Mapped[Scan] = relationship("Scan", back_populates="findings")

    __table_args__ = (
        Index("ix_findings_proj_vuln", "project_id", "vulnerability_id"),
        Index("ix_findings_proj_purl", "project_id", "purl"),
    )


class DependencyModel(Base):
    __tablename__ = "dependencies"

    dependency_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(64), default="", index=True)
    purl: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    ecosystem: Mapped[str] = mapped_column(String(64), default="generic")
    scope: Mapped[str] = mapped_column(String(64), default="required")
    direct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    license_info: Mapped[str] = mapped_column(String(255), default="")
    depends_on: Mapped[list[str]] = mapped_column(JSON, default=list)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index("ix_dependencies_proj_purl", "project_id", "purl"),
    )


class DependencyEdgeModel(Base):
    __tablename__ = "dependency_edges"

    edge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    parent_purl: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    child_purl: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    scope: Mapped[str] = mapped_column(String(64), default="required")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ── Graph Storage (PostgreSQL persistence) ────────────────────────────────

class GraphNodeModel(Base):
    __tablename__ = "graph_nodes"

    node_id: Mapped[str] = mapped_column(String(512), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    node_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    label: Mapped[str] = mapped_column(String(512), nullable=False)
    properties: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class GraphEdgeModel(Base):
    __tablename__ = "graph_edges"

    edge_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    edge_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    properties: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ── Intelligence Artifacts ────────────────────────────────────────────────

class AttackPathModel(Base):
    __tablename__ = "attack_paths"

    path_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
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
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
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
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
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


# ── Evidence Store (Vectorless RAG) ───────────────────────────────────────

class EvidenceModel(Base):
    __tablename__ = "evidence"

    # Required Canonical Evidence Schema
    evidence_id: Mapped[str] = mapped_column(Text, primary_key=True)
    scan_id: Mapped[str] = mapped_column(Text, nullable=False, default="default", index=True)
    project_id: Mapped[str] = mapped_column(Text, ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    package_id: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    vulnerability_id: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    timestamp: Mapped[str] = mapped_column(Text, nullable=False, default=utcnow_str)
    source: Mapped[str | None] = mapped_column(Text, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(Text, nullable=True, default="owasp-dep-scan")
    tool_version: Mapped[str | None] = mapped_column(Text, nullable=True, default="5.0.0")
    analysis_status: Mapped[str | None] = mapped_column(Text, nullable=True, default="NEW")
    raw_result: Mapped[dict[str, Any] | list[Any]] = mapped_column(JSON, default=dict)
    normalized_result: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    graph_references: Mapped[list[str]] = mapped_column(JSON, default=list)

    # Provenance and backward-compatibility fields
    finding_id: Mapped[str | None] = mapped_column(Text, nullable=True, index=True)
    source_type: Mapped[str | None] = mapped_column(Text, nullable=True, default="OWASP")
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_document: Mapped[str | None] = mapped_column(Text, nullable=True)
    package: Mapped[str | None] = mapped_column(Text, nullable=True, default="", index=True)
    version: Mapped[str | None] = mapped_column(Text, nullable=True, default="", index=True)
    purl: Mapped[str | None] = mapped_column(Text, nullable=True, default="", index=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True, default="")
    confidence: Mapped[str | None] = mapped_column(Text, nullable=True, default="UNKNOWN")
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    __table_args__ = (
        Index("ix_evidence_proj_finding", "project_id", "finding_id"),
    )


# ── RAG, JEV, AI & Validation ─────────────────────────────────────────────

class RAGQueryModel(Base):
    __tablename__ = "rag_queries"

    query_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    query_text: Mapped[str] = mapped_column(Text, nullable=False)
    retrieved_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    scores: Mapped[dict[str, float]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class JEVDecisionModel(Base):
    __tablename__ = "jev_decisions"

    decision_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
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
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    model_name: Mapped[str] = mapped_column(String(128), default="")
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    raw_response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    validated_response: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    validation_status: Mapped[str] = mapped_column(String(32), default="PASS")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AIClaimModel(Base):
    __tablename__ = "ai_claims"

    claim_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    analysis_id: Mapped[str] = mapped_column(String(64), ForeignKey("ai_analyses.analysis_id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    claim_type: Mapped[str] = mapped_column(String(64), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)
    cited_evidence_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    validation_status: Mapped[str] = mapped_column(String(32), default="PASS")
    rejection_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ValidationResultModel(Base):
    __tablename__ = "validation_results"

    validation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True)
    project_id: Mapped[str] = mapped_column(String(64), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    overall_status: Mapped[str] = mapped_column(String(32), default="PASS")
    checks: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    rejected_claims: Mapped[list[str]] = mapped_column(JSON, default=list)
    remediation_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_coverage: Mapped[float] = mapped_column(Float, default=1.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
