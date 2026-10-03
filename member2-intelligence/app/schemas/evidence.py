"""Canonical Evidence Schema.

Represents an immutable verifiable piece of factual data supporting security conclusions.
Every factual claim must cite an evidence ID.

Follows the exact ChainGuard Evidence Schema:
- evidence_id (TEXT, PRIMARY KEY, deterministic)
- scan_id (TEXT, NOT NULL, indexed)
- project_id (TEXT, NOT NULL, indexed)
- package_id (TEXT, NULLABLE, indexed)
- vulnerability_id (TEXT, NULLABLE, indexed)
- timestamp (TEXT, NOT NULL)
- source (TEXT, NULLABLE)
- tool_name (TEXT, NULLABLE)
- tool_version (TEXT, NULLABLE)
- analysis_status (TEXT, NULLABLE)
- raw_result (JSON)
- normalized_result (JSON)
- graph_references (JSON)
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field, field_validator, model_validator
from typing_extensions import Self

from app.schemas.enums import ConfidenceLevel, EvidenceSourceType


class EvidenceBase(BaseModel):
    # Required Canonical Evidence Schema
    evidence_id: str = Field(..., description="Deterministic identifier such as evidence:{scan_id}:{source}:{bom_ref}:{vuln.id}")
    scan_id: str = Field(default="default", description="Scan execution identifier, indexed")
    project_id: str = Field(..., description="ChainGuard project/tenant identifier, indexed")
    package_id: str | None = Field(default=None, description="PURL or synthetic package ID, indexed")
    vulnerability_id: str | None = Field(default=None, description="CVE/advisory ID, indexed")
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="Evidence creation/execution completion time (ISO-8601 string)",
    )
    source: str | None = Field(default="owasp-dep-scan", description="Originating artifact such as bom.json")
    tool_name: str | None = Field(default="owasp-dep-scan", description="Expected value such as owasp-dep-scan")
    tool_version: str | None = Field(default="5.0.0", description="Version recorded by the executor")
    analysis_status: str | None = Field(default="NEW", description="State such as NEW, TRIAGED, RESOLVED")
    raw_result: dict[str, Any] | list[Any] = Field(default_factory=dict, description="Original untouched OWASP JSON snippet")
    normalized_result: dict[str, Any] = Field(default_factory=dict, description="ChainGuard normalized evidence object")
    graph_references: list[str] = Field(default_factory=list, description="Graph node/edge references associated with this evidence")

    # Provenance and compatibility fields
    finding_id: str | None = Field(default=None, description="Finding ID if tied to a specific finding")
    source_type: EvidenceSourceType = Field(default=EvidenceSourceType.OWASP, description="Categorized source type")
    source_url: str | None = Field(default=None, description="URL or reference link")
    source_document: str | None = Field(default=None, description="Document path or origin")
    package: str = Field(default="", description="Affected package name")
    version: str = Field(default="", description="Affected version")
    purl: str = Field(default="", description="Package URL")
    content: str = Field(default="", description="Factual text or serialized evidence content")
    confidence: ConfidenceLevel = Field(default=ConfidenceLevel.UNKNOWN)
    metadata: dict[str, Any] = Field(default_factory=dict, description="Arbitrary provenance metadata")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("timestamp", mode="before")
    @classmethod
    def _coerce_timestamp(cls, v: Any) -> str:
        if isinstance(v, datetime):
            return v.isoformat()
        if v is None:
            return datetime.now(timezone.utc).isoformat()
        return str(v)

    @model_validator(mode="after")
    def _sync_canonical_fields(self) -> Self:
        # Sync package_id <-> purl / package
        if not self.package_id:
            object.__setattr__(self, "package_id", self.purl or self.package or None)
        if not self.purl and self.package_id and self.package_id.startswith("pkg:"):
            object.__setattr__(self, "purl", self.package_id)
        if not self.package and self.package_id:
            object.__setattr__(self, "package", self.package_id)

        # Ensure content is never empty
        if not self.content:
            text_desc = ""
            if isinstance(self.normalized_result, dict):
                text_desc = self.normalized_result.get("description", "")
            if not text_desc and isinstance(self.raw_result, dict):
                text_desc = self.raw_result.get("description", "")
            if not text_desc:
                text_desc = f"Evidence for {self.vulnerability_id or 'finding'} in {self.package_id or self.package or 'component'}"
            object.__setattr__(self, "content", text_desc)

        return self


class EvidenceCreate(EvidenceBase):
    pass


class EvidenceRead(EvidenceBase):
    pass


# Authoritative Alias
EvidenceRecord = EvidenceBase

