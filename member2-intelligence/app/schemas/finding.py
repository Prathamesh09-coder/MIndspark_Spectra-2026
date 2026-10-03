"""Canonical Finding Schema.

Represents a normalized vulnerability finding from OWASP reports.
PURL is the primary package identity.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field, model_validator

from app.schemas.enums import ReachabilityStatus, SeverityLevel


class FindingBase(BaseModel):
    """Core finding data fields."""
    finding_id: str = Field(..., description="Unique finding identifier (e.g. F-1234abcd)")
    scan_id: str = Field(..., description="Identifier of the scan that produced this finding")
    project_id: str = Field(..., description="Tenant / Project identifier")
    package_name: str = Field(..., description="Package identifier name")
    package_version: str = Field(default="", description="Package version string")
    ecosystem: str = Field(default="unknown", description="Package ecosystem (e.g. pypi, npm)")
    purl: str = Field(..., description="Package URL (primary identity)")
    vulnerability_id: str = Field(..., description="CVE or advisory ID (e.g. CVE-2025-0001)")
    severity: SeverityLevel = Field(default=SeverityLevel.UNKNOWN, description="Normalized severity")
    cvss: float | None = Field(default=None, description="CVSS base score")
    cvss_vector: str | None = Field(default=None, description="CVSS vector string")
    source: str = Field(default="", description="Source database (e.g. NVD, OSV, GHSA)")
    description: str = Field(default="", description="Vulnerability description")
    recommendation: str = Field(default="", description="Remediation guidance")
    affected_versions: list[str] = Field(default_factory=list, description="List of affected version specs")
    fixed_versions: list[str] = Field(default_factory=list, description="List of versions with fix")
    reachability_status: ReachabilityStatus = Field(
        default=ReachabilityStatus.UNKNOWN,
        description="Static or dynamic reachability status",
    )
    reachability_confidence: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Confidence score for reachability (0.0 to 1.0)",
    )
    license: str = Field(default="", description="Package license expression")
    evidence_ids: list[str] = Field(default_factory=list, description="Supporting evidence IDs")
    dependency_paths: list[list[str]] = Field(default_factory=list, description="Paths from root to component")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def prioritize_purl(self) -> FindingBase:
        """Ensure PURL is present as primary identifier; fallback to constructing one if missing."""
        if not self.purl and self.package_name:
            eco = self.ecosystem if self.ecosystem and self.ecosystem != "unknown" else "generic"
            ver_part = f"@{self.package_version}" if self.package_version else ""
            self.purl = f"pkg:{eco}/{self.package_name}{ver_part}"
        return self


class FindingCreate(FindingBase):
    """Payload for finding creation."""
    raw_payload: dict[str, Any] = Field(default_factory=dict, description="Raw OWASP payload for provenance")


class FindingRead(FindingBase):
    """Schema for returning finding details."""
    updated_at: datetime | None = None
