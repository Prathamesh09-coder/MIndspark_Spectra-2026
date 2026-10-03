"""Formal Member 2 -> Member 3 Ingestion Contract and Validation.

Preserves exact canonical evidence identity, project_id, scan_id, finding_id, purl,
and graph intelligence context across the architectural boundary.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class Member2FindingContract(BaseModel):
    """Authoritative contract representation of a Member 2 finding ingested by Member 3."""

    project_id: str = Field(description="Tenant / Project identifier")
    scan_id: str = Field(description="Scan execution identifier")
    finding_id: str = Field(description="Unique finding identifier")
    vulnerability_id: str = Field(description="Vulnerability ID, e.g. CVE-2020-28493")
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Canonical Member 1/2 evidence record IDs",
    )
    package_name: str = Field(description="Package name")
    package_version: str = Field(description="Current vulnerable package version")
    purl: str = Field(description="Package URL (pkg:...)")
    severity: str = Field(default="MEDIUM", description="Severity level")
    reachability_status: str = Field(default="UNKNOWN", description="Reachability status")
    fixed_versions: list[str] = Field(
        default_factory=list,
        description="Known fixed versions from authoritative advisories",
    )
    attack_paths_count: int = Field(default=0, description="Number of structural attack paths")
    blast_radius_score: float = Field(default=0.0, description="Blast radius metric (0.0 - 1.0)")
    contextual_risk_score: float = Field(default=0.0, description="Contextual risk score (0.0 - 100.0)")
    is_transitive: bool = Field(default=False, description="Whether package is a transitive dependency")
    dependents_count: int = Field(default=1, description="Number of packages dependent on this component")
    source: str = Field(default="", description="Evidence advisory source")
    ecosystem: str = Field(default="", description="Package ecosystem: npm, pypi, maven, golang, cargo")


def validate_member2_contract(
    data: dict[str, Any] | Member2FindingContract,
    expected_project_id: str | None = None,
    expected_scan_id: str | None = None,
) -> Member2FindingContract:
    """Validate and enforce strict tenant/scan boundaries on incoming Member 2 findings."""
    if isinstance(data, dict):
        # Normalize alternative key names from Member 2
        payload = dict(data)
        if "cve_id" in payload and "vulnerability_id" not in payload:
            payload["vulnerability_id"] = payload["cve_id"]
        if "package" in payload and "package_name" not in payload:
            payload["package_name"] = payload["package"]
        if "version" in payload and "package_version" not in payload:
            payload["package_version"] = payload["version"]
        if "id" in payload and "finding_id" not in payload and not str(payload["id"]).startswith("CVE-"):
            payload["finding_id"] = payload["id"]
        elif "id" in payload and "vulnerability_id" not in payload and str(payload["id"]).startswith("CVE-"):
            payload["vulnerability_id"] = payload["id"]

        contract = Member2FindingContract(**payload)
    else:
        contract = data

    if not contract.project_id or contract.project_id.strip() == "":
        raise ValueError("Invalid Member 2 contract: missing project_id")
    if not contract.scan_id or contract.scan_id.strip() == "":
        raise ValueError("Invalid Member 2 contract: missing scan_id")
    if not contract.vulnerability_id or contract.vulnerability_id.strip() == "":
        raise ValueError("Invalid Member 2 contract: missing vulnerability_id")
    if not contract.package_name or contract.package_name.strip() == "":
        raise ValueError("Invalid Member 2 contract: missing package_name")

    # Boundary validation: Reject cross-project or cross-scan leakage
    from app.core.exceptions import TenantIsolationViolationError

    if expected_project_id is not None and contract.project_id != expected_project_id:
        raise TenantIsolationViolationError(
            f"Cross-project isolation violation: finding belongs to '{contract.project_id}', "
            f"expected '{expected_project_id}'"
        )
    if expected_scan_id is not None and contract.scan_id != expected_scan_id:
        raise TenantIsolationViolationError(
            f"Cross-scan isolation violation: finding belongs to scan '{contract.scan_id}', "
            f"expected scan '{expected_scan_id}'"
        )

    return contract
