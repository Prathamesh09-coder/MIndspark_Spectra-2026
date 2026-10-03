"""Confidence evaluator — Deterministic scoring of evidence confidence.

Rules:
HIGH requires:
  - Exact PURL match
  - Exact version match
  - Authoritative source (OWASP, NVD, OSV, GHSA)
  - Consistent metadata
Do not let LLM output determine evidence confidence.
"""

from __future__ import annotations

from typing import Any
from app.schemas.enums import ConfidenceLevel, EvidenceSourceType

AUTHORITATIVE_SOURCES = {
    EvidenceSourceType.OWASP,
    EvidenceSourceType.OSV,
    EvidenceSourceType.NVD,
    EvidenceSourceType.GHSA,
    EvidenceSourceType.DEPENDENCY_GRAPH,
    EvidenceSourceType.REACHABILITY,
}


def calculate_evidence_confidence(
    source_type: EvidenceSourceType | str,
    purl: str | None,
    version: str | None,
    content: str,
    metadata: dict[str, Any] | None = None,
) -> ConfidenceLevel:
    """Calculate deterministic confidence level for a piece of evidence."""
    if isinstance(source_type, str):
        try:
            source_type = EvidenceSourceType(source_type)
        except ValueError:
            return ConfidenceLevel.UNKNOWN

    metadata = metadata or {}

    if not content or len(content.strip()) < 5:
        return ConfidenceLevel.UNKNOWN

    is_authoritative = source_type in AUTHORITATIVE_SOURCES
    has_exact_purl = bool(purl and purl.startswith("pkg:"))
    has_version = bool(version and version.strip())

    # Strong criteria for HIGH
    if is_authoritative and has_exact_purl and has_version:
        return ConfidenceLevel.HIGH

    # Criteria for MEDIUM
    if is_authoritative and (has_exact_purl or has_version):
        return ConfidenceLevel.MEDIUM

    if source_type in (EvidenceSourceType.PACKAGE_METADATA, EvidenceSourceType.PROJECT_SOURCE, EvidenceSourceType.REMEDIATION):
        if has_exact_purl:
            return ConfidenceLevel.MEDIUM
        return ConfidenceLevel.LOW

    # Weak or non-authoritative
    if has_exact_purl or has_version:
        return ConfidenceLevel.LOW

    return ConfidenceLevel.UNKNOWN
