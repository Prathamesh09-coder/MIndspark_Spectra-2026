"""Provenance utilities for manufacturing traceable evidence records."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from app.evidence.confidence import calculate_evidence_confidence
from app.schemas.enums import EvidenceSourceType
from app.schemas.evidence import EvidenceBase


def create_evidence(
    *,
    project_id: str,
    source: str = "owasp-dep-scan",
    source_type: EvidenceSourceType = EvidenceSourceType.OWASP,
    content: str = "",
    scan_id: str | None = None,
    finding_id: str | None = None,
    package: str = "",
    version: str = "",
    purl: str = "",
    vulnerability_id: str = "",
    source_url: str | None = None,
    source_document: str | None = None,
    metadata: dict[str, Any] | None = None,
    package_id: str | None = None,
    tool_name: str | None = "owasp-dep-scan",
    tool_version: str | None = "5.0.0",
    analysis_status: str | None = "NEW",
    raw_result: dict[str, Any] | list[Any] | None = None,
    normalized_result: dict[str, Any] | None = None,
    graph_references: list[str] | None = None,
    evidence_id: str | None = None,
    timestamp: str | datetime | None = None,
) -> EvidenceBase:
    """Manufacture a verifiable, traceable EvidenceBase entity adhering to the canonical schema."""
    metadata = metadata or {}
    pkg_id = package_id or purl or package
    if not evidence_id:
        raise RuntimeError(
            "Member 2 is no longer allowed to generate its own canonical evidence IDs. "
            "Evidence IDs must originate from Member 1."
        )
    confidence = calculate_evidence_confidence(source_type, purl or pkg_id, version, content, metadata)

    ts = timestamp
    if ts is None:
        ts = datetime.now(timezone.utc).isoformat()
    elif isinstance(ts, datetime):
        ts = ts.isoformat()

    return EvidenceBase(
        evidence_id=evidence_id,
        scan_id=scan_id or "default",
        project_id=project_id,
        package_id=pkg_id,
        vulnerability_id=vulnerability_id,
        timestamp=ts,
        source=source,
        tool_name=tool_name,
        tool_version=tool_version,
        analysis_status=analysis_status,
        raw_result=raw_result if raw_result is not None else {},
        normalized_result=normalized_result if normalized_result is not None else {},
        graph_references=graph_references if graph_references is not None else [],
        finding_id=finding_id,
        source_type=source_type,
        source_url=source_url,
        source_document=source_document,
        package=package or pkg_id,
        version=version,
        purl=purl or (pkg_id if pkg_id.startswith("pkg:") else ""),
        content=content,
        confidence=confidence,
        metadata=metadata,
    )


def generate_evidence_id(
    project_id: str = "",
    source: str = "",
    content: str = "",
    purl: str = "",
    vulnerability_id: str = "",
    *args: Any,
    **kwargs: Any,
) -> str:
    """Deprecated: Member 2 must not generate evidence IDs."""
    raise RuntimeError(
        "Member 2 must not generate evidence IDs. "
        "Canonical evidence IDs are generated exclusively by Member 1."
    )


def generate_canonical_evidence_id(
    scan_id: str = "",
    source: str = "",
    bom_ref: str = "",
    vulnerability_id: str = "",
    *args: Any,
    **kwargs: Any,
) -> str:
    """Forbidden in Member 2: Canonical evidence IDs are generated exclusively by Member 1."""
    raise RuntimeError(
        "Member 2 must not generate canonical evidence IDs. "
        "Canonical evidence IDs are generated exclusively by Member 1."
    )
