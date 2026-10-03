"""Normalizer — converts raw OWASP parse results to ChainGuard canonical forms.

Responsibilities:
  - Map raw vulnerability entries to canonical Finding schemas.
  - Map raw dependencies to canonical Dependency schemas.
  - Merge reachability evidence with findings.
  - Generate stable IDs (using PURLs where available).
  - NEVER silently upgrade UNKNOWN → SAFE / NOT_REACHABLE.
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from app.core.logging import get_logger
from app.ingestion.owasp_parser import (
    DataAvailability,
    OWASPParseResult,
    RawDependency,
    RawReachabilitySlice,
    RawVulnerability,
    ReachabilityStatus,
)

logger = get_logger("ingestion.normalizer")


# ── Normalized structures (lightweight, pre-schema) ──────────────────────

class NormalizedFinding:
    """Canonical finding ready for schema validation and persistence."""

    __slots__ = (
        "finding_id", "scan_id", "project_id",
        "package_name", "package_version", "ecosystem", "purl",
        "vulnerability_id", "severity", "cvss_score", "cvss_vector",
        "source", "description", "recommendation",
        "affected_versions", "fixed_versions",
        "reachability_status", "reachability_confidence",
        "license_info", "evidence_ids", "dependency_paths",
        "raw_payload",
    )

    def __init__(
        self,
        *,
        finding_id: str,
        scan_id: str,
        project_id: str,
        package_name: str,
        package_version: str,
        ecosystem: str,
        purl: str,
        vulnerability_id: str,
        severity: str,
        cvss_score: float | None,
        cvss_vector: str,
        source: str,
        description: str,
        recommendation: str,
        affected_versions: list[str],
        fixed_versions: list[str],
        reachability_status: str,
        reachability_confidence: float,
        license_info: str,
        evidence_ids: list[str],
        dependency_paths: list[list[str]],
        raw_payload: dict[str, Any],
    ):
        self.finding_id = finding_id
        self.scan_id = scan_id
        self.project_id = project_id
        self.package_name = package_name
        self.package_version = package_version
        self.ecosystem = ecosystem
        self.purl = purl
        self.vulnerability_id = vulnerability_id
        self.severity = severity
        self.cvss_score = cvss_score
        self.cvss_vector = cvss_vector
        self.source = source
        self.description = description
        self.recommendation = recommendation
        self.affected_versions = affected_versions
        self.fixed_versions = fixed_versions
        self.reachability_status = reachability_status
        self.reachability_confidence = reachability_confidence
        self.license_info = license_info
        self.evidence_ids = evidence_ids
        self.dependency_paths = dependency_paths
        self.raw_payload = raw_payload


class NormalizedDependency:
    """Canonical dependency ready for graph construction."""

    __slots__ = (
        "dependency_id", "name", "version", "purl",
        "ecosystem", "scope", "direct",
        "license_info", "depends_on", "raw_payload",
    )

    def __init__(
        self,
        *,
        dependency_id: str,
        name: str,
        version: str,
        purl: str,
        ecosystem: str,
        scope: str,
        direct: bool | None,
        license_info: str,
        depends_on: list[str],
        raw_payload: dict[str, Any],
    ):
        self.dependency_id = dependency_id
        self.name = name
        self.version = version
        self.purl = purl
        self.ecosystem = ecosystem
        self.scope = scope
        self.direct = direct
        self.license_info = license_info
        self.depends_on = depends_on
        self.raw_payload = raw_payload


# ── Normalization engine ─────────────────────────────────────────────────

class OWASPNormalizer:
    """Converts raw OWASP parse results into normalized ChainGuard structures."""

    def normalize(
        self,
        parse_result: OWASPParseResult,
        *,
        scan_id: str,
        project_id: str,
    ) -> tuple[list[NormalizedFinding], list[NormalizedDependency]]:
        """Normalize all parsed OWASP data.

        Returns:
            Tuple of (findings, dependencies).
        """
        # Build reachability index by PURL/package for merging
        reach_by_purl: dict[str, RawReachabilitySlice] = {}
        reach_by_name: dict[str, RawReachabilitySlice] = {}
        for rslice in parse_result.reachability_slices:
            if rslice.purl:
                reach_by_purl[rslice.purl] = rslice
            if rslice.package_name:
                key = f"{rslice.package_name}@{rslice.package_version}" if rslice.package_version else rslice.package_name
                reach_by_name[key] = rslice

        findings = self._normalize_vulnerabilities(
            parse_result.vulnerabilities,
            scan_id=scan_id,
            project_id=project_id,
            reach_by_purl=reach_by_purl,
            reach_by_name=reach_by_name,
        )

        dependencies = self._normalize_dependencies(
            parse_result.dependencies,
        )

        logger.info(
            "owasp_data_normalized",
            scan_id=scan_id,
            project_id=project_id,
            findings=len(findings),
            dependencies=len(dependencies),
        )

        return findings, dependencies

    def _normalize_vulnerabilities(
        self,
        raw_vulns: list[RawVulnerability],
        *,
        scan_id: str,
        project_id: str,
        reach_by_purl: dict[str, RawReachabilitySlice],
        reach_by_name: dict[str, RawReachabilitySlice],
    ) -> list[NormalizedFinding]:
        """Convert raw vulnerabilities to normalized findings."""
        findings: list[NormalizedFinding] = []

        for vuln in raw_vulns:
            # Generate stable finding ID from vuln + package identity
            finding_id = self._generate_finding_id(
                vuln.vulnerability_id, vuln.purl or vuln.package_name, vuln.package_version,
            )

            # Merge reachability
            reach_status = vuln.reachability_status.value
            reach_confidence = 0.0

            # Try PURL match first, then name match
            rslice = reach_by_purl.get(vuln.purl) if vuln.purl else None
            if rslice is None:
                name_key = f"{vuln.package_name}@{vuln.package_version}" if vuln.package_version else vuln.package_name
                rslice = reach_by_name.get(name_key)

            if rslice is not None:
                reach_status = rslice.reachability_status.value
                reach_confidence = rslice.confidence

            # Infer ecosystem from PURL if possible
            ecosystem = self._extract_ecosystem(vuln.purl)

            # Normalize severity
            severity = self._normalize_severity(vuln.severity)

            findings.append(NormalizedFinding(
                finding_id=finding_id,
                scan_id=scan_id,
                project_id=project_id,
                package_name=vuln.package_name,
                package_version=vuln.package_version,
                ecosystem=ecosystem,
                purl=vuln.purl,
                vulnerability_id=vuln.vulnerability_id,
                severity=severity,
                cvss_score=vuln.cvss_score,
                cvss_vector=vuln.cvss_vector,
                source=vuln.source,
                description=vuln.description,
                recommendation=vuln.recommendation,
                affected_versions=vuln.affected_versions,
                fixed_versions=vuln.fixed_versions,
                reachability_status=reach_status,
                reachability_confidence=reach_confidence,
                license_info=vuln.license_info,
                evidence_ids=[],
                dependency_paths=[],
                raw_payload=vuln.raw_payload,
            ))

        return findings

    def _normalize_dependencies(
        self,
        raw_deps: list[RawDependency],
    ) -> list[NormalizedDependency]:
        """Convert raw dependencies to normalized dependencies."""
        dependencies: list[NormalizedDependency] = []

        for dep in raw_deps:
            dep_id = self._generate_dependency_id(dep.purl or dep.name, dep.version)
            ecosystem = dep.ecosystem or self._extract_ecosystem(dep.purl)

            dependencies.append(NormalizedDependency(
                dependency_id=dep_id,
                name=dep.name,
                version=dep.version,
                purl=dep.purl,
                ecosystem=ecosystem,
                scope=dep.scope,
                direct=dep.direct,
                license_info=dep.license_info,
                depends_on=dep.depends_on,
                raw_payload=dep.raw_payload,
            ))

        return dependencies

    # ── Helpers ──────────────────────────────────────────────────────────

    @staticmethod
    def _generate_finding_id(vuln_id: str, package_key: str, version: str) -> str:
        """Generate a stable, deterministic finding ID."""
        raw = f"{vuln_id}:{package_key}:{version}"
        hash_hex = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return f"F-{hash_hex}"

    @staticmethod
    def _generate_dependency_id(package_key: str, version: str) -> str:
        """Generate a stable dependency ID."""
        raw = f"{package_key}:{version}"
        hash_hex = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return f"D-{hash_hex}"

    @staticmethod
    def _extract_ecosystem(purl: str) -> str:
        """Extract ecosystem from PURL (e.g. 'pkg:pypi/foo@1.0' → 'pypi')."""
        if not purl:
            return ""
        # PURL format: pkg:<type>/<namespace>/<name>@<version>?...
        if purl.startswith("pkg:"):
            remainder = purl[4:]
            slash_idx = remainder.find("/")
            if slash_idx > 0:
                return remainder[:slash_idx]
        return ""

    @staticmethod
    def _normalize_severity(raw: str) -> str:
        """Normalize severity string to standard values."""
        mapping = {
            "CRITICAL": "CRITICAL",
            "HIGH": "HIGH",
            "MEDIUM": "MEDIUM",
            "MODERATE": "MEDIUM",
            "LOW": "LOW",
            "INFO": "INFO",
            "INFORMATIONAL": "INFO",
            "NONE": "NONE",
        }
        return mapping.get(raw.upper(), "UNKNOWN")
