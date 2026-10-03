"""OWASP dep-scan output parser.

Consumes OWASP-generated JSON artifacts and extracts:
  - vulnerabilities / findings
  - dependencies / components (from BOM/SBOM)
  - reachability slices
  - license information

Design decisions:
  - Never silently converts missing data to SAFE / NOT_REACHABLE / LOW_RISK.
  - Missing fields → UNKNOWN / UNAVAILABLE / PARTIAL.
  - Preserves original OWASP payload for provenance / debugging.
  - Adapter-specific parsers isolate format assumptions.
  - Extensible to handle report version changes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

from app.core.logging import get_logger

logger = get_logger("ingestion.owasp_parser")


# ── Enums for missing-data semantics ─────────────────────────────────────

class ReachabilityStatus(str, Enum):
    """Reachability as reported or inferred. UNKNOWN is first-class."""
    REACHABLE = "REACHABLE"
    NOT_REACHABLE = "NOT_REACHABLE"
    UNKNOWN = "UNKNOWN"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"


class DataAvailability(str, Enum):
    """Whether a piece of data was available in the OWASP report."""
    AVAILABLE = "AVAILABLE"
    PARTIAL = "PARTIAL"
    UNAVAILABLE = "UNAVAILABLE"
    UNKNOWN = "UNKNOWN"


# ── Raw parsed structures ────────────────────────────────────────────────

@dataclass
class RawVulnerability:
    """Single vulnerability entry as parsed from OWASP output."""
    vulnerability_id: str
    package_name: str = ""
    package_version: str = ""
    purl: str = ""
    severity: str = "UNKNOWN"
    cvss_score: float | None = None
    cvss_vector: str = ""
    source: str = ""
    description: str = ""
    recommendation: str = ""
    affected_versions: list[str] = field(default_factory=list)
    fixed_versions: list[str] = field(default_factory=list)
    reachability_status: ReachabilityStatus = ReachabilityStatus.UNKNOWN
    reachability_evidence: list[dict[str, Any]] = field(default_factory=list)
    license_info: str = ""
    raw_payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class RawDependency:
    """Single dependency / component from OWASP BOM output."""
    name: str
    version: str = ""
    purl: str = ""
    ecosystem: str = ""
    scope: str = ""
    direct: bool | None = None
    license_info: str = ""
    hashes: dict[str, str] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    raw_payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class RawReachabilitySlice:
    """Reachability information from OWASP reachability analysis."""
    package_name: str
    package_version: str = ""
    purl: str = ""
    reachable_flows: list[dict[str, Any]] = field(default_factory=list)
    reachability_status: ReachabilityStatus = ReachabilityStatus.UNKNOWN
    confidence: float = 0.0
    raw_payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class OWASPParseResult:
    """Aggregated result of parsing all OWASP reports for a scan."""
    vulnerabilities: list[RawVulnerability] = field(default_factory=list)
    dependencies: list[RawDependency] = field(default_factory=list)
    reachability_slices: list[RawReachabilitySlice] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    parse_warnings: list[str] = field(default_factory=list)
    data_availability: dict[str, DataAvailability] = field(default_factory=dict)


# ── Protocol for adapter extensibility ───────────────────────────────────

class OWASPAdapter(Protocol):
    """Protocol defining the OWASP adapter interface.

    Concrete adapters implement this to handle different report formats
    or versions while keeping the rest of ChainGuard unchanged.
    """

    def parse_reports(self, report_data: dict[str, Any]) -> OWASPParseResult:
        """Parse all OWASP report artifacts into a unified result."""
        ...

    def parse_vulnerabilities(self, data: Any) -> list[RawVulnerability]:
        """Extract vulnerability entries from OWASP output."""
        ...

    def parse_dependencies(self, data: Any) -> list[RawDependency]:
        """Extract dependency/component entries from OWASP BOM."""
        ...

    def parse_reachability(self, data: Any) -> list[RawReachabilitySlice]:
        """Extract reachability information if available."""
        ...


# ── Default adapter implementation ───────────────────────────────────────

class DefaultOWASPAdapter:
    """Default adapter for OWASP dep-scan JSON output.

    Handles the standard dep-scan report structure while gracefully
    degrading for partial or missing data.
    """

    def parse_reports(self, report_data: dict[str, Any]) -> OWASPParseResult:
        """Parse a combined OWASP report payload.

        Expected top-level keys (all optional — missing → UNAVAILABLE):
            - "vulnerabilities" or "results": vulnerability findings
            - "bom" or "components": dependency BOM
            - "reachability" or "reachables" or "slices": reachability data
            - "metadata": scan metadata
        """
        result = OWASPParseResult()
        result.metadata = report_data.get("metadata", {})

        # ── Vulnerabilities ──────────────────────────────────────────
        vuln_data = (
            report_data.get("vulnerabilities")
            or report_data.get("results")
            or []
        )
        if vuln_data:
            result.vulnerabilities = self.parse_vulnerabilities(vuln_data)
            result.data_availability["vulnerabilities"] = DataAvailability.AVAILABLE
        else:
            result.data_availability["vulnerabilities"] = DataAvailability.UNAVAILABLE
            result.parse_warnings.append("No vulnerability data found in OWASP report.")

        # ── Dependencies ─────────────────────────────────────────────
        dep_data = (
            report_data.get("bom", {}).get("components")
            or report_data.get("components")
            or report_data.get("dependencies")
            or []
        )
        if dep_data:
            result.dependencies = self.parse_dependencies(dep_data)
            result.data_availability["dependencies"] = DataAvailability.AVAILABLE
        else:
            result.data_availability["dependencies"] = DataAvailability.UNAVAILABLE
            result.parse_warnings.append("No dependency/BOM data found in OWASP report.")

        # ── Dependency edges (BOM dependencies array) ─────────────
        dep_edges = report_data.get("bom", {}).get("dependencies", [])
        if dep_edges:
            self._attach_dependency_edges(result.dependencies, dep_edges)

        # ── Reachability ─────────────────────────────────────────────
        reach_data = (
            report_data.get("reachability")
            or report_data.get("reachables")
            or report_data.get("slices")
            or []
        )
        if reach_data:
            result.reachability_slices = self.parse_reachability(reach_data)
            result.data_availability["reachability"] = DataAvailability.AVAILABLE
        else:
            result.data_availability["reachability"] = DataAvailability.UNAVAILABLE
            result.parse_warnings.append("No reachability data found in OWASP report.")

        logger.info(
            "owasp_report_parsed",
            vulnerabilities=len(result.vulnerabilities),
            dependencies=len(result.dependencies),
            reachability_slices=len(result.reachability_slices),
            warnings=len(result.parse_warnings),
        )

        return result

    def parse_vulnerabilities(self, data: Any) -> list[RawVulnerability]:
        """Parse vulnerability entries from OWASP output."""
        vulns: list[RawVulnerability] = []

        if not isinstance(data, list):
            logger.warning("unexpected_vulnerability_format", data_type=type(data).__name__)
            return vulns

        for entry in data:
            if not isinstance(entry, dict):
                continue
            try:
                vuln = self._parse_single_vulnerability(entry)
                vulns.append(vuln)
            except Exception as exc:
                logger.warning(
                    "vulnerability_parse_error",
                    error=str(exc),
                    entry_keys=list(entry.keys()) if isinstance(entry, dict) else "N/A",
                )
        return vulns

    def parse_dependencies(self, data: Any) -> list[RawDependency]:
        """Parse dependency/component entries from OWASP BOM."""
        deps: list[RawDependency] = []

        if not isinstance(data, list):
            logger.warning("unexpected_dependency_format", data_type=type(data).__name__)
            return deps

        for entry in data:
            if not isinstance(entry, dict):
                continue
            try:
                dep = self._parse_single_dependency(entry)
                deps.append(dep)
            except Exception as exc:
                logger.warning(
                    "dependency_parse_error",
                    error=str(exc),
                )
        return deps

    def parse_reachability(self, data: Any) -> list[RawReachabilitySlice]:
        """Parse reachability information if available."""
        slices: list[RawReachabilitySlice] = []

        if not isinstance(data, list):
            logger.warning("unexpected_reachability_format", data_type=type(data).__name__)
            return slices

        for entry in data:
            if not isinstance(entry, dict):
                continue
            try:
                rslice = self._parse_single_reachability(entry)
                slices.append(rslice)
            except Exception as exc:
                logger.warning(
                    "reachability_parse_error",
                    error=str(exc),
                )
        return slices

    # ── Private helpers ──────────────────────────────────────────────────

    def _parse_single_vulnerability(self, entry: dict[str, Any]) -> RawVulnerability:
        """Extract fields from one vulnerability entry, tolerating missing data."""
        vuln_id = (
            entry.get("id")
            or entry.get("vulnerability_id")
            or entry.get("cve")
            or entry.get("bom-ref")
            or "UNKNOWN"
        )

        # Package info — may be nested under "source" or "affects"
        pkg_name = entry.get("package", "") or ""
        pkg_version = entry.get("version", "") or ""
        purl = entry.get("purl", "") or ""

        # Try nested structures
        source_obj = entry.get("source", {})
        if isinstance(source_obj, dict):
            if not pkg_name:
                pkg_name = source_obj.get("name", "") or source_obj.get("package", "")
            if not purl:
                purl = source_obj.get("purl", "")

        affects = entry.get("affects", [])
        if isinstance(affects, list) and affects:
            first = affects[0] if isinstance(affects[0], dict) else {}
            if not purl:
                purl = first.get("ref", "") or first.get("purl", "")

        # Severity
        severity = entry.get("severity", "UNKNOWN") or "UNKNOWN"
        if isinstance(severity, dict):
            severity = severity.get("rating", "UNKNOWN") or "UNKNOWN"
        severity = severity.upper()

        # CVSS
        cvss_score: float | None = None
        cvss_vector = ""
        ratings = entry.get("ratings", [])
        if isinstance(ratings, list):
            for r in ratings:
                if isinstance(r, dict):
                    if r.get("score") is not None:
                        try:
                            cvss_score = float(r["score"])
                        except (ValueError, TypeError):
                            pass
                    if r.get("vector"):
                        cvss_vector = r["vector"]
                    break
        if cvss_score is None and entry.get("cvss_score") is not None:
            try:
                cvss_score = float(entry["cvss_score"])
            except (ValueError, TypeError):
                pass

        # Affected / fixed versions
        affected_versions = entry.get("affected_versions", []) or []
        fixed_versions = entry.get("fixed_versions", []) or []
        if not isinstance(affected_versions, list):
            affected_versions = [str(affected_versions)]
        if not isinstance(fixed_versions, list):
            fixed_versions = [str(fixed_versions)]

        # Recommendation
        recommendation = entry.get("recommendation", "") or entry.get("fix", "") or ""

        return RawVulnerability(
            vulnerability_id=vuln_id,
            package_name=pkg_name,
            package_version=pkg_version,
            purl=purl,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            source=entry.get("source_name", "") or entry.get("source_url", ""),
            description=entry.get("description", "") or entry.get("detail", ""),
            recommendation=recommendation,
            affected_versions=affected_versions,
            fixed_versions=fixed_versions,
            reachability_status=ReachabilityStatus.UNKNOWN,
            license_info=entry.get("license", "") or "",
            raw_payload=entry,
        )

    def _parse_single_dependency(self, entry: dict[str, Any]) -> RawDependency:
        """Extract fields from one dependency/component entry."""
        name = entry.get("name", "") or entry.get("group", "")
        version = entry.get("version", "") or ""
        purl = entry.get("purl", "") or entry.get("bom-ref", "")
        ecosystem = entry.get("type", "") or entry.get("ecosystem", "")
        scope = entry.get("scope", "") or ""

        # License
        licenses = entry.get("licenses", [])
        license_str = ""
        if isinstance(licenses, list) and licenses:
            first_lic = licenses[0]
            if isinstance(first_lic, dict):
                lic_obj = first_lic.get("license", first_lic)
                license_str = lic_obj.get("id", "") or lic_obj.get("name", "")
            elif isinstance(first_lic, str):
                license_str = first_lic

        # Hashes
        hashes: dict[str, str] = {}
        for h in entry.get("hashes", []):
            if isinstance(h, dict):
                hashes[h.get("alg", "unknown")] = h.get("content", "")

        return RawDependency(
            name=name,
            version=version,
            purl=purl,
            ecosystem=ecosystem,
            scope=scope,
            direct=entry.get("direct"),
            license_info=license_str,
            hashes=hashes,
            depends_on=[],  # populated later from BOM dependency edges
            raw_payload=entry,
        )

    def _parse_single_reachability(self, entry: dict[str, Any]) -> RawReachabilitySlice:
        """Extract reachability slice from OWASP data."""
        pkg = entry.get("package", "") or entry.get("name", "")
        version = entry.get("version", "") or ""
        purl = entry.get("purl", "") or ""

        flows = entry.get("flows", []) or entry.get("reachable_flows", []) or []

        # Status
        status_str = entry.get("status", "UNKNOWN") or "UNKNOWN"
        try:
            status = ReachabilityStatus(status_str.upper())
        except ValueError:
            status = ReachabilityStatus.UNKNOWN

        confidence = 0.0
        try:
            confidence = float(entry.get("confidence", 0.0))
        except (ValueError, TypeError):
            pass

        return RawReachabilitySlice(
            package_name=pkg,
            package_version=version,
            purl=purl,
            reachable_flows=flows if isinstance(flows, list) else [],
            reachability_status=status,
            confidence=confidence,
            raw_payload=entry,
        )

    def _attach_dependency_edges(
        self,
        dependencies: list[RawDependency],
        edges: list[dict[str, Any]],
    ) -> None:
        """Attach dependency-of relationships from BOM dependencies array."""
        purl_to_dep: dict[str, RawDependency] = {}
        for dep in dependencies:
            if dep.purl:
                purl_to_dep[dep.purl] = dep

        for edge_entry in edges:
            if not isinstance(edge_entry, dict):
                continue
            ref = edge_entry.get("ref", "")
            depends_on = edge_entry.get("dependsOn", [])
            if ref in purl_to_dep and isinstance(depends_on, list):
                purl_to_dep[ref].depends_on = depends_on


# ── File-based convenience ───────────────────────────────────────────────

def parse_owasp_file(filepath: str | Path) -> OWASPParseResult:
    """Parse an OWASP report from a JSON file on disk."""
    path = Path(filepath)
    if not path.exists():
        raise FileNotFoundError(f"OWASP report not found: {path}")

    with open(path) as f:
        data = json.load(f)

    adapter = DefaultOWASPAdapter()
    return adapter.parse_reports(data)
