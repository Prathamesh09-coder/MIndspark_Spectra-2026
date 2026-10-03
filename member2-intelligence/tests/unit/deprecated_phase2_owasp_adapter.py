"""Phase 2 tests — OWASP Adapter and Normalization.

Tests verify:
1. Parsing full OWASP report (vulnerabilities, BOM, reachability, metadata).
2. Handling partial reports without crashing.
3. Missing reachability/license defaults to UNKNOWN/UNAVAILABLE (never silently safe).
4. Normalizer converts to canonical NormalizedFinding and NormalizedDependency.
5. Ingestion validator detects empty reports and emits warnings.
6. PURL preservation and ecosystem derivation.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from app.ingestion.owasp_parser import (
    DataAvailability,
    DefaultOWASPAdapter,
    ReachabilityStatus,
    parse_owasp_file,
)
from app.ingestion.normalizer import OWASPNormalizer
from app.ingestion.validators import IngestionValidator, IngestionValidationError

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


class TestOWASPAdapter:
    """Test suite for OWASP JSON report parsing."""

    def test_parse_simple_report(self) -> None:
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        result = parse_owasp_file(report_path)

        assert result.data_availability["vulnerabilities"] == DataAvailability.AVAILABLE
        assert result.data_availability["dependencies"] == DataAvailability.AVAILABLE
        assert result.data_availability["reachability"] == DataAvailability.AVAILABLE

        # Check vulnerability
        assert len(result.vulnerabilities) == 1
        vuln = result.vulnerabilities[0]
        assert vuln.vulnerability_id == "CVE-2025-0001"
        assert vuln.package_name == "vulnerable-lib"
        assert vuln.package_version == "1.2.3"
        assert vuln.purl == "pkg:pypi/vulnerable-lib@1.2.3"
        assert vuln.severity == "CRITICAL"
        assert vuln.cvss_score == 9.8
        assert vuln.affected_versions == [">=1.0.0,<1.3.0"]
        assert vuln.fixed_versions == ["1.3.0"]

        # Check dependencies
        assert len(result.dependencies) == 3
        dep_map = {d.purl: d for d in result.dependencies}
        assert "pkg:pypi/vulnerable-lib@1.2.3" in dep_map
        vuln_dep = dep_map["pkg:pypi/vulnerable-lib@1.2.3"]
        assert vuln_dep.depends_on == ["pkg:pypi/transitive-dep@0.5.1"]
        assert vuln_dep.license_info == "MIT"

        # Check reachability slice
        assert len(result.reachability_slices) == 1
        rslice = result.reachability_slices[0]
        assert rslice.package_name == "vulnerable-lib"
        assert rslice.reachability_status == ReachabilityStatus.REACHABLE
        assert rslice.confidence == 0.85
        assert len(rslice.reachable_flows) == 1

    def test_parse_partial_report(self) -> None:
        report_path = FIXTURES_DIR / "owasp_partial_report.json"
        result = parse_owasp_file(report_path)

        assert result.data_availability["vulnerabilities"] == DataAvailability.AVAILABLE
        assert result.data_availability["dependencies"] == DataAvailability.AVAILABLE
        assert result.data_availability["reachability"] == DataAvailability.UNAVAILABLE

        assert len(result.vulnerabilities) == 2
        # Missing fields should not crash and preserve UNKNOWN
        assert result.vulnerabilities[1].package_name == ""
        assert result.vulnerabilities[1].reachability_status == ReachabilityStatus.UNKNOWN

    def test_empty_report_raises_validation_error(self) -> None:
        report_path = FIXTURES_DIR / "owasp_empty_report.json"
        result = parse_owasp_file(report_path)

        validator = IngestionValidator()
        with pytest.raises(IngestionValidationError) as exc_info:
            validator.validate(result)
        assert "neither vulnerability nor dependency data" in str(exc_info.value)


class TestOWASPNormalizer:
    """Test suite for normalizing parsed OWASP outputs into canonical models."""

    def test_normalization_merges_reachability_and_preserves_purls(self) -> None:
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        parsed = parse_owasp_file(report_path)

        normalizer = OWASPNormalizer()
        findings, deps = normalizer.normalize(
            parsed,
            scan_id="scan-xyz",
            project_id="proj-abc",
        )

        assert len(findings) == 1
        finding = findings[0]
        assert finding.scan_id == "scan-xyz"
        assert finding.project_id == "proj-abc"
        assert finding.vulnerability_id == "CVE-2025-0001"
        assert finding.purl == "pkg:pypi/vulnerable-lib@1.2.3"
        assert finding.ecosystem == "pypi"
        # Reachability merged by purl
        assert finding.reachability_status == "REACHABLE"
        assert finding.reachability_confidence == 0.85

        assert len(deps) == 3
        dep_names = {d.name for d in deps}
        assert "vulnerable-lib" in dep_names
        assert "safe-utils" in dep_names
        assert "transitive-dep" in dep_names

    def test_missing_reachability_remains_unknown(self) -> None:
        report_path = FIXTURES_DIR / "owasp_partial_report.json"
        parsed = parse_owasp_file(report_path)

        normalizer = OWASPNormalizer()
        findings, deps = normalizer.normalize(
            parsed,
            scan_id="scan-123",
            project_id="proj-456",
        )

        for finding in findings:
            # Must NEVER default to SAFE or NOT_REACHABLE
            assert finding.reachability_status == "UNKNOWN"
