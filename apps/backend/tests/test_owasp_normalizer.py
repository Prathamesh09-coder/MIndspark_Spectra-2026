import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.services.owasp_normalizer import OwaspNormalizer


FIXTURES = Path(__file__).parents[1] / "app" / "fixtures"


@pytest.mark.parametrize("fixture_name,expected_count", [("before.json", 1), ("after.json", 0)])
def test_normalizes_existing_scan_fixtures(fixture_name, expected_count):
    raw_result = json.loads((FIXTURES / "scans" / fixture_name).read_text(encoding="utf-8"))
    timestamp = datetime(2026, 1, 1, tzinfo=timezone.utc)

    state = OwaspNormalizer.normalize(
        raw_result,
        project_id="project-1",
        scan_id=fixture_name,
        state_id="state-1",
        timestamp=timestamp,
    )

    assert state.project_id == "project-1"
    assert state.scan_id == fixture_name
    assert state.timestamp == timestamp
    assert state.vulnerabilities.total == expected_count
    if expected_count:
        finding = state.vulnerabilities.findings[0]
        assert finding.vulnerability_id == "GHSA-XXXX"
        assert finding.package == "lodash"
        assert finding.version == "4.17.15"
        assert finding.severity == "HIGH"
        assert finding.status == "OPEN"
        assert finding.package_id == "pkg:npm/lodash@4.17.15"


def test_normalizes_status_and_affected_fixed_version_data():
    state = OwaspNormalizer.normalize(
        {
            "vulnerabilities": [
                {
                    "cve": "CVE-2025-1234",
                    "package_name": "demo",
                    "installed_version": "1.0",
                    "severity": "critical",
                    "status": "fixed",
                    "affected_versions": ["< 1.2"],
                    "fixed_version": "1.2",
                }
            ]
        },
        project_id="project-1",
        scan_id="scan-1",
        state_id="state-1",
    )

    finding = state.vulnerabilities.findings[0]
    assert finding.status == "RESOLVED"
    assert finding.affected_versions == ["< 1.2"]
    assert finding.fixed_versions == ["1.2"]


def test_marks_incomplete_vulnerability_data_partial():
    state = OwaspNormalizer.normalize(
        {"vulnerabilities": [{"id": "CVE-unknown"}]},
        project_id="project-1",
        scan_id="scan-1",
    )

    assert state.status == "PARTIAL"
    assert state.vulnerabilities.findings == []
