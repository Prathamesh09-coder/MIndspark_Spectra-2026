import json
from pathlib import Path

from app.schemas.security_state import (
    AttackPathsState,
    AttackPath,
    DependenciesState,
    EvidenceState,
    LicenseFinding,
    LicensesState,
    ReachabilityState,
    RiskState,
    SecurityState,
    VulnerabilitiesState,
    VulnerabilityFinding,
)
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.security_diff import BeforeAfterDiffService


FIXTURES = Path(__file__).parents[1] / "app" / "fixtures" / "scans"


def _state(
    packages,
    state_id,
    findings=None,
    paths=None,
    license_findings=None,
    risk_score=None,
):
    return SecurityState(
        state_id=state_id,
        scan_id=state_id,
        project_id="project-1",
        timestamp="2026-01-01T00:00:00Z",
        dependencies=DependenciesState(packages=packages),
        vulnerabilities=VulnerabilitiesState(findings=findings or []),
        reachability=ReachabilityState(),
        attack_paths=AttackPathsState(paths=paths or []),
        licenses=LicensesState(findings=license_findings or []),
        risk=RiskState(overall=risk_score),
        evidence=EvidenceState(source_scan_id=state_id),
    )


def test_detects_added_and_removed_dependencies():
    before = OwaspNormalizer.normalize(
        json.loads((FIXTURES / "before.json").read_text()),
        project_id="project-1",
        scan_id="before",
        state_id="before",
    )
    after = _state(
        [
            {
                "package_id": "pkg:npm/new-package@1.0.0",
                "name": "new-package",
                "version": "1.0.0",
                "purl": "pkg:npm/new-package@1.0.0",
                "relationship": "DIRECT",
            }
        ],
        "after",
    )

    diff = BeforeAfterDiffService().compare_dependencies(before, after)

    assert [item["name"] for item in diff.added] == ["new-package"]
    assert [item["name"] for item in diff.removed] == ["lodash"]


def test_detects_version_change_using_purl_identity():
    before = OwaspNormalizer.normalize(
        json.loads((FIXTURES / "before.json").read_text()),
        project_id="project-1",
        scan_id="before",
        state_id="before",
    )
    after = OwaspNormalizer.normalize(
        json.loads((FIXTURES / "after.json").read_text()),
        project_id="project-1",
        scan_id="after",
        state_id="after",
    )

    diff = BeforeAfterDiffService().compare_dependencies(before, after)

    assert diff.added == []
    assert diff.removed == []
    assert len(diff.version_changes) == 1
    assert diff.version_changes[0].package == "lodash"
    assert diff.version_changes[0].before == "4.17.15"
    assert diff.version_changes[0].after == "4.17.21"


def test_uses_stable_package_id_when_purl_is_absent():
    before = _state(
        [{"package_id": "dependency-42", "name": "demo", "version": "1.0", "relationship": "DIRECT"}],
        "before",
    )
    after = _state(
        [{"package_id": "dependency-42", "name": "demo", "version": "2.0", "relationship": "DIRECT"}],
        "after",
    )

    diff = BeforeAfterDiffService().compare_dependencies(before, after)

    assert len(diff.version_changes) == 1
    assert diff.version_changes[0].before == "1.0"
    assert diff.version_changes[0].after == "2.0"


def test_compares_resolved_new_and_unchanged_vulnerabilities():
    before = _state(
        [],
        "before",
        [
            _finding("CVE-RESOLVED", "pkg:npm/a", "OPEN"),
            _finding("CVE-UNCHANGED", "pkg:npm/b", "OPEN"),
        ],
    )
    after = _state(
        [],
        "after",
        [
            _finding("CVE-UNCHANGED", "pkg:npm/b", "OPEN"),
            _finding("CVE-NEW", "pkg:npm/c", "OPEN"),
        ],
    )

    diff = BeforeAfterDiffService().compare_vulnerabilities(before, after)

    assert [(finding["vulnerability_id"], finding["package_id"]) for finding in diff.resolved] == [
        ("CVE-RESOLVED", "pkg:npm/a")
    ]
    assert [(finding["vulnerability_id"], finding["package_id"]) for finding in diff.new] == [
        ("CVE-NEW", "pkg:npm/c")
    ]
    assert [(finding["vulnerability_id"], finding["package_id"]) for finding in diff.unchanged] == [
        ("CVE-UNCHANGED", "pkg:npm/b")
    ]


def test_explicit_resolved_status_is_classified_as_resolved():
    before = _state([], "before", [_finding("CVE-A", "pkg:npm/a", "OPEN")])
    after = _state([], "after", [_finding("CVE-A", "pkg:npm/a", "RESOLVED")])

    diff = BeforeAfterDiffService().compare_vulnerabilities(before, after)

    assert len(diff.resolved) == 1
    assert diff.resolved[0]["status"] == "RESOLVED"
    assert diff.unchanged == []


def _finding(vulnerability_id, package_id, status):
    return VulnerabilityFinding(
        vulnerability_id=vulnerability_id,
        package_id=package_id,
        package=package_id,
        version="1.0",
        severity="HIGH",
        status=status,
    )


def test_compares_added_and_removed_attack_paths():
    before = _state(
        [],
        "before",
        paths=[_path("removed"), _path("unchanged")],
    )
    after = _state(
        [],
        "after",
        paths=[_path("added"), _path("unchanged")],
    )

    diff = BeforeAfterDiffService().compare_attack_paths(before, after)

    assert [path["path_id"] for path in diff.added] == ["added"]
    assert [path["path_id"] for path in diff.removed] == ["removed"]


def test_compares_license_issues_and_license_changes():
    before = _state(
        [],
        "before",
        license_findings=[
            LicenseFinding(package_id="new-issue", license="MIT", status="COMPLIANT"),
            LicenseFinding(package_id="resolved", license="GPL-3.0", status="NON_COMPLIANT"),
            LicenseFinding(package_id="changed", license="MIT", status="COMPLIANT"),
        ],
    )
    after = _state(
        [],
        "after",
        license_findings=[
            LicenseFinding(package_id="new-issue", license="GPL-3.0", status="NON_COMPLIANT"),
            LicenseFinding(package_id="changed", license="Apache-2.0", status="COMPLIANT"),
        ],
    )

    diff = BeforeAfterDiffService().compare_licenses(before, after)

    assert [finding["package_id"] for finding in diff.new_issues] == ["new-issue"]
    assert [finding["package_id"] for finding in diff.resolved_issues] == ["resolved"]
    assert {finding["package_id"] for finding in diff.changed} == {"changed"}


def test_compares_risk_scores_and_delta():
    before = _state([], "before", risk_score=70)
    after = _state([], "after", risk_score=45)

    diff = BeforeAfterDiffService().compare_risk(before, after)

    assert diff.before == 70
    assert diff.after == 45
    assert diff.delta == -25
    assert diff.changed is True


def _path(path_id):
    return AttackPath(path_id=path_id, nodes=["app", path_id], status="OPEN")
