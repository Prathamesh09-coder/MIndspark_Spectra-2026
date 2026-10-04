import pytest

from app.schemas.security_diff import (
    AttackPathDiff,
    DependencyDiff,
    LicenseDiff,
    RiskDiff,
    SecurityStateDiff,
    VerificationChecks,
    VulnerabilityDiff,
)
from app.services.regression import RegressionRules, RegressionService


def _diff(
    *,
    new_vulnerabilities=None,
    attack_paths=None,
    license_issues=None,
    build="PASS",
    tests="PASS",
    owasp="PASS",
):
    return SecurityStateDiff(
        before_state_id="before",
        after_state_id="after",
        dependencies=DependencyDiff(),
        vulnerabilities=VulnerabilityDiff(new=new_vulnerabilities or []),
        reachability={},
        attack_paths=AttackPathDiff(added=attack_paths or []),
        licenses=LicenseDiff(new_issues=license_issues or []),
        risk=RiskDiff(),
        verification=VerificationChecks(build=build, tests=tests, owasp_rescan=owasp),
    )


@pytest.mark.parametrize(
    ("severity", "expected_type"),
    [
        ("CRITICAL", "NEW_CRITICAL_VULNERABILITY"),
        ("HIGH", "NEW_HIGH_VULNERABILITY"),
    ],
)
def test_detects_new_high_or_critical_vulnerability(severity, expected_type):
    diff = _diff(
        new_vulnerabilities=[
            {"vulnerability_id": "CVE-1", "package_id": "pkg-1", "severity": severity}
        ]
    )

    reasons = RegressionService().detect(diff)

    assert [reason.type for reason in reasons] == [expected_type]
    assert reasons[0].package_id == "pkg-1"


def test_detects_new_attack_path():
    reasons = RegressionService().detect(_diff(attack_paths=[{"path_id": "path-1"}]))

    assert [reason.type for reason in reasons] == ["NEW_ATTACK_PATH"]


def test_detects_new_license_conflict():
    reasons = RegressionService().detect(
        _diff(license_issues=[{"package_id": "pkg-1"}])
    )

    assert [reason.type for reason in reasons] == ["NEW_LICENSE_CONFLICT"]
    assert reasons[0].package_id == "pkg-1"


@pytest.mark.parametrize(
    ("check", "expected_type"),
    [
        ("build", "BUILD_FAILURE"),
        ("tests", "TEST_FAILURE"),
        ("owasp", "OWASP_VERIFICATION_FAILURE"),
    ],
)
def test_reports_verification_check_failures(check, expected_type):
    statuses = {"build": "PASS", "tests": "PASS", "owasp": "PASS"}
    statuses[check] = "FAIL"

    reasons = RegressionService().detect(
        _diff(build=statuses["build"], tests=statuses["tests"], owasp=statuses["owasp"])
    )

    assert [reason.type for reason in reasons] == [expected_type]


def test_regression_rules_can_be_disabled_independently():
    rules = RegressionRules(high_vulnerability=False)
    diff = _diff(
        new_vulnerabilities=[
            {"vulnerability_id": "CVE-1", "package_id": "pkg-1", "severity": "HIGH"}
        ]
    )

    assert RegressionService(rules).detect(diff) == []
