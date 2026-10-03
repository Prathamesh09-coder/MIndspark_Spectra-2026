from datetime import datetime, timezone

import pytest

from app.schemas.security_diff import (
    AttackPathDiff,
    DependencyDiff,
    LicenseDiff,
    Regression,
    RiskDiff,
    SecurityStateDiff,
    VerificationChecks,
    VulnerabilityDiff,
)
from app.schemas.security_state import (
    AttackPathsState,
    DependenciesState,
    EvidenceState,
    LicensesState,
    ReachabilityState,
    RiskState,
    SecurityState,
    VulnerabilitiesState,
    VulnerabilityFinding,
)
from app.schemas.verification import ExecutionResult, OWASPRescanResult
from app.services.verification_engine import VerificationEngine


@pytest.fixture
def inputs():
    before_finding = _finding("CVE-1", "OPEN")
    before = _state("before", [before_finding])
    after = _state("after", [])
    diff = _diff(resolved=[before_finding.model_dump()])
    return {
        "verification_id": "verify-1",
        "project_id": "project-1",
        "fix_id": "fix-1",
        "patch_applied": True,
        "build": ExecutionResult(status="PASS", exit_code=0),
        "tests": ExecutionResult(status="PASS", exit_code=0),
        "owasp_rescan": OWASPRescanResult(status="PASS"),
        "before_state": before,
        "after_state": after,
        "diff": diff,
        "diff_id": "diff-1",
        "target_vulnerability_id": "CVE-1",
        "regressions": [],
        "started_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }


def test_complete_successful_verification(inputs):
    result = VerificationEngine().evaluate(**inputs)

    assert result.status == "VERIFIED_FIXED"
    assert result.conditions.patch_applied
    assert result.conditions.build_passed
    assert result.conditions.tests_passed
    assert result.conditions.owasp_rescan_passed
    assert result.conditions.vulnerability_resolved
    assert result.conditions.no_unacceptable_regression
    assert result.before_state_id == "before"
    assert result.after_state_id == "after"


@pytest.mark.parametrize(
    ("field", "failed_result", "condition"),
    [
        ("build", ExecutionResult(status="FAIL", exit_code=1), "build_passed"),
        ("tests", ExecutionResult(status="FAIL", exit_code=1), "tests_passed"),
    ],
)
def test_build_or_test_failure_fails_verification(inputs, field, failed_result, condition):
    inputs[field] = failed_result

    result = VerificationEngine().evaluate(**inputs)

    assert result.status == "VERIFICATION_FAILED"
    assert getattr(result.conditions, condition) is False


def test_owasp_failure_fails_verification(inputs):
    inputs["owasp_rescan"] = OWASPRescanResult(status="ERROR")

    result = VerificationEngine().evaluate(**inputs)

    assert result.status == "VERIFICATION_FAILED"
    assert result.conditions.owasp_rescan_passed is False


def test_target_vulnerability_not_resolved_is_not_verified(inputs):
    inputs["diff"] = _diff()

    result = VerificationEngine().evaluate(**inputs)

    assert result.status == "FIX_APPLIED_NOT_VERIFIED"
    assert result.conditions.vulnerability_resolved is False


def test_detected_regression_prevents_verification(inputs):
    inputs["regressions"] = [
        Regression(type="NEW_HIGH_VULNERABILITY", description="New finding")
    ]

    result = VerificationEngine().evaluate(**inputs)

    assert result.status == "REGRESSION_DETECTED"
    assert result.conditions.no_unacceptable_regression is False


def _finding(vulnerability_id, status):
    return VulnerabilityFinding(
        vulnerability_id=vulnerability_id,
        package_id="pkg-1",
        package="example",
        version="1.0",
        severity="HIGH",
        status=status,
    )


def _state(state_id, findings):
    return SecurityState(
        state_id=state_id,
        scan_id=state_id,
        project_id="project-1",
        timestamp="2026-01-01T00:00:00Z",
        dependencies=DependenciesState(),
        vulnerabilities=VulnerabilitiesState(findings=findings),
        reachability=ReachabilityState(),
        attack_paths=AttackPathsState(),
        licenses=LicensesState(),
        risk=RiskState(),
        evidence=EvidenceState(source_scan_id=state_id),
    )


def _diff(resolved=None):
    return SecurityStateDiff(
        before_state_id="before",
        after_state_id="after",
        dependencies=DependencyDiff(),
        vulnerabilities=VulnerabilityDiff(resolved=resolved or []),
        reachability={},
        attack_paths=AttackPathDiff(),
        licenses=LicenseDiff(),
        risk=RiskDiff(),
        verification=VerificationChecks(build="PASS", tests="PASS", owasp_rescan="PASS"),
    )
