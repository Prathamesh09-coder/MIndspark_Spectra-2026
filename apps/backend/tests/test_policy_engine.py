from datetime import datetime, timezone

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
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.policy import PolicyEngine, PolicyRules


def _state(*findings):
    return SecurityState(
        state_id="state-1",
        scan_id="scan-1",
        project_id="project-1",
        timestamp=datetime.now(timezone.utc),
        dependencies=DependenciesState(),
        vulnerabilities=VulnerabilitiesState(findings=list(findings)),
        reachability=ReachabilityState(),
        attack_paths=AttackPathsState(),
        licenses=LicensesState(),
        risk=RiskState(),
        evidence=EvidenceState(source_scan_id="scan-1"),
    )


def _diff(*, new=None, attack_paths=None, license_issues=None, build="PASS", tests="PASS", owasp="PASS"):
    return SecurityStateDiff(
        before_state_id="before",
        after_state_id="after",
        dependencies=DependencyDiff(),
        vulnerabilities=VulnerabilityDiff(new=new or []),
        reachability={},
        attack_paths=AttackPathDiff(added=attack_paths or []),
        licenses=LicenseDiff(new_issues=license_issues or []),
        risk=RiskDiff(),
        verification=VerificationChecks(build=build, tests=tests, owasp_rescan=owasp),
    )


def _finding(severity, *, known_exploited=False, status="OPEN"):
    return VulnerabilityFinding(
        vulnerability_id="CVE-1",
        package_id="pkg:npm/example@1.0.0",
        package="example",
        version="1.0.0",
        severity=severity,
        status=status,
        known_exploited=known_exploited,
    )


@pytest.mark.parametrize(
    ("finding", "rule", "decision"),
    [
        (_finding("CRITICAL"), "critical_vulnerability", "BLOCK"),
        (_finding("HIGH"), "high_vulnerability", "REVIEW"),
    ],
)
def test_current_vulnerability_rules(finding, rule, decision):
    result = PolicyEngine().evaluate(security_state=_state(finding))

    assert result.decision == decision
    assert rule in [reason.rule for reason in result.reasons]
    assert result.reasons[0].vulnerability_id == "CVE-1"


def test_known_exploited_vulnerability_blocks_and_normalizer_preserves_signal():
    state = OwaspNormalizer.normalize(
        {
            "dependencies": [{"name": "example", "version": "1.0.0"}],
            "vulnerabilities": [
                {
                    "id": "CVE-1",
                    "package": "example",
                    "version": "1.0.0",
                    "severity": "MEDIUM",
                    "known_exploited": True,
                }
            ],
        },
        project_id="project-1",
        scan_id="scan-1",
    )

    result = PolicyEngine().evaluate(security_state=state)

    assert result.decision == "BLOCK"
    assert [reason.rule for reason in result.reasons] == ["known_exploited_vulnerability"]


@pytest.mark.parametrize(
    ("severity", "rule", "decision", "disabled_rule"),
    [
        ("CRITICAL", "new_critical_vulnerability", "BLOCK", "critical_vulnerability"),
        ("HIGH", "new_high_vulnerability", "REVIEW", "high_vulnerability"),
    ],
)
def test_new_vulnerability_rules(severity, rule, decision, disabled_rule):
    rules = PolicyRules(**{disabled_rule: None})
    result = PolicyEngine(rules).evaluate(
        diff=_diff(new=[{"vulnerability_id": "CVE-2", "severity": severity}])
    )

    assert result.decision == decision
    assert [reason.rule for reason in result.reasons] == [rule]


def test_new_attack_path_blocks():
    result = PolicyEngine().evaluate(diff=_diff(attack_paths=[{"path_id": "path-1"}]))

    assert result.decision == "BLOCK"
    assert result.reasons[0].rule == "new_attack_path"
    assert "path-1" in result.reasons[0].message


def test_license_conflict_requires_review():
    result = PolicyEngine().evaluate(
        diff=_diff(license_issues=[{"package_id": "pkg:npm/example@1.0.0"}])
    )

    assert result.decision == "REVIEW"
    assert result.reasons[0].rule == "license_conflict"
    assert result.reasons[0].package_id == "pkg:npm/example@1.0.0"


@pytest.mark.parametrize(
    ("verification", "build", "tests", "owasp"),
    [
        ("VERIFICATION_FAILED", "PASS", "PASS", "PASS"),
        (None, "FAIL", "PASS", "PASS"),
        (None, "PASS", "FAIL", "PASS"),
        (None, "PASS", "PASS", "ERROR"),
    ],
)
def test_verification_failure_blocks(verification, build, tests, owasp):
    result = PolicyEngine().evaluate(
        diff=_diff(build=build, tests=tests, owasp=owasp),
        verification=verification,
    )

    assert result.decision == "BLOCK"
    assert [reason.rule for reason in result.reasons] == ["verification_failure"]


def test_combined_rules_escalate_review_to_block_and_rules_are_configurable():
    diff = _diff(
        attack_paths=[{"path_id": "path-1"}],
        license_issues=[{"package_id": "pkg-1"}],
    )
    result = PolicyEngine().evaluate(security_state=_state(_finding("HIGH")), diff=diff)

    assert result.decision == "BLOCK"
    assert {reason.rule for reason in result.reasons} == {
        "high_vulnerability",
        "license_conflict",
        "new_attack_path",
    }

    configured = PolicyEngine(
        PolicyRules(
            critical_vulnerability=None,
            known_exploited_vulnerability=None,
            high_vulnerability="BLOCK",
        )
    ).evaluate(security_state=_state(_finding("HIGH")))
    assert configured.decision == "BLOCK"


def test_no_matching_policy_returns_pass():
    result = PolicyEngine().evaluate(security_state=_state(_finding("LOW")))

    assert result.decision == "PASS"
    assert result.reasons == []
