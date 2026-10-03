from datetime import datetime, timezone

from app.schemas.fix import FileChange, Fix
from app.schemas.security_diff import Regression, SecurityStateDiff
from app.schemas.security_state import (
    AttackPathsState,
    DependenciesState,
    DependencyPackage,
    EvidenceState,
    LicensesState,
    RiskState,
    SecurityState,
    VulnerabilitiesState,
    VulnerabilityFinding,
)
from app.schemas.verification import (
    ExecutionResult,
    OWASPRescanResult,
    VerificationConditions,
    VerificationResult,
)
from app.services.receipt import ReceiptService


def test_generates_receipt_from_verification_evidence():
    completed_at = datetime(2026, 1, 2, tzinfo=timezone.utc)
    before = _state(
        "state-before",
        "scan-before",
        dependencies=[_package("4.17.15")],
        findings=[_vulnerability("4.17.15", "GHSA-123")],
        risk=82,
        attack_path_count=2,
        evidence_ids=["E-1", "E-2"],
    )
    after = _state(
        "state-after",
        "scan-after",
        dependencies=[_package("4.17.21")],
        findings=[],
        risk=18,
        attack_path_count=0,
        evidence_ids=["E-2", "E-3"],
    )
    verification = VerificationResult(
        verification_id="verification-1",
        project_id="project-1",
        fix_id="fix-1",
        started_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        completed_at=completed_at,
        patch_applied=True,
        build=ExecutionResult(status="PASS", exit_code=0),
        tests=ExecutionResult(status="PASS", exit_code=0),
        owasp_rescan=OWASPRescanResult(status="PASS"),
        before_state_id=before.state_id,
        after_state_id=after.state_id,
        diff_id="diff-1",
        conditions=VerificationConditions(
            patch_applied=True,
            build_passed=True,
            tests_passed=True,
            owasp_rescan_passed=True,
            vulnerability_resolved=True,
            no_unacceptable_regression=True,
        ),
        status="VERIFIED_FIXED",
    )
    fix = Fix(
        fix_id="fix-1",
        package_id="pkg:npm/lodash",
        package="lodash",
        from_version="4.17.15",
        to_version="4.17.21",
        files_changed=[FileChange(path="package-lock.json", change_type="modified")],
        status="APPLIED",
    )
    diff = SecurityStateDiff(
        before_state_id=before.state_id,
        after_state_id=after.state_id,
        dependencies={},
        vulnerabilities={},
        reachability={},
        attack_paths={},
        licenses={},
        risk={},
        regressions=[Regression(type="NEW_LICENSE_CONFLICT", description="GPL conflict")],
        verification={"build": "PASS", "tests": "PASS", "owasp_rescan": "PASS"},
    )

    receipt = ReceiptService().generate(
        verification=verification,
        fix=fix,
        before_state=before,
        after_state=after,
        diff=diff,
    )

    assert receipt.verification_id == "verification-1"
    assert receipt.timestamp == completed_at
    assert receipt.finding.vulnerability_id == "GHSA-123"
    assert receipt.finding.package == "lodash"
    assert receipt.finding.original_version == "4.17.15"
    assert receipt.finding.recommended_version == "4.17.21"
    assert receipt.finding.fixed_version == "4.17.21"
    assert receipt.original_risk == 82
    assert receipt.final_risk == 18
    assert receipt.files_changed == ["package-lock.json"]
    assert receipt.build_status == "PASS"
    assert receipt.tests_status == "PASS"
    assert receipt.owasp_rescan_status == "PASS"
    assert receipt.attack_paths_before == 2
    assert receipt.attack_paths_after == 0
    assert receipt.regressions == ["NEW_LICENSE_CONFLICT: GPL conflict"]
    assert receipt.evidence_ids == ["E-1", "E-2", "E-3"]
    assert receipt.verification_status == "VERIFIED_FIXED"


def _package(version):
    return DependencyPackage(
        package_id=f"pkg:npm/lodash@{version}",
        name="lodash",
        version=version,
        purl=f"pkg:npm/lodash@{version}",
        relationship="TRANSITIVE",
    )


def _vulnerability(version, vulnerability_id):
    return VulnerabilityFinding(
        vulnerability_id=vulnerability_id,
        package_id=f"pkg:npm/lodash@{version}",
        package="lodash",
        version=version,
        severity="HIGH",
        status="OPEN",
        evidence_ids=["E-1"],
    )


def _state(state_id, scan_id, *, dependencies, findings, risk, attack_path_count, evidence_ids):
    from app.schemas.security_state import (
        AttackPath,
        ReachabilityState,
    )

    return SecurityState(
        state_id=state_id,
        scan_id=scan_id,
        project_id="project-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        dependencies=DependenciesState(packages=dependencies),
        vulnerabilities=VulnerabilitiesState(findings=findings),
        reachability=ReachabilityState(),
        attack_paths=AttackPathsState(
            total=attack_path_count,
            paths=[
                AttackPath(path_id=f"AP-{i}", nodes=[], status="OPEN")
                for i in range(attack_path_count)
            ],
        ),
        licenses=LicensesState(),
        risk=RiskState(overall=risk),
        evidence=EvidenceState(evidence_ids=evidence_ids, source_scan_id=scan_id),
    )
