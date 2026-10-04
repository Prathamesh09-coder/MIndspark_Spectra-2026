"""Full Cross-Member Integration Tests (Member 3 -> Member 4).

Exercises real Member 3 classes interacting directly with real Member 4 services:
- Test A: RemediationCandidate -> Verification input
- Test B: MinimalFixPlan -> Verification fixes
- Test C: FixPilot -> VerificationService patch application
- Test D: End-to-End Success (M1/M2 Finding -> M3 Remediation -> FixPilot -> M4 Verification -> VERIFIED_FIXED -> TrustReceipt)
- Test E: Regression Detection (REGRESSION_DETECTED)
- Test F: Target Still Present (FIX_APPLIED_NOT_VERIFIED)
- Test G: Build / Test / Scan Failure (VERIFICATION_FAILED)
- Test H: Strict Provenance Invariants
- Test I: Source Workspace Isolation Invariant
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

# Ensure member3 is importable
WORKSPACE_ROOT = Path(__file__).parents[3]
MEM3_ROOT = WORKSPACE_ROOT / "member3-remediation"
if str(MEM3_ROOT) not in sys.path:
    sys.path.insert(0, str(MEM3_ROOT))

from chainguard.remediation.fixpilot import FixPilot
from chainguard.remediation.models import (
    MinimalFixPlan,
    PatchApplyResult,
    RemediationCandidate,
    RemediationStrategy,
    SemVerImpact,
)
from chainguard.verification.adapter import Member3VerificationAdapter

# Member 4 components
from app.schemas.fix import Fix
from app.schemas.receipt import TrustReceipt
from app.schemas.security_diff import SecurityStateDiff
from app.schemas.security_state import (
    DependenciesState,
    DependencyPackage,
    EvidenceState,
    SecurityState,
    VulnerabilitiesState,
    VulnerabilityFinding,
)
from app.schemas.verification import (
    ExecutionResult,
    OWASPRescanResult,
    VerificationResult,
)
from app.services.receipt import ReceiptService
from app.services.regression import RegressionService
from app.services.sandbox import SandboxService
from app.services.security_diff import BeforeAfterDiffService
from app.services.verification import VerificationService
from app.services.verification_engine import VerificationEngine


@pytest.fixture
def real_candidate() -> RemediationCandidate:
    return RemediationCandidate(
        id="cand-real-requests",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.31.0",
        target_version="2.32.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="pyproject.toml",
        project_id="proj-prod-100",
        scan_id="scan-prod-200",
        finding_id="find-prod-300",
        purl="pkg:pypi/requests@2.31.0",
        evidence_ids=["ev-canonical-001", "ev-canonical-002"],
    )


@pytest.fixture
def real_plan(real_candidate: RemediationCandidate) -> MinimalFixPlan:
    return MinimalFixPlan(
        plan_id="plan-opt-prod",
        project_id="proj-prod-100",
        scan_id="scan-prod-200",
        total_vulnerabilities_addressed=1,
        total_packages_modified=1,
        overall_breaking_risk_score=0.1,
        recommended_candidates=[real_candidate],
    )


# ---------------------------------------------------------------------------
# Test A — Candidate -> Verification
# ---------------------------------------------------------------------------
def test_test_a_candidate_reaches_verification(real_candidate: RemediationCandidate):
    adapter = Member3VerificationAdapter()
    fix = adapter.candidate_to_fix(
        real_candidate,
        expected_project_id="proj-prod-100",
        expected_scan_id="scan-prod-200",
    )
    assert fix.fix_id == "cand-real-requests"
    assert fix.package == "requests"
    assert fix.from_version == "2.31.0"
    assert fix.to_version == "2.32.0"
    assert fix.status == "PROPOSED"


# ---------------------------------------------------------------------------
# Test B — MinimalFixPlan -> Verification
# ---------------------------------------------------------------------------
def test_test_b_plan_reaches_verification(real_plan: MinimalFixPlan, real_candidate: RemediationCandidate):
    adapter = Member3VerificationAdapter()
    fixes = adapter.plan_to_fixes(
        real_plan,
        expected_project_id="proj-prod-100",
        expected_scan_id="scan-prod-200",
    )
    assert len(fixes) == 1
    assert fixes[0].fix_id == real_candidate.id
    assert fixes[0].package == "requests"


# ---------------------------------------------------------------------------
# Test C — FixPilot -> VerificationService
# ---------------------------------------------------------------------------
def test_test_c_fixpilot_invoked_by_verification_service(tmp_path: Path, real_candidate: RemediationCandidate):
    adapter = Member3VerificationAdapter()
    fixpilot_applier = adapter.create_fixpilot_patch_applier([real_candidate])

    proj_dir = tmp_path / "sandbox_workspace"
    proj_dir.mkdir()
    manifest = proj_dir / "pyproject.toml"
    manifest.write_text('[project]\nname = "pkg"\ndependencies = ["requests==2.31.0"]\n', encoding="utf-8")

    applied = fixpilot_applier(proj_dir, real_candidate.id)
    assert applied is True
    assert "requests==2.32.0" in manifest.read_text(encoding="utf-8") or "2.32.0" in manifest.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Test D — End-to-End Success (M1/M2 -> M3 -> FixPilot -> M4 -> VERIFIED_FIXED)
# ---------------------------------------------------------------------------
def test_test_d_end_to_end_verified_fixed(tmp_path: Path, real_candidate: RemediationCandidate):
    src_proj = tmp_path / "src_project"
    src_proj.mkdir()
    (src_proj / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["requests==2.31.0"]\n'
        '[tool.chainguard]\nbuild-command = "python -c \'pass\'"\ntest-command = "python -c \'pass\'"\n',
        encoding="utf-8",
    )

    adapter = Member3VerificationAdapter()
    before_state = adapter.build_before_security_state(
        [real_candidate],
        project_id="proj-prod-100",
        scan_id="scan-prod-200",
        risk_score=80.0,
    )

    sandbox = SandboxService()
    patch_applier = adapter.create_fixpilot_patch_applier([real_candidate])
    workspace_stager = lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True)

    build_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    test_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_service = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                scanner="owasp-dep-scan",
                vulnerabilities_before=1,
                vulnerabilities_after=0,
                resolved=["CVE-2023-32681"],
                new=[],
                raw_result={
                    "scanner": "owasp-dep-scan",
                    "vulnerabilities": [],
                    "resolved": ["CVE-2023-32681"],
                    "new": [],
                },
            )
        )
    )

    ver_service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    ver_result = ver_service.verify(
        project=src_proj,
        before_state=before_state,
        verification_id="verif-prod-001",
        project_id="proj-prod-100",
        fix_id=real_candidate.id,
        target_vulnerability_id="CVE-2023-32681",
        diff_id="diff-prod-001",
    )

    # 1. Verification Outcome
    assert ver_result.status == "VERIFIED_FIXED"
    assert ver_result.conditions.patch_applied is True
    assert ver_result.conditions.build_passed is True
    assert ver_result.conditions.tests_passed is True
    assert ver_result.conditions.owasp_rescan_passed is True
    assert ver_result.conditions.vulnerability_resolved is True
    assert ver_result.conditions.no_unacceptable_regression is True

    # 2. Trust Receipt Generation
    fix = adapter.candidate_to_fix(real_candidate)
    receipt_service = ReceiptService()
    after_state = ver_service._after_state(
        owasp_service.scan.return_value,
        before_state,
        project_id="proj-prod-100",
    )
    diff = ver_service._calculate_diff(
        before_state,
        after_state,
        build_status="PASS",
        test_status="PASS",
        owasp_status="PASS",
    )
    receipt = receipt_service.generate(
        verification=ver_result,
        fix=fix,
        before_state=before_state,
        after_state=after_state,
        diff=diff,
    )

    assert receipt.verification_status == "VERIFIED_FIXED"
    assert receipt.project_id == "proj-prod-100"
    assert receipt.scan_id_before == "scan-prod-200"
    assert receipt.finding.vulnerability_id == "CVE-2023-32681"
    assert receipt.finding.package == "requests"
    assert receipt.finding.original_version == "2.31.0"
    assert receipt.finding.fixed_version == "2.32.0"
    assert "ev-canonical-001" in receipt.evidence_ids
    assert "ev-canonical-002" in receipt.evidence_ids


# ---------------------------------------------------------------------------
# Test E — Regression Detection
# ---------------------------------------------------------------------------
def test_test_e_regression_detected(tmp_path: Path, real_candidate: RemediationCandidate):
    src_proj = tmp_path / "src"
    src_proj.mkdir()
    (src_proj / "pyproject.toml").write_text('[project]\nname = "p"\n', encoding="utf-8")

    adapter = Member3VerificationAdapter()
    before_state = adapter.build_before_security_state(
        [real_candidate], project_id="proj-prod-100", scan_id="scan-prod-200"
    )

    sandbox = SandboxService()
    patch_applier = Mock(return_value=True)
    workspace_stager = lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True)
    build_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    test_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_service = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                vulnerabilities_before=1,
                vulnerabilities_after=1,
                resolved=["CVE-2023-32681"],
                new=["CVE-2024-88888"],
                raw_result={
                    "scanner": "owasp-dep-scan",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2024-88888",
                            "cve_id": "CVE-2024-88888",
                            "severity": "CRITICAL",
                            "package": "requests",
                            "version": "2.32.0",
                        }
                    ],
                    "resolved": ["CVE-2023-32681"],
                    "new": ["CVE-2024-88888"],
                },
            )
        )
    )

    ver_service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    result = ver_service.verify(
        project=src_proj,
        before_state=before_state,
        verification_id="verif-reg",
        project_id="proj-prod-100",
        fix_id=real_candidate.id,
        target_vulnerability_id="CVE-2023-32681",
        diff_id="diff-reg",
    )

    assert result.status == "REGRESSION_DETECTED"
    assert result.conditions.no_unacceptable_regression is False


# ---------------------------------------------------------------------------
# Test F — Target Still Present
# ---------------------------------------------------------------------------
def test_test_f_target_still_present(tmp_path: Path, real_candidate: RemediationCandidate):
    src_proj = tmp_path / "src"
    src_proj.mkdir()
    (src_proj / "pyproject.toml").write_text('[project]\nname = "p"\n', encoding="utf-8")

    adapter = Member3VerificationAdapter()
    before_state = adapter.build_before_security_state(
        [real_candidate], project_id="proj-prod-100", scan_id="scan-prod-200"
    )

    sandbox = SandboxService()
    patch_applier = Mock(return_value=True)
    workspace_stager = lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True)
    build_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    test_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_service = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                vulnerabilities_before=1,
                vulnerabilities_after=1,
                resolved=[],
                new=[],
                raw_result={
                    "scanner": "owasp-dep-scan",
                    "vulnerabilities": [
                        {
                            "id": "CVE-2023-32681",
                            "cve_id": "CVE-2023-32681",
                            "severity": "HIGH",
                            "package": "requests",
                            "version": "2.31.0",
                            "purl": "pkg:pypi/requests@2.31.0",
                        }
                    ],
                    "resolved": [],
                    "new": [],
                },
            )
        )
    )

    ver_service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    result = ver_service.verify(
        project=src_proj,
        before_state=before_state,
        verification_id="verif-unres",
        project_id="proj-prod-100",
        fix_id=real_candidate.id,
        target_vulnerability_id="CVE-2023-32681",
        diff_id="diff-unres",
    )

    assert result.status == "FIX_APPLIED_NOT_VERIFIED"
    assert result.conditions.vulnerability_resolved is False


# ---------------------------------------------------------------------------
# Test G — Build/Test Failure
# ---------------------------------------------------------------------------
def test_test_g_build_failure_blocks_verification(tmp_path: Path, real_candidate: RemediationCandidate):
    src_proj = tmp_path / "src"
    src_proj.mkdir()
    (src_proj / "pyproject.toml").write_text('[project]\nname = "p"\n', encoding="utf-8")

    adapter = Member3VerificationAdapter()
    before_state = adapter.build_before_security_state(
        [real_candidate], project_id="proj-prod-100", scan_id="scan-prod-200"
    )

    sandbox = SandboxService()
    patch_applier = Mock(return_value=True)
    workspace_stager = lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True)
    build_service = Mock(run=Mock(return_value=ExecutionResult(status="FAIL", exit_code=1, stderr="Build failed")))
    test_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_service = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                vulnerabilities_before=1,
                vulnerabilities_after=0,
                resolved=["CVE-2023-32681"],
                new=[],
            )
        )
    )

    ver_service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    result = ver_service.verify(
        project=src_proj,
        before_state=before_state,
        verification_id="verif-fail",
        project_id="proj-prod-100",
        fix_id=real_candidate.id,
        target_vulnerability_id="CVE-2023-32681",
        diff_id="diff-fail",
    )

    assert result.status == "VERIFICATION_FAILED"
    assert result.conditions.build_passed is False


# ---------------------------------------------------------------------------
# Test H — Provenance Invariant
# ---------------------------------------------------------------------------
def test_test_h_provenance_invariant(real_candidate: RemediationCandidate):
    adapter = Member3VerificationAdapter()
    state = adapter.build_before_security_state(
        [real_candidate],
        project_id="proj-prod-100",
        scan_id="scan-prod-200",
    )

    assert state.project_id == "proj-prod-100"
    assert state.scan_id == "scan-prod-200"
    assert state.vulnerabilities.findings[0].vulnerability_id == "CVE-2023-32681"
    assert state.vulnerabilities.findings[0].evidence_ids == ["ev-canonical-001", "ev-canonical-002"]
    assert state.evidence.evidence_ids == ["ev-canonical-001", "ev-canonical-002"]


# ---------------------------------------------------------------------------
# Test I — Isolation Invariant
# ---------------------------------------------------------------------------
def test_test_i_source_workspace_isolation(tmp_path: Path, real_candidate: RemediationCandidate):
    src_proj = tmp_path / "original_source"
    src_proj.mkdir()
    initial_content = '[project]\nname = "untouched"\ndependencies = ["requests==2.31.0"]\n'
    manifest = src_proj / "pyproject.toml"
    manifest.write_text(initial_content, encoding="utf-8")

    adapter = Member3VerificationAdapter()
    before_state = adapter.build_before_security_state(
        [real_candidate], project_id="proj-prod-100", scan_id="scan-prod-200"
    )

    sandbox = SandboxService()
    patch_applier = adapter.create_fixpilot_patch_applier([real_candidate])
    workspace_stager = lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True)

    build_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    test_service = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_service = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                vulnerabilities_before=1,
                vulnerabilities_after=0,
                resolved=["CVE-2023-32681"],
                new=[],
            )
        )
    )

    ver_service = VerificationService(
        sandbox=sandbox,
        patch_applier=patch_applier,
        workspace_stager=workspace_stager,
        build_service=build_service,
        test_service=test_service,
        owasp_service=owasp_service,
    )

    ver_service.verify(
        project=src_proj,
        before_state=before_state,
        verification_id="verif-iso",
        project_id="proj-prod-100",
        fix_id=real_candidate.id,
        target_vulnerability_id="CVE-2023-32681",
        diff_id="diff-iso",
    )

    # Source project file MUST remain completely unmodified
    assert manifest.read_text(encoding="utf-8") == initial_content


def test_unified_security_pipeline_orchestration(tmp_path: Path, real_candidate: RemediationCandidate):
    """Test UnifiedSecurityPipeline executing SCAN -> INTELLIGENCE -> REMEDIATION -> PATCH -> VERIFY -> RECEIPT."""
    from app.services.unified_pipeline import UnifiedSecurityPipeline

    src_proj = tmp_path / "unified_project"
    src_proj.mkdir()
    (src_proj / "pyproject.toml").write_text(
        '[project]\nname = "unified-app"\ndependencies = ["requests==2.31.0"]\n'
        '[tool.chainguard]\nbuild-command = "python -c \'pass\'"\ntest-command = "python -c \'pass\'"\n',
        encoding="utf-8",
    )

    build_provider = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    test_provider = Mock(run=Mock(return_value=ExecutionResult(status="PASS", exit_code=0)))
    owasp_provider = Mock(
        scan=Mock(
            return_value=OWASPRescanResult(
                status="PASS",
                scanner="owasp-dep-scan",
                vulnerabilities_before=1,
                vulnerabilities_after=0,
                resolved=["CVE-2023-32681"],
                new=[],
                raw_result={
                    "scanner": "owasp-dep-scan",
                    "vulnerabilities": [],
                    "resolved": ["CVE-2023-32681"],
                    "new": [],
                },
            )
        )
    )

    pipeline = UnifiedSecurityPipeline()
    result = pipeline.run_pipeline(
        project_path=src_proj,
        project_id="proj-prod-100",
        scan_id="scan-prod-200",
        remediation_candidate=real_candidate,
        build_provider=build_provider,
        test_provider=test_provider,
        owasp_rescan_provider=owasp_provider,
    )

    assert result.verification.status == "VERIFIED_FIXED"
    assert result.receipt.verification_status == "VERIFIED_FIXED"
    assert result.receipt.project_id == "proj-prod-100"
    assert result.receipt.scan_id_before == "scan-prod-200"
    assert "ev-canonical-001" in result.receipt.evidence_ids
    assert len(result.fixes) == 1
    assert result.fixes[0].package == "requests"
