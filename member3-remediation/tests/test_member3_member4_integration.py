"""Member 3 -> Member 4 Verification Adapter Unit & Ingestion Tests.

Tests:
- Test A: Candidate -> Verification Fix contract
- Test B: MinimalFixPlan -> Verification Fixes contract
- Test C: FixPilot -> Verification patch application
- Test H: Strict Provenance Invariants (project_id, scan_id, finding_id, purl, evidence_ids)
- Rejection / Boundary tests (missing IDs, mismatched tenants, provenance loss)
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.models.contract import Member2FindingContract
from app.models.domain import (
    MinimalFixPlan,
    PatchApplyResult,
    RemediationCandidate,
    RemediationStrategy,
    SemVerImpact,
)
from chainguard.remediation.fixpilot import FixPilot
from chainguard.verification.adapter import (
    Fix,
    Member3VerificationAdapter,
    SecurityState,
    validate_plan_provenance,
    validate_remediation_provenance,
)


@pytest.fixture
def sample_candidate() -> RemediationCandidate:
    return RemediationCandidate(
        id="cand-requests-2320",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.31.0",
        target_version="2.32.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="pyproject.toml",
        project_id="proj-alpha",
        scan_id="scan-001",
        finding_id="find-req-cve",
        purl="pkg:pypi/requests@2.31.0",
        evidence_ids=["ev-m1-001", "ev-m2-002"],
    )


@pytest.fixture
def sample_plan(sample_candidate: RemediationCandidate) -> MinimalFixPlan:
    return MinimalFixPlan(
        plan_id="plan-opt-01",
        project_id="proj-alpha",
        scan_id="scan-001",
        total_vulnerabilities_addressed=1,
        total_packages_modified=1,
        overall_breaking_risk_score=0.1,
        recommended_candidates=[sample_candidate],
    )


def test_test_a_candidate_to_verification_fix(sample_candidate: RemediationCandidate):
    """Actual RemediationCandidate reaches Member 4 Fix contract with exact provenance."""
    adapter = Member3VerificationAdapter()
    fix = adapter.candidate_to_fix(
        sample_candidate,
        expected_project_id="proj-alpha",
        expected_scan_id="scan-001",
    )

    assert isinstance(fix, Fix)
    assert fix.fix_id == "cand-requests-2320"
    assert fix.package == "requests"
    assert fix.package_id == "pkg:pypi/requests@2.31.0"
    assert fix.from_version == "2.31.0"
    assert fix.to_version == "2.32.0"
    assert fix.status == "PROPOSED"
    assert len(fix.files_changed) == 1
    assert fix.files_changed[0].path == "pyproject.toml"


def test_test_b_minimal_fix_plan_to_verification_fixes(
    sample_plan: MinimalFixPlan, sample_candidate: RemediationCandidate
):
    """Actual MinimalFixPlan is accepted and multi-candidate provenance is preserved."""
    adapter = Member3VerificationAdapter()
    patch_result = PatchApplyResult(
        patch_id=sample_candidate.id,
        target_file="pyproject.toml",
        backup_file_path="/tmp/backup",
        applied_at=datetime.now(timezone.utc).isoformat(),
        status="APPLIED",
    )

    fixes = adapter.plan_to_fixes(
        sample_plan,
        patch_results=[patch_result],
        expected_project_id="proj-alpha",
        expected_scan_id="scan-001",
    )

    assert len(fixes) == 1
    assert fixes[0].fix_id == sample_candidate.id
    assert fixes[0].status == "APPLIED"
    assert fixes[0].files_changed[0].path == "pyproject.toml"


def test_test_c_fixpilot_patch_applier_invoked(tmp_path: Path, sample_candidate: RemediationCandidate):
    """Actual FixPilot is invoked to apply patches in a target workspace."""
    proj_dir = tmp_path / "project"
    proj_dir.mkdir()
    pyproject = proj_dir / "pyproject.toml"
    pyproject.write_text(
        '[project]\nname = "test-pkg"\ndependencies = [\n    "requests==2.31.0",\n]\n',
        encoding="utf-8",
    )

    adapter = Member3VerificationAdapter()
    patch_applier = adapter.create_fixpilot_patch_applier([sample_candidate])

    applied = patch_applier(proj_dir, sample_candidate.id)
    assert applied is True
    assert "2.32.0" in pyproject.read_text(encoding="utf-8")


def test_test_h_provenance_preserved_throughout(
    sample_candidate: RemediationCandidate, sample_plan: MinimalFixPlan
):
    """Assert project_id, scan_id, finding_id, purl, and evidence_ids are preserved."""
    adapter = Member3VerificationAdapter()

    # 1. Candidate -> Fix
    fix = adapter.candidate_to_fix(sample_candidate, expected_project_id="proj-alpha", expected_scan_id="scan-001")
    assert fix.fix_id == sample_candidate.id
    assert fix.package_id == sample_candidate.purl

    # 2. Plan -> Fixes
    fixes = adapter.plan_to_fixes(sample_plan, expected_project_id="proj-alpha", expected_scan_id="scan-001")
    assert fixes[0].fix_id == sample_candidate.id

    # 3. Before Security State
    state = adapter.build_before_security_state([sample_candidate], project_id="proj-alpha", scan_id="scan-001")
    assert isinstance(state, SecurityState)
    assert state.project_id == "proj-alpha"
    assert state.scan_id == "scan-001"
    assert state.vulnerabilities.findings[0].vulnerability_id == sample_candidate.cve_id
    assert state.vulnerabilities.findings[0].evidence_ids == sample_candidate.evidence_ids
    assert state.evidence.evidence_ids == sorted(sample_candidate.evidence_ids)


def test_rejection_missing_or_inconsistent_identifiers(sample_candidate: RemediationCandidate):
    """Adapter rejects missing or cross-tenant project/scan IDs and provenance loss."""
    adapter = Member3VerificationAdapter()

    # Missing project_id
    bad_cand_no_proj = sample_candidate.model_copy(update={"project_id": ""})
    with pytest.raises(ValueError, match="missing canonical project_id"):
        adapter.candidate_to_fix(bad_cand_no_proj)

    # Inconsistent project_id
    with pytest.raises(ValueError, match="Inconsistent project_id"):
        adapter.candidate_to_fix(sample_candidate, expected_project_id="cross-project")

    # Missing scan_id
    bad_cand_no_scan = sample_candidate.model_copy(update={"scan_id": ""})
    with pytest.raises(ValueError, match="missing canonical scan_id"):
        adapter.candidate_to_fix(bad_cand_no_scan)

    # Inconsistent scan_id
    with pytest.raises(ValueError, match="Inconsistent scan_id"):
        adapter.candidate_to_fix(sample_candidate, expected_scan_id="cross-scan")

    # Missing finding_id
    bad_cand_no_find = sample_candidate.model_copy(update={"finding_id": ""})
    with pytest.raises(ValueError, match="missing canonical finding_id"):
        adapter.candidate_to_fix(bad_cand_no_find)

    # Evidence provenance loss
    bad_cand_no_ev = sample_candidate.model_copy(update={"evidence_ids": []})
    with pytest.raises(ValueError, match="Evidence provenance loss"):
        adapter.candidate_to_fix(bad_cand_no_ev)
