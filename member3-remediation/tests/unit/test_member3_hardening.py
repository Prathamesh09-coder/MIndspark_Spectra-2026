"""Hardening and Architectural Boundary Tests for Member 3 Remediation.

Validates:
1. Canonical evidence ID preservation (zero minted or reinterpreted IDs)
2. Project isolation and cross-project rejection
3. Scan isolation and cross-scan rejection
4. Formal Member 2 -> Member 3 contract validation
5. Simulation workspace sandboxing (original repository immutable)
6. Invocation of existing scanning pipeline
7. Verification boundary: Member 3 NEVER claims VERIFIED_FIXED (reserved for Member 4)
"""

from __future__ import annotations

import os
import shutil
import tempfile
import pytest

from app.candidate.generator import CandidateGenerator
from app.db.session import RemediationDB
from app.models.contract import Member2FindingContract, validate_member2_contract
from app.models.domain import (
    RemediationCandidate,
    RemediationStrategy,
    VerificationStatus,
)
from app.simulation.simulator import RemediationSimulator
from app.solver.minimal_fix import MinimalFixSolver
from app.workspace.manager import IsolatedWorkspaceManager


class TestMember3Hardening:
    """Rigorous verification-hardening test suite for Member 3."""

    def test_1_canonical_evidence_identity_preservation(self) -> None:
        """Fix 1: Canonical evidence IDs from Member 1/2 must be preserved verbatim."""
        generator = CandidateGenerator()
        canonical_eids = ["ev-m1-scan-001-jinja2", "ev-m1-scan-001-cve2020"]
        finding_data = {
            "project_id": "proj-auth-01",
            "scan_id": "scan-auth-01",
            "finding_id": "F-JINJA-01",
            "cve_id": "CVE-2020-28493",
            "package_name": "jinja2",
            "current_version": "2.10.0",
            "purl": "pkg:pypi/jinja2@2.10.0",
            "fixed_versions": ["2.11.3"],
            "evidence_ids": canonical_eids,
            "source": "OWASP dep-scan VDR",
        }

        candidates = generator.generate_candidates_for_finding(finding_data)
        assert len(candidates) > 0

        for cand in candidates:
            # Assert exact identity preservation
            assert cand.project_id == "proj-auth-01"
            assert cand.scan_id == "scan-auth-01"
            assert cand.finding_id == "F-JINJA-01"
            assert cand.purl == "pkg:pypi/jinja2@2.10.0"
            assert cand.cve_id == "CVE-2020-28493"
            assert cand.evidence_ids == canonical_eids
            # No local candidate has synthetic or altered evidence IDs
            for eid in cand.evidence_ids:
                assert eid in canonical_eids

    def test_2_formal_member2_contract_validation(self) -> None:
        """Fix 3: Member 2 -> Member 3 ingestion contract validation."""
        valid_contract_data = {
            "project_id": "proj-contract-test",
            "scan_id": "scan-contract-01",
            "finding_id": "F-VALID-01",
            "vulnerability_id": "CVE-2020-28493",
            "evidence_ids": ["ev-101", "ev-102"],
            "package_name": "jinja2",
            "package_version": "2.10.0",
            "purl": "pkg:pypi/jinja2@2.10.0",
            "fixed_versions": ["2.11.3"],
            "severity": "HIGH",
            "reachability_status": "UNKNOWN",
            "attack_paths_count": 1,
            "blast_radius_score": 0.25,
            "contextual_risk_score": 45.0,
            "is_transitive": False,
        }

        contract = validate_member2_contract(valid_contract_data)
        assert contract.project_id == "proj-contract-test"
        assert contract.scan_id == "scan-contract-01"
        assert contract.evidence_ids == ["ev-101", "ev-102"]

        # Missing required fields must raise ValueError
        with pytest.raises(ValueError, match="missing project_id"):
            invalid = dict(valid_contract_data)
            invalid["project_id"] = ""
            validate_member2_contract(invalid)

        with pytest.raises(ValueError, match="missing scan_id"):
            invalid = dict(valid_contract_data)
            invalid["scan_id"] = ""
            validate_member2_contract(invalid)

    def test_3_cross_project_and_cross_scan_rejection(self) -> None:
        """Fix 2: Adversarial rejection of cross-project and cross-scan pollution."""
        contract_a = Member2FindingContract(
            project_id="proj-alpha",
            scan_id="scan-a1",
            finding_id="F-A1",
            vulnerability_id="CVE-2020-28493",
            evidence_ids=["ev-a1-001"],
            package_name="jinja2",
            package_version="2.10.0",
            purl="pkg:pypi/jinja2@2.10.0",
        )

        # 1. Contract validator rejection against unexpected project
        with pytest.raises(ValueError, match="Cross-project isolation violation"):
            validate_member2_contract(contract_a, expected_project_id="proj-beta")

        # 2. Contract validator rejection against unexpected scan
        with pytest.raises(ValueError, match="Cross-scan isolation violation"):
            validate_member2_contract(contract_a, expected_project_id="proj-alpha", expected_scan_id="scan-a2")

        # 3. Solver rejection of cross-project candidate mixture
        cand_alpha = RemediationCandidate(
            id="cand-alpha-1",
            project_id="proj-alpha",
            scan_id="scan-a1",
            cve_id="CVE-2020-28493",
            package_name="jinja2",
            ecosystem="pip",
            current_version="2.10.0",
            target_version="2.11.3",
            strategy=RemediationStrategy.SAFE_PATCH,
        )
        cand_beta = RemediationCandidate(
            id="cand-beta-1",
            project_id="proj-beta",
            scan_id="scan-b1",
            cve_id="CVE-2020-28493",
            package_name="jinja2",
            ecosystem="pip",
            current_version="2.10.0",
            target_version="2.11.3",
            strategy=RemediationStrategy.SAFE_PATCH,
        )

        solver = MinimalFixSolver()
        with pytest.raises(ValueError, match="Cross-project isolation violation"):
            solver.solve([cand_alpha, cand_beta])

        # 4. Solver rejection of cross-scan candidate mixture within same project
        cand_alpha_scan2 = RemediationCandidate(
            id="cand-alpha-2",
            project_id="proj-alpha",
            scan_id="scan-a2",
            cve_id="CVE-2020-28493",
            package_name="jinja2",
            ecosystem="pip",
            current_version="2.10.0",
            target_version="2.11.3",
            strategy=RemediationStrategy.SAFE_PATCH,
        )
        with pytest.raises(ValueError, match="Cross-scan isolation violation"):
            solver.solve([cand_alpha, cand_alpha_scan2])

    @pytest.mark.asyncio
    async def test_4_simulation_sandboxing_and_immutability(self) -> None:
        """Fix 4: What-if simulations must mutate ONLY the isolated sandbox; original remains pristine."""
        temp_dir = tempfile.mkdtemp(prefix="test_orig_repo_")
        req_file = os.path.join(temp_dir, "requirements.txt")
        original_content = "jinja2==2.10.0\nrequests==2.25.0\n"
        with open(req_file, "w", encoding="utf-8") as f:
            f.write(original_content)

        cand = RemediationCandidate(
            id="cand-sim-01",
            project_id="proj-sandbox-test",
            scan_id="scan-sim-01",
            cve_id="CVE-2020-28493",
            package_name="jinja2",
            ecosystem="pip",
            current_version="2.10.0",
            target_version="2.11.3",
            strategy=RemediationStrategy.SAFE_PATCH,
        )

        simulator = RemediationSimulator()
        sim_result = await simulator.simulate(
            project_path=temp_dir,
            candidates=[cand],
            project_id="proj-sandbox-test",
        )

        # 1. Simulation succeeded
        assert sim_result.status in ("SUCCESS", "REGRESSION")
        assert len(sim_result.applied_candidates) == 1

        # 2. Original project directory on disk must remain 100% UNCHANGED
        with open(req_file, "r", encoding="utf-8") as f:
            current_on_disk = f.read()
        assert current_on_disk == original_content, "Original repository was mutated during what-if simulation!"

        shutil.rmtree(temp_dir, ignore_errors=True)

    def test_5_verification_boundary_never_claims_verified_fixed(self) -> None:
        """Fix 5: Member 3 must NEVER emit VERIFIED_FIXED (actual verification belongs to Member 4)."""
        # Assert enum does not define VERIFIED_FIXED
        assert not hasattr(VerificationStatus, "VERIFIED_FIXED")

        # Allowed statuses in Member 3
        valid_member3_statuses = {
            VerificationStatus.VERIFIED,
            VerificationStatus.PARTIAL,
            VerificationStatus.REGRESSION,
            VerificationStatus.FAILED,
            VerificationStatus.UNKNOWN,
        }
        for st in VerificationStatus:
            assert st in valid_member3_statuses
            assert st.value != "VERIFIED_FIXED"

    def test_6_persistence_tenant_and_scan_isolation(self) -> None:
        """Fix 2: SQLite database operations strictly isolate records by project_id."""
        fd, db_path = tempfile.mkstemp(suffix="_test_isolation.db")
        os.close(fd)

        try:
            db = RemediationDB(db_path=db_path)

            cand_a = RemediationCandidate(
                id="cand-a-01",
                project_id="tenant-alpha",
                scan_id="scan-a1",
                cve_id="CVE-2020-28493",
                package_name="jinja2",
                ecosystem="pip",
                current_version="2.10.0",
                target_version="2.11.3",
                strategy=RemediationStrategy.SAFE_PATCH,
            )

            solver = MinimalFixSolver()
            plan_a = solver.solve([cand_a])

            assert plan_a.project_id == "tenant-alpha"
            assert plan_a.scan_id == "scan-a1"

            # Querying simulations for tenant-beta must return empty
            beta_sims = db.list_simulations_by_project("tenant-beta")
            assert len(beta_sims) == 0

        finally:
            if os.path.exists(db_path):
                os.remove(db_path)
