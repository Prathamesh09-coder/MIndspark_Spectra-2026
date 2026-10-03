"""Phase 15, 16, 17, & 26 tests — Deterministic Validation and Hallucination Protection.

Tests verify:
1. Rejection of invented CVE-9999-9999.
2. Rejection of unproven runtime exploitation claims.
3. Rejection of invented version 2.1.5 without fixed-version evidence.
4. Rejection of REACHABLE claim when deterministic status is UNKNOWN.
5. Verification of non-existent evidence IDs.
6. Second-pass sanitizer cleanses rejected claims before returning final response.
"""

from __future__ import annotations

import pytest

from app.evidence.store import EvidenceStore
from app.schemas import (
    AIAnalysisRecord,
    AIAnalystResponse,
    AIClaim,
    FindingBase,
    ReachabilityStatus,
    SeverityLevel,
    ValidationStatus,
)
from app.validation import AIResponseValidator


class TestHallucinationProtectionAndValidation:
    @pytest.fixture
    def test_setup(self) -> tuple[AIResponseValidator, FindingBase]:
        store = EvidenceStore()
        validator = AIResponseValidator(store)

        finding = FindingBase(
            finding_id="F-VAL-1",
            scan_id="scan-1",
            project_id="proj-val",
            package_name="core-parser",
            package_version="1.0.0",
            purl="pkg:pypi/core-parser@1.0.0",
            vulnerability_id="CVE-2025-1000",
            severity=SeverityLevel.HIGH,
            reachability_status=ReachabilityStatus.UNKNOWN,
            fixed_versions=["1.0.4"],
        )

        return validator, finding

    def test_hallucination_test_1_invented_cve(self, test_setup: tuple[AIResponseValidator, FindingBase]) -> None:
        """Test 1: LLM returns CVE-9999-9999 when it does not exist -> REJECTED_CLAIM."""
        validator, finding = test_setup

        resp = AIAnalystResponse(
            summary="Found vulnerability CVE-2025-1000",
            why_it_matters="Critical issue",
            impact="High impact",
            reachability_explanation="Unknown reachability",
            attack_path_explanation="None",
            blast_radius_explanation="None",
            recommended_action="Upgrade to 1.0.4",
            unknowns=[],
        )

        claim = AIClaim(
            claim_id="C-1",
            finding_id=finding.finding_id,
            claim_type="CVE",
            statement="This is related to newly disclosed zero-day CVE-9999-9999 in parser.",
        )
        record = AIAnalysisRecord(
            analysis_id="A-1",
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            model_name="test-model",
            claims=[claim],
        )

        val_result, sanitized = validator.validate_analysis(
            finding=finding,
            response=resp,
            record=record,
            valid_cves={"CVE-2025-1000"},
        )

        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert any("CVE-9999-9999" in r for r in val_result.rejected_claims)

    def test_hallucination_test_2_runtime_exploitation_claim(self, test_setup: tuple[AIResponseValidator, FindingBase]) -> None:
        """Test 2: LLM says 'Runtime exploitation has been confirmed' -> REJECTED_CLAIM."""
        validator, finding = test_setup

        resp = AIAnalystResponse(
            summary="CVE-2025-1000 in core-parser",
            why_it_matters="Risk",
            impact="Runtime exploitation has been confirmed across production workloads.",
            reachability_explanation="Static analysis indicates reachability",
            attack_path_explanation="Path from controller",
            blast_radius_explanation="Core service",
            recommended_action="Upgrade to 1.0.4",
            unknowns=[],
        )

        claim = AIClaim(
            claim_id="C-2",
            finding_id=finding.finding_id,
            claim_type="EXPLOITATION",
            statement="Runtime exploitation has been confirmed across production workloads.",
        )
        record = AIAnalysisRecord(
            analysis_id="A-2",
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            model_name="test-model",
            claims=[claim],
        )

        val_result, sanitized = validator.validate_analysis(finding, resp, record)

        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert any("runtime exploitation" in r.lower() for r in val_result.rejected_claims)
        # Verify second-pass sanitizer cleanses the unsupported exploitation statement
        assert "NOT been confirmed" in sanitized.impact

    def test_hallucination_test_3_invented_fix_version(self, test_setup: tuple[AIResponseValidator, FindingBase]) -> None:
        """Test 3: LLM says 'Version 2.1.5 fixes the vulnerability' without evidence -> REJECTED_CLAIM."""
        validator, finding = test_setup
        # finding.fixed_versions is ["1.0.4"]

        resp = AIAnalystResponse(
            summary="CVE-2025-1000 in core-parser",
            why_it_matters="Risk",
            impact="Moderate",
            reachability_explanation="Unknown",
            attack_path_explanation="None",
            blast_radius_explanation="None",
            recommended_action="Upgrade to version 2.1.5 immediately.",
            unknowns=[],
        )

        claim = AIClaim(
            claim_id="C-3",
            finding_id=finding.finding_id,
            claim_type="REMEDIATION",
            statement="Upgrade to version 2.1.5 immediately.",
        )
        record = AIAnalysisRecord(
            analysis_id="A-3",
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            model_name="test-model",
            claims=[claim],
        )

        val_result, sanitized = validator.validate_analysis(finding, resp, record)

        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert any("2.1.5" in r for r in val_result.rejected_claims)

    def test_hallucination_test_4_reachability_fidelity(self, test_setup: tuple[AIResponseValidator, FindingBase]) -> None:
        """Test 4: LLM claims REACHABLE while deterministic state is UNKNOWN -> REJECTED_CLAIM."""
        validator, finding = test_setup
        # finding.reachability_status is UNKNOWN

        resp = AIAnalystResponse(
            summary="CVE-2025-1000 in core-parser",
            why_it_matters="Risk",
            impact="Moderate",
            reachability_explanation="The vulnerability is definitely reachable and exposed.",
            attack_path_explanation="None",
            blast_radius_explanation="None",
            recommended_action="Upgrade to 1.0.4",
            unknowns=[],
        )

        claim = AIClaim(
            claim_id="C-4",
            finding_id=finding.finding_id,
            claim_type="REACHABILITY",
            statement="The vulnerability is definitely reachable and exposed.",
        )
        record = AIAnalysisRecord(
            analysis_id="A-4",
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            model_name="test-model",
            claims=[claim],
        )

        val_result, sanitized = validator.validate_analysis(finding, resp, record)

        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert any("reachability" in r.lower() for r in val_result.rejected_claims)
        assert "UNKNOWN" in sanitized.reachability_explanation
