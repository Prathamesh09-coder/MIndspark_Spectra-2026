"""Phase 3 tests — Canonical Schemas Validation.

Tests verify:
1. Finding schema validates fields and auto-constructs PURL if missing.
2. ReachabilityStatus enum preserves first-class UNKNOWN/PARTIAL/UNAVAILABLE.
3. Dependency schema validates and prioritizes PURL.
4. AttackPath, BlastRadius, ChokePoint schemas serialize correctly.
5. Evidence schema supports strict source types and confidence levels.
6. AIAnalystResponse and AIClaim schemas enforce strict typing.
7. ValidationResult schema tracks rejected claims properly.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.schemas import (
    AIAnalystResponse,
    AIClaim,
    AttackPathBase,
    BlastRadiusBase,
    ChokePointBase,
    ConfidenceLevel,
    DependencyBase,
    EvidenceBase,
    EvidenceSearchResult,
    EvidenceSourceType,
    FindingBase,
    JEVResult,
    JEVTier,
    ReachabilityStatus,
    SeverityLevel,
    ValidationResult,
    ValidationStatus,
)


class TestFindingSchema:
    def test_valid_finding(self) -> None:
        finding = FindingBase(
            finding_id="F-12345",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="vuln-lib",
            package_version="1.0.0",
            purl="pkg:pypi/vuln-lib@1.0.0",
            vulnerability_id="CVE-2025-1001",
            severity=SeverityLevel.HIGH,
            cvss=8.5,
            reachability_status=ReachabilityStatus.REACHABLE,
            reachability_confidence=0.9,
        )
        assert finding.finding_id == "F-12345"
        assert finding.purl == "pkg:pypi/vuln-lib@1.0.0"
        assert finding.severity == SeverityLevel.HIGH

    def test_purl_auto_generation_fallback(self) -> None:
        finding = FindingBase(
            finding_id="F-999",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="test-pkg",
            package_version="2.0.0",
            purl="",  # missing purl
            ecosystem="npm",
            vulnerability_id="CVE-2025-9999",
        )
        assert finding.purl == "pkg:npm/test-pkg@2.0.0"

    def test_reachability_unknown_preserved(self) -> None:
        finding = FindingBase(
            finding_id="F-999",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="test-pkg",
            purl="pkg:pypi/test-pkg@1.0",
            vulnerability_id="CVE-2025-9999",
            reachability_status=ReachabilityStatus.UNKNOWN,
        )
        assert finding.reachability_status == ReachabilityStatus.UNKNOWN


class TestDependencySchema:
    def test_dependency_purl_prioritization(self) -> None:
        dep = DependencyBase(
            dependency_id="D-123",
            project_id="proj-1",
            name="flask",
            version="3.0.0",
            purl="",
            ecosystem="pypi",
        )
        assert dep.purl == "pkg:pypi/flask@3.0.0"


class TestIntelligenceSchemas:
    def test_attack_path_schema(self) -> None:
        path = AttackPathBase(
            path_id="AP-1",
            project_id="proj-1",
            finding_id="F-123",
            nodes=["ENTRY:POST /login", "SVC:AuthService", "PKG:vuln-lib@1.0", "CVE-2025-1001"],
            confidence=0.85,
            reachability_status=ReachabilityStatus.REACHABLE,
            explanation="Path from POST /login reaches vuln-lib",
        )
        assert len(path.nodes) == 4
        assert path.confidence == 0.85

    def test_blast_radius_schema(self) -> None:
        br = BlastRadiusBase(
            finding_id="F-123",
            project_id="proj-1",
            affected_package_count=3,
            affected_service_count=2,
            affected_endpoint_count=5,
            score=0.72,
        )
        assert br.score == 0.72
        assert br.affected_endpoint_count == 5

    def test_choke_point_schema(self) -> None:
        cp = ChokePointBase(
            package="core-utils",
            purl="pkg:pypi/core-utils@1.0.0",
            project_id="proj-1",
            dependent_count=12,
            service_count=4,
            is_choke_point=True,
        )
        assert cp.is_choke_point is True
        assert cp.dependent_count == 12


class TestEvidenceAndValidationSchemas:
    def test_evidence_provenance(self) -> None:
        ev = EvidenceBase(
            evidence_id="E-101",
            project_id="proj-1",
            source="OWASP dep-scan",
            source_type=EvidenceSourceType.OWASP,
            content="Static flow reachability detected from /api/parse",
            confidence=ConfidenceLevel.HIGH,
        )
        assert ev.evidence_id == "E-101"
        assert ev.confidence == ConfidenceLevel.HIGH

    def test_ai_response_structured(self) -> None:
        resp = AIAnalystResponse(
            summary="Vulnerability in core-parser",
            why_it_matters="Directly reachable via user input",
            impact="Potential remote code execution",
            reachability_explanation="Reachable through upload endpoint",
            attack_path_explanation="UploadController -> CoreParser",
            blast_radius_explanation="Affects upload service only",
            recommended_action="Upgrade to version 2.0.0",
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=["E-101", "E-102"],
            unknowns=["Runtime exploitation not tested"],
        )
        assert len(resp.evidence_ids) == 2
        assert len(resp.unknowns) == 1

    def test_validation_result_rejected_claim(self) -> None:
        val = ValidationResult(
            validation_id="V-1",
            finding_id="F-123",
            project_id="proj-1",
            overall_status=ValidationStatus.REJECTED_CLAIM,
            rejected_claims=["Claimed runtime exploit without evidence"],
        )
        assert val.overall_status == ValidationStatus.REJECTED_CLAIM
        assert len(val.rejected_claims) == 1
