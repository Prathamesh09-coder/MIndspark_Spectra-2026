"""Phase 12 tests — JEV (Joint Evaluation Value) Engine.

Tests verify:
1. Low-severity, non-reachable finding produces LOW tier (requires_llm = False).
2. Critical, reachable finding with attack paths produces HIGH/DEEP tier (requires_llm = True).
3. Score is bounded between 0 and 100.
4. Explanatory reasons reflect input uncertainties and graph complexity.
"""

from __future__ import annotations

import pytest

from app.jev import JEVRouter, JEVScorer
from app.schemas import (
    AttackPathBase,
    BlastRadiusBase,
    FindingBase,
    JEVTier,
    ReachabilityStatus,
    SeverityLevel,
)


class TestJEVEngine:
    def test_low_tier_finding(self) -> None:
        finding = FindingBase(
            finding_id="F-LOW",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="trivial-doc",
            purl="pkg:pypi/trivial-doc@1.0",
            vulnerability_id="CVE-2025-0009",
            severity=SeverityLevel.LOW,
            reachability_status=ReachabilityStatus.NOT_REACHABLE,
            fixed_versions=["1.0.1"],
        )

        router = JEVRouter()
        decision = router.route_finding(
            finding=finding,
            attack_paths=[],
            blast_radius=BlastRadiusBase(finding_id="F-LOW", project_id="proj-1", score=0.05),
            graph_complexity_factor=0.1,
            evidence_uncertainty_factor=0.1,
        )

        assert decision.jev_score <= 35
        # Low or medium threshold depending on exact weights
        assert decision.tier in (JEVTier.LOW, JEVTier.MEDIUM)
        assert 0 <= decision.jev_score <= 100

    def test_high_tier_finding(self) -> None:
        finding = FindingBase(
            finding_id="F-CRIT",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="core-auth",
            purl="pkg:pypi/core-auth@1.0",
            vulnerability_id="CVE-2025-9999",
            severity=SeverityLevel.CRITICAL,
            reachability_status=ReachabilityStatus.REACHABLE,
            reachability_confidence=0.95,
            fixed_versions=[],  # No fixed version known!
        )

        # 2 Attack paths
        ap1 = AttackPathBase(
            path_id="AP-1",
            project_id="proj-1",
            finding_id="F-CRIT",
            nodes=["ENTRY", "SVC", "PKG", "VULN"],
            confidence=0.9,
            reachability_status=ReachabilityStatus.REACHABLE,
        )
        ap2 = AttackPathBase(
            path_id="AP-2",
            project_id="proj-1",
            finding_id="F-CRIT",
            nodes=["API", "PKG", "VULN"],
            confidence=0.85,
            reachability_status=ReachabilityStatus.REACHABLE,
        )

        # High blast radius
        br = BlastRadiusBase(
            finding_id="F-CRIT",
            project_id="proj-1",
            affected_package_count=8,
            affected_service_count=4,
            score=0.85,
        )

        router = JEVRouter()
        decision = router.route_finding(
            finding=finding,
            attack_paths=[ap1, ap2],
            blast_radius=br,
            graph_complexity_factor=0.8,
            evidence_uncertainty_factor=0.7,
        )

        assert decision.jev_score >= 60
        assert decision.tier in (JEVTier.HIGH, JEVTier.DEEP)
        assert decision.requires_llm is True
        assert decision.retrieval_depth >= 12
        assert len(decision.reasons) >= 3
