"""Unit tests for Member 2 Contextual Risk Engine.

Tests verify:
1. Determinism: Same inputs -> identical score, tier, and explanation.
2. Higher severity increases the score according to documented weights.
3. Reachability status handling (REACHABLE, NOT_REACHABLE, UNKNOWN, UNAVAILABLE).
4. UNKNOWN reachability remains UNKNOWN and listed in unknown_inputs.
5. UNAVAILABLE reachability remains UNAVAILABLE and listed in unavailable_inputs.
6. Attack-path information is incorporated only when actually available.
7. Blast-radius information is incorporated only when actually available.
8. Choke-point information is incorporated only when actually available.
9. Missing optional intelligence does not invent fake evidence.
10. Evidence IDs remain canonical Member 1 IDs.
11. Project A cannot consume Project B intelligence (ValueError raised on project mismatch).
12. Scan A cannot consume Scan B intelligence (ValueError raised on scan mismatch).
13. Static graph connectivity does not claim runtime exploitation (static_analysis_only=True, disclaimer present).
14. Risk explanation matches the actual signals used.
15. No LLM is required for risk calculation.
"""

from __future__ import annotations

import pytest

from app.intelligence.contextual_risk import ContextualRiskEngine
from app.schemas.attack_path import AttackPathBase, AttackPathNode
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.choke_point import ChokePointBase
from app.schemas.contextual_risk import ContextualRiskResult
from app.schemas.enums import ContextualRiskTier, ReachabilityStatus, SeverityLevel
from app.schemas.finding import FindingBase


@pytest.fixture
def risk_engine() -> ContextualRiskEngine:
    return ContextualRiskEngine()


@pytest.fixture
def base_finding() -> FindingBase:
    return FindingBase(
        finding_id="find-prod-001",
        scan_id="scan-prod-101",
        project_id="proj-alpha",
        package_name="pyyaml",
        package_version="5.3.1",
        purl="pkg:pypi/pyyaml@5.3.1",
        vulnerability_id="CVE-2020-1747",
        severity=SeverityLevel.HIGH,
        cvss=8.1,
        reachability_status=ReachabilityStatus.REACHABLE,
        reachability_confidence=0.85,
        evidence_ids=["ev-canon-m1-001", "ev-canon-m1-002"],
    )


@pytest.fixture
def base_attack_path(base_finding: FindingBase) -> AttackPathBase:
    return AttackPathBase(
        path_id="ap-001",
        project_id=base_finding.project_id,
        finding_id=base_finding.finding_id,
        nodes=["ENDPOINT:POST /upload", "pkg:pypi/pyyaml@5.3.1", "VULN:CVE-2020-1747"],
        node_details=[
            AttackPathNode(node_id="ENDPOINT:POST /upload", node_type="ENDPOINT", label="POST /upload"),
            AttackPathNode(node_id="pkg:pypi/pyyaml@5.3.1", node_type="PACKAGE", label="pyyaml"),
            AttackPathNode(node_id="VULN:CVE-2020-1747", node_type="VULNERABILITY", label="CVE-2020-1747"),
        ],
        edges=[
            {"source": "ENDPOINT:POST /upload", "target": "pkg:pypi/pyyaml@5.3.1", "edge_type": "FLOWS_TO"},
            {"source": "pkg:pypi/pyyaml@5.3.1", "target": "VULN:CVE-2020-1747", "edge_type": "AFFECTS"},
        ],
        evidence_ids=["ev-canon-m1-001"],
        confidence=0.88,
        reachability_status=ReachabilityStatus.REACHABLE,
        explanation="Static entry point path to vulnerable dependency.",
    )


@pytest.fixture
def base_blast_radius(base_finding: FindingBase) -> BlastRadiusBase:
    return BlastRadiusBase(
        finding_id=base_finding.finding_id,
        project_id=base_finding.project_id,
        affected_package_count=2,
        affected_service_count=2,
        affected_endpoint_count=2,
        affected_attack_path_count=1,
        score=0.45,
        evidence_ids=["ev-canon-m1-002"],
    )


@pytest.fixture
def base_choke_point(base_finding: FindingBase) -> ChokePointBase:
    return ChokePointBase(
        package=base_finding.package_name,
        purl=base_finding.purl,
        project_id=base_finding.project_id,
        dependent_count=4,
        service_count=2,
        attack_path_count=1,
        centrality_score=0.35,
        is_choke_point=True,
        metrics={"bottleneck_score": 68.5, "evidence_ids": ["ev-canon-m1-003"]},
    )


class TestContextualRiskEngine:
    def test_1_determinism_same_inputs_same_result(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """1. Determinism: Same inputs produce strictly identical score, tier, and signals."""
        res1 = risk_engine.evaluate_risk(
            finding=base_finding,
            attack_paths=[base_attack_path],
            blast_radius=base_blast_radius,
            choke_point=base_choke_point,
        )
        res2 = risk_engine.evaluate_risk(
            finding=base_finding,
            attack_paths=[base_attack_path],
            blast_radius=base_blast_radius,
            choke_point=base_choke_point,
        )

        assert res1.risk_score == res2.risk_score
        assert res1.risk_tier == res2.risk_tier
        assert res1.contributing_signals == res2.contributing_signals
        assert res1.evidence_ids == res2.evidence_ids
        assert res1.explanation == res2.explanation

    def test_2_higher_severity_increases_result(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """2. Higher severity changes the result according to documented weighting."""
        low_finding = base_finding.model_copy(update={"severity": SeverityLevel.LOW, "cvss": 3.0})
        crit_finding = base_finding.model_copy(update={"severity": SeverityLevel.CRITICAL, "cvss": 9.8})

        res_low = risk_engine.evaluate_risk(low_finding)
        res_crit = risk_engine.evaluate_risk(crit_finding)

        assert res_crit.risk_score > res_low.risk_score
        assert res_crit.contributing_signals["severity"]["score"] > res_low.contributing_signals["severity"]["score"]

    def test_3_reachability_signal_handling(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """3. Reachability signal is handled according to its actual status."""
        f_reach = base_finding.model_copy(update={"reachability_status": ReachabilityStatus.REACHABLE})
        f_not_reach = base_finding.model_copy(update={"reachability_status": ReachabilityStatus.NOT_REACHABLE})

        res_reach = risk_engine.evaluate_risk(f_reach)
        res_not_reach = risk_engine.evaluate_risk(f_not_reach)

        assert res_reach.risk_score > res_not_reach.risk_score
        assert res_reach.contributing_signals["reachability"]["status"] == "REACHABLE"
        assert res_not_reach.contributing_signals["reachability"]["status"] == "NOT_REACHABLE"

    def test_4_unknown_reachability_remains_unknown(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """4. UNKNOWN reachability remains UNKNOWN and is explicitly recorded in unknown_inputs."""
        f_unknown = base_finding.model_copy(update={"reachability_status": ReachabilityStatus.UNKNOWN})
        res = risk_engine.evaluate_risk(f_unknown)

        assert "reachability_status" in res.unknown_inputs
        assert res.contributing_signals["reachability"]["status"] == "UNKNOWN"
        # Must not be converted to safe (0) or critical (100)
        assert 0.0 < res.contributing_signals["reachability"]["score"] < 1.0

    def test_5_unavailable_reachability_remains_unavailable(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """5. UNAVAILABLE reachability remains UNAVAILABLE and is explicitly recorded in unavailable_inputs."""
        f_unavail = base_finding.model_copy(update={"reachability_status": ReachabilityStatus.UNAVAILABLE})
        res = risk_engine.evaluate_risk(f_unavail)

        assert "reachability_analysis_telemetry" in res.unavailable_inputs
        assert res.contributing_signals["reachability"]["status"] == "UNAVAILABLE"
        # Must not be silently converted to safe
        assert 0.0 < res.contributing_signals["reachability"]["score"] < 1.0

    def test_6_attack_path_incorporated_when_available(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
    ) -> None:
        """6. Attack-path information is incorporated only when actually available."""
        res_without = risk_engine.evaluate_risk(base_finding, attack_paths=None)
        res_with = risk_engine.evaluate_risk(base_finding, attack_paths=[base_attack_path])

        assert "attack_paths" in res_without.unknown_inputs
        assert "attack_paths" not in res_with.unknown_inputs
        assert res_with.contributing_signals["attack_paths"]["path_count"] == 1
        assert res_with.risk_score > res_without.risk_score

    def test_7_blast_radius_incorporated_when_available(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_blast_radius: BlastRadiusBase,
    ) -> None:
        """7. Blast-radius information is incorporated only when actually available."""
        res_without = risk_engine.evaluate_risk(base_finding, blast_radius=None)
        res_with = risk_engine.evaluate_risk(base_finding, blast_radius=base_blast_radius)

        assert "blast_radius" in res_without.unknown_inputs
        assert "blast_radius" not in res_with.unknown_inputs
        assert res_with.contributing_signals["blast_radius"]["impact_score"] == 0.45
        assert res_with.risk_score > res_without.risk_score

    def test_8_choke_point_incorporated_when_available(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """8. Choke-point information is incorporated only when actually available."""
        res_without = risk_engine.evaluate_risk(base_finding, choke_point=None)
        res_with = risk_engine.evaluate_risk(base_finding, choke_point=base_choke_point)

        assert "choke_point" in res_without.unknown_inputs
        assert "choke_point" not in res_with.unknown_inputs
        assert res_with.contributing_signals["choke_point"]["is_choke_point"] is True
        assert res_with.risk_score > res_without.risk_score

    def test_9_missing_optional_intelligence_does_not_become_fake_evidence(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """9. Missing optional intelligence does not invent fake evidence or claim certainty."""
        res = risk_engine.evaluate_risk(base_finding, attack_paths=None, blast_radius=None, choke_point=None)

        assert "attack_paths" in res.unknown_inputs
        assert "blast_radius" in res.unknown_inputs
        assert "choke_point" in res.unknown_inputs
        # Evidence IDs must only be those from the finding, no fabricated IDs
        assert set(res.evidence_ids) == set(base_finding.evidence_ids)

    def test_10_evidence_ids_remain_canonical_member1_ids(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """10. Evidence IDs remain canonical Member 1 IDs and no new IDs are fabricated."""
        res = risk_engine.evaluate_risk(
            finding=base_finding,
            attack_paths=[base_attack_path],
            blast_radius=base_blast_radius,
            choke_point=base_choke_point,
        )
        expected = set(base_finding.evidence_ids + base_attack_path.evidence_ids + base_blast_radius.evidence_ids)
        assert set(res.evidence_ids) == expected
        for eid in res.evidence_ids:
            assert eid.startswith("ev-canon-m1-")

    def test_11_project_a_cannot_consume_project_b_intelligence(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """11. Project A finding cannot consume Project B intelligence; raises ValueError."""
        # Attack path from Project B
        ap_proj_b = base_attack_path.model_copy(update={"project_id": "proj-beta"})
        with pytest.raises(ValueError, match="Cross-project context violation"):
            risk_engine.evaluate_risk(base_finding, attack_paths=[ap_proj_b])

        # Blast radius from Project B
        br_proj_b = base_blast_radius.model_copy(update={"project_id": "proj-beta"})
        with pytest.raises(ValueError, match="Cross-project context violation"):
            risk_engine.evaluate_risk(base_finding, blast_radius=br_proj_b)

        # Choke point from Project B
        cp_proj_b = base_choke_point.model_copy(update={"project_id": "proj-beta"})
        with pytest.raises(ValueError, match="Cross-project context violation"):
            risk_engine.evaluate_risk(base_finding, choke_point=cp_proj_b)

    def test_12_scan_a_cannot_consume_scan_b_intelligence(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """12. Scan A finding cannot consume Scan B intelligence; raises ValueError."""
        with pytest.raises(ValueError, match="Contextual risk scan mismatch"):
            risk_engine.evaluate_risk(
                base_finding,
                scan_id="scan-other-202",
                attack_paths=[base_attack_path],
                blast_radius=base_blast_radius,
                choke_point=base_choke_point,
            )

    def test_13_static_graph_connectivity_does_not_claim_runtime_exploitation(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
        base_choke_point: ChokePointBase,
    ) -> None:
        """13. Contextual Risk explicitly disclaims runtime exploitation and marks static_analysis_only=True."""
        res = risk_engine.evaluate_risk(
            finding=base_finding,
            attack_paths=[base_attack_path],
            blast_radius=base_blast_radius,
            choke_point=base_choke_point,
        )
        assert res.static_analysis_only is True
        assert "runtime exploitation has NOT been demonstrated" in res.explanation

    def test_14_risk_explanation_matches_actual_signals(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
        base_attack_path: AttackPathBase,
        base_blast_radius: BlastRadiusBase,
    ) -> None:
        """14. Risk explanation reflects the actual signals present in the calculation."""
        res = risk_engine.evaluate_risk(
            finding=base_finding,
            attack_paths=[base_attack_path],
            blast_radius=base_blast_radius,
            choke_point=None,
        )
        assert f"Severity {base_finding.severity.value}" in res.explanation
        assert "1 structural attack path" in res.explanation
        assert "Blast radius impact score 0.45" in res.explanation
        assert "Choke point evaluation not performed" in res.explanation

    def test_15_no_llm_required_for_risk_calculation(
        self,
        risk_engine: ContextualRiskEngine,
        base_finding: FindingBase,
    ) -> None:
        """15. Calculation is purely algorithmic and deterministic without any LLM invocations."""
        res = risk_engine.evaluate_risk(base_finding)
        assert isinstance(res, ContextualRiskResult)
        assert isinstance(res.risk_score, float)
        assert isinstance(res.risk_tier, ContextualRiskTier)
