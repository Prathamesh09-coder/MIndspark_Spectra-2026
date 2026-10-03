"""JEVScorer — Calculates the ChainGuard Joint Evaluation Value score.

Note:
JEV is a ChainGuard-specific adaptive reasoning and budgeting mechanism,
NOT an industry standard. Its purpose is to determine how much AI reasoning
and retrieval budget is justified for a finding without wasteful LLM invocation.
"""

from __future__ import annotations

from typing import Any
from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.enums import ReachabilityStatus
from app.schemas.finding import FindingBase
from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase

logger = get_logger("jev.scorer")


class JEVScorer:
    """Calculates deterministic JEV score (0 to 100) using configurable weights."""

    def __init__(self):
        self.settings = get_settings()

    def calculate_jev(
        self,
        finding: FindingBase,
        attack_paths: list[AttackPathBase] | None = None,
        blast_radius: BlastRadiusBase | None = None,
        graph_complexity_factor: float = 0.3,
        evidence_uncertainty_factor: float = 0.2,
    ) -> tuple[int, dict[str, float], list[str]]:
        """Calculate JEV score, component values, and explanatory reasons."""
        attack_paths = attack_paths or []
        reasons: list[str] = []

        # 1. Severity (0.0 to 1.0)
        sev_map = {
            "CRITICAL": 1.0,
            "HIGH": 0.8,
            "MEDIUM": 0.5,
            "LOW": 0.2,
            "INFO": 0.05,
            "NONE": 0.0,
            "UNKNOWN": 0.4,
        }
        s_sev = sev_map.get(finding.severity.value, 0.4)
        if s_sev >= 0.8:
            reasons.append(f"high severity vulnerability ({finding.severity.value})")

        # 2. Graph Complexity (0.0 to 1.0)
        s_graph = min(1.0, max(0.0, graph_complexity_factor))
        if s_graph > 0.5:
            reasons.append("complex dependency graph relationships")

        # 3. Reachability Uncertainty (0.0 to 1.0)
        # UNKNOWN or PARTIAL reachability requires higher reasoning/investigation
        if finding.reachability_status in (ReachabilityStatus.UNKNOWN, ReachabilityStatus.UNAVAILABLE):
            s_reach = 0.8
            reasons.append("high reachability uncertainty")
        elif finding.reachability_status == ReachabilityStatus.PARTIAL:
            s_reach = 0.6
            reasons.append("partial reachability evidence requires analysis")
        elif finding.reachability_status == ReachabilityStatus.REACHABLE:
            # Deterministically known reachable
            s_reach = 0.7
            reasons.append("reachable attack surface")
        else:
            s_reach = 0.1

        # 4. Attack Path Complexity (0.0 to 1.0)
        path_count = len(attack_paths)
        s_path = min(1.0, path_count / 3.0)
        if path_count > 1:
            reasons.append(f"multiple identified attack paths ({path_count})")
        elif path_count == 1:
            reasons.append("attack path identified from external perimeter")

        # 5. Blast Radius (0.0 to 1.0)
        s_blast = blast_radius.score if blast_radius else 0.2
        if s_blast > 0.5:
            reasons.append("large structural blast radius across downstream components")

        # 6. Remediation Complexity (0.0 to 1.0)
        # If no fixed version is known, remediation is uncertain
        if not finding.fixed_versions:
            s_rem = 0.7
            reasons.append("no fixed version provided, complex remediation")
        else:
            s_rem = 0.2

        # 7. Evidence Uncertainty (0.0 to 1.0)
        s_ev = min(1.0, max(0.0, evidence_uncertainty_factor))
        if s_ev > 0.5:
            reasons.append("supporting evidence has gaps or low confidence")

        # Apply configurable weights
        w = self.settings
        raw_score = (
            w.jev_severity_weight * s_sev
            + w.jev_graph_complexity_weight * s_graph
            + w.jev_reachability_uncertainty_weight * s_reach
            + w.jev_attack_path_complexity_weight * s_path
            + w.jev_blast_radius_weight * s_blast
            + w.jev_remediation_complexity_weight * s_rem
            + w.jev_evidence_uncertainty_weight * s_ev
        )

        final_score = int(round(min(1.0, max(0.0, raw_score)) * 100))

        components = {
            "severity": s_sev,
            "graph_complexity": s_graph,
            "reachability_uncertainty": s_reach,
            "attack_path_complexity": s_path,
            "blast_radius": s_blast,
            "remediation_complexity": s_rem,
            "evidence_uncertainty": s_ev,
        }

        logger.info(
            "jev_score_calculated",
            finding_id=finding.finding_id,
            jev_score=final_score,
            reasons_count=len(reasons),
        )

        return final_score, components, reasons
