"""JEVRouter — Routes findings to appropriate reasoning tiers and resource budgets."""

from __future__ import annotations

from app.core.config import get_settings
from app.core.logging import get_logger
from app.jev.scorer import JEVScorer
from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.enums import JEVTier
from app.schemas.finding import FindingBase
from app.schemas.jev import JEVResult

logger = get_logger("jev.router")


class JEVRouter:
    """Evaluates JEV score and provisions retrieval and reasoning allocations."""

    def __init__(self, scorer: JEVScorer | None = None):
        self.scorer = scorer or JEVScorer()
        self.settings = get_settings()

    def route_finding(
        self,
        finding: FindingBase,
        attack_paths: list[AttackPathBase] | None = None,
        blast_radius: BlastRadiusBase | None = None,
        graph_complexity_factor: float = 0.3,
        evidence_uncertainty_factor: float = 0.2,
    ) -> JEVResult:
        """Route finding to a tier, computing budget allocations."""
        if attack_paths:
            for ap in attack_paths:
                if ap.project_id != finding.project_id or ap.finding_id != finding.finding_id:
                    raise ValueError(
                        f"Cross-project context violation in JEV routing: "
                        f"finding is ({finding.project_id}, {finding.finding_id}) but "
                        f"attack_path is ({ap.project_id}, {ap.finding_id})."
                    )
        if blast_radius:
            if blast_radius.project_id != finding.project_id or blast_radius.finding_id != finding.finding_id:
                raise ValueError(
                    f"Cross-project context violation in JEV routing: "
                    f"finding is ({finding.project_id}, {finding.finding_id}) but "
                    f"blast_radius is ({blast_radius.project_id}, {blast_radius.finding_id})."
                )

        score, components, reasons = self.scorer.calculate_jev(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            graph_complexity_factor=graph_complexity_factor,
            evidence_uncertainty_factor=evidence_uncertainty_factor,
        )

        low_th = self.settings.jev_low_threshold
        med_th = self.settings.jev_medium_threshold
        high_th = self.settings.jev_high_threshold

        if score <= low_th:
            tier = JEVTier.LOW
            budget = 0.20
            retrieval_depth = 3
            context_window = 2048
            requires_llm = False
        elif score <= med_th:
            tier = JEVTier.MEDIUM
            budget = 0.50
            retrieval_depth = 6
            context_window = 4096
            requires_llm = True
        elif score <= high_th:
            tier = JEVTier.HIGH
            budget = 0.75
            retrieval_depth = 12
            context_window = 8192
            requires_llm = True
        else:
            tier = JEVTier.DEEP
            budget = 1.00
            retrieval_depth = 20
            context_window = 16384
            requires_llm = True

        logger.info(
            "jev_routing_decision",
            finding_id=finding.finding_id,
            jev_score=score,
            tier=tier.value,
            requires_llm=requires_llm,
        )

        return JEVResult(
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            jev_score=score,
            tier=tier,
            reasoning_budget=budget,
            retrieval_depth=retrieval_depth,
            context_window_target=context_window,
            requires_llm=requires_llm,
            reasons=reasons,
            component_scores=components,
        )
