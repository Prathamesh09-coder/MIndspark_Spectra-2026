"""ContextualRiskEngine — Deterministic contextual risk prioritization.

ARCHITECTURAL PRINCIPLES:
1. Deterministic & Explainable: Same inputs ALWAYS yield the identical score, tier, and breakdown.
2. Evidence-Backed: Output traces exclusively to canonical Member 1 evidence IDs; NEVER generates new IDs.
3. Explicit Uncertainty: Preserves first-class UNKNOWN and UNAVAILABLE semantics without defaulting to low-risk.
4. Non-Exploitation Guarantee: Static dependency graph connectivity is NOT proof of runtime exploitation.
5. Strict Isolation: Rejects cross-project or cross-scan intelligence inputs with ValueError.
"""

from __future__ import annotations

from typing import Any

from app.core.config import get_settings
from app.core.logging import get_logger
from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.choke_point import ChokePointBase
from app.schemas.contextual_risk import ContextualRiskResult
from app.schemas.enums import (
    ContextualRiskTier,
    ReachabilityStatus,
    SeverityLevel,
)
from app.schemas.finding import FindingBase

logger = get_logger("intelligence.contextual_risk")


class ContextualRiskEngine:
    """Evaluates deterministic, evidence-grounded contextual risk for security findings."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def evaluate_risk(
        self,
        finding: FindingBase,
        attack_paths: list[AttackPathBase] | None = None,
        blast_radius: BlastRadiusBase | None = None,
        choke_point: ChokePointBase | None = None,
        project_id: str | None = None,
        scan_id: str | None = None,
    ) -> ContextualRiskResult:
        """Compute deterministic contextual risk prioritization score and tier for a finding.

        Parameters
        ----------
        finding : FindingBase
            The target finding (Member 1-derived facts).
        attack_paths : list[AttackPathBase] | None
            Pre-computed structural attack paths for this finding.
        blast_radius : BlastRadiusBase | None
            Pre-computed blast radius impact for this finding.
        choke_point : ChokePointBase | None
            Pre-computed structural choke point status for this finding's package.
        project_id : str | None
            Explicit project context for tenant verification.
        scan_id : str | None
            Explicit scan context for verification.
        """
        # ── 1. Boundary & Isolation Verification ─────────────────────────────
        req_project = project_id or finding.project_id
        if req_project != finding.project_id:
            raise ValueError(
                f"Contextual risk project mismatch: request specifies '{req_project}' "
                f"but finding belongs to '{finding.project_id}'."
            )

        if scan_id and finding.scan_id and scan_id != finding.scan_id:
            raise ValueError(
                f"Contextual risk scan mismatch: request specifies '{scan_id}' "
                f"but finding belongs to scan '{finding.scan_id}'."
            )

        if attack_paths:
            for ap in attack_paths:
                if ap.project_id != finding.project_id or ap.finding_id != finding.finding_id:
                    raise ValueError(
                        f"Cross-project context violation in ContextualRiskEngine: "
                        f"finding is ({finding.project_id}, {finding.finding_id}) but "
                        f"attack_path is ({ap.project_id}, {ap.finding_id})."
                    )

        if blast_radius:
            if blast_radius.project_id != finding.project_id or blast_radius.finding_id != finding.finding_id:
                raise ValueError(
                    f"Cross-project context violation in ContextualRiskEngine: "
                    f"finding is ({finding.project_id}, {finding.finding_id}) but "
                    f"blast_radius is ({blast_radius.project_id}, {blast_radius.finding_id})."
                )

        if choke_point:
            if choke_point.project_id and choke_point.project_id != finding.project_id:
                raise ValueError(
                    f"Cross-project context violation in ContextualRiskEngine: "
                    f"finding is project '{finding.project_id}' but "
                    f"choke_point is project '{choke_point.project_id}'."
                )

        unknown_inputs: list[str] = []
        unavailable_inputs: list[str] = [
            "runtime_exploit_telemetry",  # dep-scan is static; runtime telemetry is always unavailable
        ]

        # ── 2. Signal 1: Severity & CVSS (Weight: 30%) ───────────────────────
        sev_map = {
            SeverityLevel.CRITICAL: 1.0,
            SeverityLevel.HIGH: 0.8,
            SeverityLevel.MEDIUM: 0.5,
            SeverityLevel.LOW: 0.2,
            SeverityLevel.INFO: 0.05,
            SeverityLevel.NONE: 0.0,
            SeverityLevel.UNKNOWN: 0.35,
        }
        sev_factor = sev_map.get(finding.severity, 0.35)
        if finding.severity == SeverityLevel.UNKNOWN:
            unknown_inputs.append("vulnerability_severity_rating")

        if finding.cvss is not None and finding.cvss > 0.0:
            cvss_factor = min(1.0, max(0.0, float(finding.cvss) / 10.0))
            s_severity = round(0.5 * sev_factor + 0.5 * cvss_factor, 3)
            sev_desc = f"Severity {finding.severity.value} (CVSS {finding.cvss:.1f})"
        else:
            s_severity = sev_factor
            if finding.severity not in (SeverityLevel.NONE, SeverityLevel.INFO):
                unknown_inputs.append("cvss_score")
            sev_desc = f"Severity {finding.severity.value} (CVSS not provided)"

        # ── 3. Signal 2: Reachability Context (Weight: 25%) ───────────────────
        if finding.reachability_status == ReachabilityStatus.REACHABLE:
            s_reachability = finding.reachability_confidence if finding.reachability_confidence > 0 else 0.90
            reach_desc = f"Statically reachable in call graph (confidence {s_reachability:.2f})"
        elif finding.reachability_status == ReachabilityStatus.PARTIAL:
            s_reachability = 0.55
            reach_desc = "Partially reachable in call graph"
        elif finding.reachability_status == ReachabilityStatus.NOT_REACHABLE:
            s_reachability = 0.10
            reach_desc = "Statically unreachable in call graph"
        elif finding.reachability_status == ReachabilityStatus.UNAVAILABLE:
            s_reachability = 0.40
            reach_desc = "Reachability telemetry UNAVAILABLE"
            unavailable_inputs.append("reachability_analysis_telemetry")
        else:  # UNKNOWN
            s_reachability = 0.40
            reach_desc = "Reachability status UNKNOWN"
            unknown_inputs.append("reachability_status")

        # ── 4. Signal 3: Attack Path Exposure (Weight: 20%) ──────────────────
        if attack_paths is not None:
            if attack_paths:
                max_conf = max(ap.confidence for ap in attack_paths)
                count_boost = min(1.0, 0.4 + 0.15 * len(attack_paths))
                s_attack_path = round(max_conf * count_boost, 3)
                ap_desc = f"{len(attack_paths)} structural attack path(s) identified (max confidence {max_conf:.2f})"
            else:
                s_attack_path = 0.10
                ap_desc = "No structural paths from perimeter identified"
        else:
            s_attack_path = 0.25
            unknown_inputs.append("attack_paths")
            ap_desc = "Attack path evaluation not performed"

        # ── 5. Signal 4: Blast Radius Impact (Weight: 15%) ───────────────────
        if blast_radius is not None:
            s_blast_radius = min(1.0, max(0.0, blast_radius.score))
            br_desc = (
                f"Blast radius impact score {blast_radius.score:.2f} "
                f"({blast_radius.affected_package_count} downstream packages, "
                f"{blast_radius.affected_service_count} services)"
            )
        else:
            s_blast_radius = 0.20
            unknown_inputs.append("blast_radius")
            br_desc = "Blast radius evaluation not performed"

        # ── 6. Signal 5: Choke Point Status (Weight: 10%) ─────────────────────
        if choke_point is not None:
            if choke_point.is_choke_point:
                s_choke_point = 1.0
                cp_desc = f"Package is a structural choke point ({choke_point.dependent_count} dependents)"
            else:
                s_choke_point = 0.10
                cp_desc = f"Package is not a structural choke point ({choke_point.dependent_count} dependents)"
        else:
            s_choke_point = 0.20
            unknown_inputs.append("choke_point")
            cp_desc = "Choke point evaluation not performed"

        # ── 7. Deterministic Weighted Risk Aggregation ───────────────────────
        w_sev = self.settings.contextual_risk_severity_weight
        w_reach = self.settings.contextual_risk_reachability_weight
        w_ap = self.settings.contextual_risk_attack_path_weight
        w_br = self.settings.contextual_risk_blast_radius_weight
        w_cp = self.settings.contextual_risk_choke_point_weight

        raw_score = (
            w_sev * s_severity
            + w_reach * s_reachability
            + w_ap * s_attack_path
            + w_br * s_blast_radius
            + w_cp * s_choke_point
        )
        risk_score = round(min(100.0, max(0.0, raw_score * 100.0)), 1)

        # ── 8. Tier Classification ───────────────────────────────────────────
        # If inputs are predominantly UNKNOWN, reflect uncertainty explicitly
        if (
            finding.severity == SeverityLevel.UNKNOWN
            and finding.reachability_status in (ReachabilityStatus.UNKNOWN, ReachabilityStatus.UNAVAILABLE)
            and (attack_paths is None or len(attack_paths) == 0)
        ):
            risk_tier = ContextualRiskTier.UNKNOWN
        elif risk_score >= self.settings.contextual_risk_critical_threshold:
            risk_tier = ContextualRiskTier.CRITICAL
        elif risk_score >= self.settings.contextual_risk_high_threshold:
            risk_tier = ContextualRiskTier.HIGH
        elif risk_score >= self.settings.contextual_risk_medium_threshold:
            risk_tier = ContextualRiskTier.MEDIUM
        else:
            risk_tier = ContextualRiskTier.LOW

        # ── 9. Evidence IDs (Canonical Member 1 IDs Only) ─────────────────────
        collected_evidence_ids: list[str] = list(finding.evidence_ids)
        if attack_paths:
            for ap in attack_paths:
                for eid in ap.evidence_ids:
                    if eid not in collected_evidence_ids:
                        collected_evidence_ids.append(eid)
        if blast_radius and hasattr(blast_radius, "evidence_ids"):
            for eid in blast_radius.evidence_ids:
                if eid not in collected_evidence_ids:
                    collected_evidence_ids.append(eid)
        if choke_point and hasattr(choke_point, "evidence_ids") and isinstance(choke_point.evidence_ids, list):
            for eid in choke_point.evidence_ids:
                if eid not in collected_evidence_ids:
                    collected_evidence_ids.append(eid)

        # ── 10. Explainable Synthesis ─────────────────────────────────────────
        explanation = (
            f"Contextual risk assessed at {risk_score:.1f}/100 ({risk_tier.value}). "
            f"{sev_desc}. {reach_desc}. {ap_desc}. {br_desc}. {cp_desc}. "
            "Note: Contextual risk reflects static dependency and graph call-chain exposure; "
            "runtime exploitation has NOT been demonstrated."
        )

        contributing_signals = {
            "severity": {
                "weight": w_sev,
                "score": s_severity,
                "level": finding.severity.value,
                "cvss": finding.cvss,
            },
            "reachability": {
                "weight": w_reach,
                "score": s_reachability,
                "status": finding.reachability_status.value,
                "confidence": finding.reachability_confidence,
            },
            "attack_paths": {
                "weight": w_ap,
                "score": s_attack_path,
                "path_count": len(attack_paths) if attack_paths is not None else 0,
            },
            "blast_radius": {
                "weight": w_br,
                "score": s_blast_radius,
                "impact_score": blast_radius.score if blast_radius else 0.0,
            },
            "choke_point": {
                "weight": w_cp,
                "score": s_choke_point,
                "is_choke_point": choke_point.is_choke_point if choke_point else False,
            },
        }

        return ContextualRiskResult(
            project_id=finding.project_id,
            scan_id=finding.scan_id or "default",
            finding_id=finding.finding_id,
            risk_score=risk_score,
            risk_tier=risk_tier,
            contributing_signals=contributing_signals,
            evidence_ids=collected_evidence_ids,
            unknown_inputs=unknown_inputs,
            unavailable_inputs=unavailable_inputs,
            explanation=explanation,
            static_analysis_only=True,
        )
