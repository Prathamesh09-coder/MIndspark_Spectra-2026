"""Plan-level breaking change and stability risk scorer."""

from __future__ import annotations

from app.models.domain import RemediationCandidate, SemVerImpact


class PlanRiskScorer:
    """Computes aggregate plan risk and stability metrics."""

    def score_plan(self, candidates: list[RemediationCandidate]) -> tuple[float, list[str]]:
        """Calculate compound risk score (0.0 - 1.0) and summary observations."""
        if not candidates:
            return 0.0, ["No package modifications required."]

        notes: list[str] = []
        scores = [c.breaking_change_risk_score for c in candidates]
        avg_score = sum(scores) / len(scores)

        # Penalize plans with multiple major bumps
        major_count = sum(1 for c in candidates if c.semver_impact == SemVerImpact.MAJOR)
        patch_count = sum(1 for c in candidates if c.semver_impact == SemVerImpact.PATCH)

        if major_count > 0:
            notes.append(f"Plan includes {major_count} major version jump(s); unit testing required.")
        if patch_count == len(candidates):
            notes.append("All proposed fixes are patch-level upgrades (minimal breaking risk).")

        # Compound risk formula: weighted average + penalty for total packages modified
        package_penalty = min(len(candidates) * 0.02, 0.20)
        total_risk = min(avg_score + package_penalty, 1.0)

        return round(total_risk, 2), notes
