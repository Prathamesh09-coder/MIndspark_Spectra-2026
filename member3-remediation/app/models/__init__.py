"""Domain and API schema definitions for Remediation & FixPilot."""

from app.models.domain import (
    RemediationStrategy,
    SemVerImpact,
    RiskLevel,
    RemediationCandidate,
    VulnerabilityDiff,
    SimulationResult,
    PatchPreview,
    PatchApplyResult,
    MinimalFixPlan,
    RemediationExplanation,
)

__all__ = [
    "RemediationStrategy",
    "SemVerImpact",
    "RiskLevel",
    "RemediationCandidate",
    "VulnerabilityDiff",
    "SimulationResult",
    "PatchPreview",
    "PatchApplyResult",
    "MinimalFixPlan",
    "RemediationExplanation",
]
