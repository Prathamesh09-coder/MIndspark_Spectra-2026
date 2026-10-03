"""Unit tests for explanation engine."""

from app.explanation.engine import RemediationExplanationEngine
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact


def test_explanation_engine():
    engine = RemediationExplanationEngine()
    candidate = RemediationCandidate(
        id="cand-123",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        breaking_change_risk_score=0.10,
        risk_factors=["Patch level upgrade"],
        manifest_path="requirements.txt",
    )

    exp = engine.explain(candidate, ["Verified against OWASP dep-scan database"])
    assert exp.candidate_id == "cand-123"
    assert "requests" in exp.summary
    assert "CVE-2023-32681" in exp.why_this_fix
    assert len(exp.verification_steps) > 0
    assert "pytest" in exp.verification_steps[0]
