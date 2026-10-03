"""Unit tests for minimal-fix solver and determinism."""

import random
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact
from app.solver.minimal_fix import MinimalFixSolver


def test_shared_dependency_choke_point_detection():
    """Verify that if package B is responsible for multiple findings (A->B->C, D->B, E->B),

    the solver detects B as a shared dependency and fixes it once instead of multiple times.
    """
    solver = MinimalFixSolver()

    # Vulnerability 1 affects B (pulled by A)
    # Vulnerability 2 affects B (pulled by D)
    # Vulnerability 3 affects B (pulled by E)
    cands = [
        RemediationCandidate(
            id="c1",
            cve_id="CVE-2023-B1",
            package_name="package-b",
            ecosystem="pip",
            current_version="1.0.0",
            target_version="1.0.1",
            strategy=RemediationStrategy.SAFE_PATCH,
            semver_impact=SemVerImpact.PATCH,
            breaking_change_risk_score=0.10,
        ),
        RemediationCandidate(
            id="c2",
            cve_id="CVE-2023-B2",
            package_name="package-b",
            ecosystem="pip",
            current_version="1.0.0",
            target_version="1.0.1",
            strategy=RemediationStrategy.SAFE_PATCH,
            semver_impact=SemVerImpact.PATCH,
            breaking_change_risk_score=0.10,
        ),
        RemediationCandidate(
            id="c3",
            cve_id="CVE-2023-B3",
            package_name="package-b",
            ecosystem="pip",
            current_version="1.0.0",
            target_version="1.0.1",
            strategy=RemediationStrategy.SAFE_PATCH,
            semver_impact=SemVerImpact.PATCH,
            breaking_change_risk_score=0.10,
        ),
    ]

    plan = solver.solve(cands, max_risk_tolerance=0.50)

    # 3 vulnerabilities addressed, but only 1 package modified
    assert plan.total_vulnerabilities_addressed == 3
    assert plan.total_packages_modified == 1
    assert "package-b" in plan.shared_dependencies_detected
    assert len(plan.recommended_candidates) == 1


def test_minimal_fix_solver_determinism():
    """Verify solver output is 100% deterministic across multiple runs with shuffled input order."""
    solver = MinimalFixSolver()

    base_cands = [
        RemediationCandidate(
            id="c1",
            cve_id="CVE-2023-1111",
            package_name="requests",
            ecosystem="pip",
            current_version="2.25.0",
            target_version="2.25.1",
            strategy=RemediationStrategy.SAFE_PATCH,
            semver_impact=SemVerImpact.PATCH,
            breaking_change_risk_score=0.10,
        ),
        RemediationCandidate(
            id="c2",
            cve_id="CVE-2023-1111",
            package_name="requests",
            ecosystem="pip",
            current_version="2.25.0",
            target_version="3.0.0",
            strategy=RemediationStrategy.MAJOR_UPGRADE,
            semver_impact=SemVerImpact.MAJOR,
            breaking_change_risk_score=0.85,
        ),
        RemediationCandidate(
            id="c3",
            cve_id="CVE-2023-2222",
            package_name="urllib3",
            ecosystem="pip",
            current_version="1.26.0",
            target_version="1.26.5",
            strategy=RemediationStrategy.SAFE_PATCH,
            semver_impact=SemVerImpact.PATCH,
            breaking_change_risk_score=0.10,
        ),
    ]

    first_plan = solver.solve(base_cands)
    first_recommended_ids = [c.id for c in first_plan.recommended_candidates]

    for _ in range(10):
        shuffled = list(base_cands)
        random.shuffle(shuffled)
        plan = solver.solve(shuffled)
        assert plan.plan_id == first_plan.plan_id
        assert [c.id for c in plan.recommended_candidates] == first_recommended_ids
        assert plan.overall_breaking_risk_score == first_plan.overall_breaking_risk_score
