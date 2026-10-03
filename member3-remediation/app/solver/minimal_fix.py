"""Minimal-Fix Optimization Solver for software supply chain vulnerabilities."""

from __future__ import annotations

import hashlib
from typing import Any
from app.core.logging import get_logger
from app.models.domain import (
    MinimalFixPlan,
    RemediationCandidate,
    SemVerImpact,
)
from app.solver.risk_scorer import PlanRiskScorer

logger = get_logger("minimal_fix_solver")


class MinimalFixSolver:
    """Finds the minimal set of package bumps that resolves the maximum vulnerabilities deterministically."""

    def __init__(self) -> None:
        self.risk_scorer = PlanRiskScorer()

    def solve(
        self,
        candidates: list[RemediationCandidate],
        max_risk_tolerance: float = 0.70,
        prioritize_criticals: bool = True,
        shared_dependencies_map: dict[str, list[str]] | None = None,
    ) -> MinimalFixPlan:
        """Calculate optimal minimal fix plan using deterministic multi-objective optimization.

        Objectives:
        1. Minimize number of distinct package modifications
        2. Minimize breaking-change risk score
        3. Maximize resolved vulnerabilities
        4. Detect shared choke-point dependencies (e.g. B serving A, D, E)
        5. Zero randomness -> perfectly deterministic output
        """
        # Enforce strict project and scan isolation across candidate pool
        from app.core.exceptions import TenantIsolationViolationError

        projects = {c.project_id for c in candidates if c.project_id}
        scans = {c.scan_id for c in candidates if c.scan_id}
        if len(projects) > 1:
            raise TenantIsolationViolationError(f"Cross-project isolation violation: candidates span multiple projects {projects}")
        if len(scans) > 1:
            raise TenantIsolationViolationError(f"Cross-scan isolation violation: candidates span multiple scans {scans}")

        target_project_id = next(iter(projects), "default-project")
        target_scan_id = next(iter(scans), "")

        # Deterministic stable sort of candidates
        sorted_candidates = sorted(
            candidates,
            key=lambda c: (
                c.package_name,
                c.cve_id,
                c.breaking_change_risk_score,
                c.target_version,
                c.id,
            ),
        )

        # Generate deterministic plan ID based on candidate input hash
        hash_input = "".join(f"{c.package_name}:{c.cve_id}:{c.target_version}" for c in sorted_candidates)
        plan_hash = hashlib.sha256(hash_input.encode()).hexdigest()[:8]
        plan_id = f"plan-{plan_hash}"

        if not sorted_candidates:
            return MinimalFixPlan(
                plan_id=plan_id,
                project_id=target_project_id,
                scan_id=target_scan_id,
                total_vulnerabilities_addressed=0,
                total_packages_modified=0,
                overall_breaking_risk_score=0.0,
                recommended_candidates=[],
                shared_dependencies_detected=[],
                tradeoff_notes=["No candidates provided."],
            )

        # 1. Detect Shared Dependencies (Choke Points)
        # Check if packages resolve multiple CVEs or are shared across dependents
        pkg_to_cves: dict[str, set[str]] = {}
        pkg_to_cands: dict[str, list[RemediationCandidate]] = {}
        for c in sorted_candidates:
            pkg_to_cves.setdefault(c.package_name, set()).add(c.cve_id)
            pkg_to_cands.setdefault(c.package_name, []).append(c)

        shared_deps = [pkg for pkg, cves in pkg_to_cves.items() if len(cves) > 1]

        # 2. Filter candidates by risk tolerance unless all exceed
        filtered = [c for c in sorted_candidates if c.breaking_change_risk_score <= max_risk_tolerance]
        if not filtered:
            filtered = [min(sorted_candidates, key=lambda c: (c.breaking_change_risk_score, c.package_name))]

        # 3. Multi-objective greedy set-cover
        # Sort packages by utility: (number of CVEs resolved / breaking risk score)
        # Packages resolving multiple CVEs get high priority boost
        def package_utility(pkg_name: str) -> float:
            cves_count = len(pkg_to_cves.get(pkg_name, set()))
            cands = pkg_to_cands.get(pkg_name, [])
            min_risk = min((c.breaking_change_risk_score for c in cands), default=0.5)
            # Avoid division by zero
            return (cves_count * 10.0) / max(min_risk, 0.05)

        sorted_packages = sorted(pkg_to_cands.keys(), key=lambda p: (-package_utility(p), p))

        selected_candidates: list[RemediationCandidate] = []
        covered_cves: set[str] = set()
        chosen_packages: set[str] = set()

        for pkg in sorted_packages:
            cands = [c for c in pkg_to_cands[pkg] if c in filtered]
            if not cands:
                continue

            # Pick single highest version / lowest risk candidate for this package
            best_cand = min(
                cands,
                key=lambda c: (
                    c.breaking_change_risk_score,
                    0 if c.semver_impact == SemVerImpact.PATCH else 1,
                    c.target_version,
                ),
            )

            # Check if this candidate covers any new CVEs
            pkg_cves = pkg_to_cves.get(pkg, set())
            new_cves = pkg_cves - covered_cves
            if new_cves:
                selected_candidates.append(best_cand)
                covered_cves.update(new_cves)
                chosen_packages.add(pkg)

        overall_risk, notes = self.risk_scorer.score_plan(selected_candidates)
        if shared_deps:
            notes.append(
                f"Detected shared choke-point dependencies: {', '.join(shared_deps)}. "
                "Remediating them at the root resolves multiple downstream vulnerabilities."
            )

        notes.append(
            f"Optimized deterministic plan addresses {len(covered_cves)} vulnerabilities across {len(chosen_packages)} package(s)."
        )

        return MinimalFixPlan(
            plan_id=plan_id,
            project_id=target_project_id,
            scan_id=target_scan_id,
            total_vulnerabilities_addressed=len(covered_cves),
            total_packages_modified=len(chosen_packages),
            overall_breaking_risk_score=overall_risk,
            recommended_candidates=selected_candidates,
            shared_dependencies_detected=shared_deps,
            tradeoff_notes=notes,
        )
