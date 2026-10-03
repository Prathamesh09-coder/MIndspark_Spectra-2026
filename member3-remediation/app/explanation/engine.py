"""Evidence-grounded explanation engine for remediation plans."""

from __future__ import annotations

from app.models.domain import (
    RemediationCandidate,
    RemediationExplanation,
    RemediationStrategy,
    SemVerImpact,
)


class RemediationExplanationEngine:
    """Produces human-readable, evidence-backed explanations for remediation candidates."""

    def explain(
        self,
        candidate: RemediationCandidate,
        context_notes: list[str] | None = None,
    ) -> RemediationExplanation:
        """Generate structured explanation, verification steps, and rollback instructions."""
        pkg = candidate.package_name
        curr = candidate.current_version
        target = candidate.target_version
        cve = candidate.cve_id

        summary = f"Upgrade {pkg} from {curr} to {target} to resolve {cve}."

        why_parts = [
            f"{cve} affects {pkg}@{curr}.",
            f"Upstream release {target} contains security patch fixing the vulnerability.",
        ]
        if candidate.strategy == RemediationStrategy.SAFE_PATCH:
            why_parts.append("A patch-level bump was chosen to maximize compatibility and minimize regression risk.")
        elif candidate.strategy in (RemediationStrategy.OVERRIDE, RemediationStrategy.WORKAROUND_CONFIG):
            why_parts.append(f"{pkg} is pulled in transitively; a root override or constraint was generated.")
        elif candidate.strategy == RemediationStrategy.MAJOR_UPGRADE:
            why_parts.append("A major release was required as the vulnerability is only fixed in subsequent major lines.")

        potential_breakages = list(candidate.risk_factors)
        if not potential_breakages:
            if candidate.semver_impact == SemVerImpact.PATCH:
                potential_breakages.append("Minimal risk; internal implementation changes only.")
            else:
                potential_breakages.append("Review public API changes and changelog.")

        verification_steps = self._generate_verification_steps(candidate.ecosystem, pkg, target)
        rollback_guidance = (
            f"If regressions occur, revert the change in {candidate.manifest_path or 'manifest'} "
            f"back to version {curr} or restore from the .bak file created by FixPilot."
        )

        evidence_sources = [
            f"OWASP dep-scan security advisory for {cve}",
            f"{candidate.ecosystem.upper()} package registry metadata for {pkg}",
        ]
        if context_notes:
            evidence_sources.extend(context_notes)

        return RemediationExplanation(
            candidate_id=candidate.id,
            cve_id=cve,
            package_name=pkg,
            summary=summary,
            why_this_fix=" ".join(why_parts),
            potential_breakages=potential_breakages,
            verification_steps=verification_steps,
            rollback_guidance=rollback_guidance,
            evidence_sources=evidence_sources,
        )

    def _generate_verification_steps(self, ecosystem: str, pkg: str, target: str) -> list[str]:
        eco = (ecosystem or "").lower()
        if "npm" in eco or "node" in eco:
            return [
                "Run `npm test` or `yarn test` to verify test suite passes.",
                f"Verify installed version via `npm ls {pkg}`.",
                "Execute integration test suite in staging environment.",
            ]
        if "pip" in eco or "python" in eco:
            return [
                "Run `pytest` to execute test suite.",
                f"Verify version: `python -c 'import {pkg}; print({pkg}.__version__)'`.",
                "Verify lockfile consistency.",
            ]
        if "maven" in eco or "java" in eco:
            return [
                "Run `mvn clean test` to build and verify tests.",
                f"Run `mvn dependency:tree -Dincludes={pkg}` to verify resolution.",
            ]
        if "go" in eco:
            return [
                "Run `go test ./...` to verify package build and tests.",
                "Run `go mod tidy` to prune dependencies.",
            ]
        if "cargo" in eco or "rust" in eco:
            return [
                "Run `cargo test` to compile and test.",
                "Run `cargo check` for syntax and type safety.",
            ]
        return ["Run test suite and check CI build logs."]
