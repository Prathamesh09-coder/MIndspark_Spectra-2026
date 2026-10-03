"""Candidate Fix Generator for discovered vulnerabilities."""

from __future__ import annotations

import uuid
from typing import Any

from app.candidate.version_utils import (
    parse_semver,
    classify_semver_jump,
    calculate_breaking_risk_score,
)
from app.core.logging import get_logger
from app.models.domain import (
    RemediationCandidate,
    RemediationStrategy,
    SemVerImpact,
)

logger = get_logger("candidate_generator")


class CandidateGenerator:
    """Generates feasible candidate fixes for security findings."""

    def generate_candidates(
        self,
        finding: dict[str, Any] | Any,
        manifest_path: str = "",
        prefer_patch_only: bool = False,
    ) -> list[RemediationCandidate]:
        """Convenience method to generate candidates from either dict or Member2FindingContract."""
        if hasattr(finding, "model_dump"):
            payload = finding.model_dump()
        elif isinstance(finding, dict):
            payload = finding
        else:
            payload = dict(finding)
        return self.generate_candidates_for_finding(
            payload,
            manifest_path=manifest_path,
            prefer_patch_only=prefer_patch_only,
        )

    def generate_candidates_for_finding(
        self,
        finding: dict[str, Any],
        manifest_path: str = "",
        prefer_patch_only: bool = False,
    ) -> list[RemediationCandidate]:
        """Generate structured fix candidates for a specific vulnerability finding."""
        # Canonical Member 1/2 identity preservation
        project_id = finding.get("project_id") or "default-project"
        scan_id = finding.get("scan_id") or ""
        finding_id = finding.get("finding_id") or finding.get("id") or ""
        purl = finding.get("purl") or ""
        evidence_ids = list(finding.get("evidence_ids") or [])

        cve_id = finding.get("cve_id") or finding.get("vulnerability_id") or finding.get("id") or finding.get("name") or "CVE-UNKNOWN"
        package_name = finding.get("package") or finding.get("package_name") or purl or ""
        current_version = finding.get("version") or finding.get("package_version") or finding.get("current_version") or "UNKNOWN"
        ecosystem = finding.get("ecosystem") or self._detect_ecosystem(manifest_path)
        is_transitive = finding.get("is_transitive", False)
        dependents_count = finding.get("dependents_count", 1)
        evidence_source = finding.get("source") or finding.get("advisory_url") or "OWASP dep-scan security advisory"

        fixed_versions = finding.get("fixed_versions") or finding.get("fix_version") or []
        if isinstance(fixed_versions, str):
            fixed_versions = [v.strip() for v in fixed_versions.split(",") if v.strip()]

        candidates: list[RemediationCandidate] = []

        # RULE: Never invent a fixed version. If no evidence establishes a fixed version, target_version must be UNKNOWN
        if not fixed_versions or not fixed_versions[0]:
            # Generate mitigation / workaround candidate
            cand_id = f"cand-unk-{uuid.uuid4().hex[:8]}"
            candidates.append(
                RemediationCandidate(
                    id=cand_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    finding_id=finding_id,
                    purl=purl,
                    evidence_ids=evidence_ids,
                    cve_id=cve_id,
                    package_name=package_name,
                    ecosystem=ecosystem,
                    current_version=current_version,
                    target_version="UNKNOWN",
                    strategy=RemediationStrategy.MITIGATION,
                    semver_impact=SemVerImpact.UNKNOWN,
                    breaking_change_risk_score=0.5,
                    risk_factors=["No upstream fixed version reported in security advisory"],
                    manifest_path=manifest_path,
                    finding_addressed=f"{cve_id} in {package_name}",
                    evidence_source=evidence_source,
                    confidence=0.5,
                    fix_details={"action": "mitigation_needed", "status": "UNKNOWN"},
                )
            )
            return candidates

        for target_ver in fixed_versions:
            impact = classify_semver_jump(current_version, target_ver)
            risk_score, factors = calculate_breaking_risk_score(
                current_version,
                target_ver,
                is_transitive=is_transitive,
                dependents_count=dependents_count,
            )

            # Strategy classification
            if impact == SemVerImpact.PATCH:
                strat = RemediationStrategy.SAFE_PATCH
            elif impact == SemVerImpact.MINOR:
                strat = RemediationStrategy.MINOR_UPGRADE
            else:
                strat = RemediationStrategy.MAJOR_UPGRADE

            # 1. Primary Upgrade Candidate
            cand_id = f"cand-upg-{uuid.uuid4().hex[:8]}"
            candidates.append(
                RemediationCandidate(
                    id=cand_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    finding_id=finding_id,
                    purl=purl,
                    evidence_ids=evidence_ids,
                    cve_id=cve_id,
                    package_name=package_name,
                    ecosystem=ecosystem,
                    current_version=current_version,
                    target_version=target_ver,
                    strategy=strat,
                    semver_impact=impact,
                    breaking_change_risk_score=risk_score,
                    risk_factors=factors,
                    manifest_path=manifest_path,
                    finding_addressed=f"Vulnerability {cve_id} in {package_name}@{current_version}",
                    evidence_source=evidence_source,
                    confidence=0.95 if impact == SemVerImpact.PATCH else 0.85,
                    fix_details={"fixed_in": target_ver, "is_transitive": is_transitive},
                )
            )

            # 2. Transitive Override candidate if transitive
            if is_transitive:
                override_cand_id = f"cand-over-{uuid.uuid4().hex[:8]}"
                candidates.append(
                    RemediationCandidate(
                        id=override_cand_id,
                        project_id=project_id,
                        scan_id=scan_id,
                        finding_id=finding_id,
                        purl=purl,
                        evidence_ids=evidence_ids,
                        cve_id=cve_id,
                        package_name=package_name,
                        ecosystem=ecosystem,
                        current_version=current_version,
                        target_version=target_ver,
                        strategy=RemediationStrategy.OVERRIDE,
                        semver_impact=impact,
                        breaking_change_risk_score=min(risk_score + 0.1, 1.0),
                        risk_factors=[*factors, "Manifest override applied at root"],
                        manifest_path=manifest_path,
                        finding_addressed=f"Transitive vulnerability {cve_id} in {package_name}",
                        evidence_source=evidence_source,
                        confidence=0.80,
                        fix_details={"override_target": target_ver},
                    )
                )

            # 3. Direct Pin candidate
            pin_cand_id = f"cand-pin-{uuid.uuid4().hex[:8]}"
            candidates.append(
                RemediationCandidate(
                    id=pin_cand_id,
                    project_id=project_id,
                    scan_id=scan_id,
                    finding_id=finding_id,
                    purl=purl,
                    evidence_ids=evidence_ids,
                    cve_id=cve_id,
                    package_name=package_name,
                    ecosystem=ecosystem,
                    current_version=current_version,
                    target_version=target_ver,
                    strategy=RemediationStrategy.PIN,
                    semver_impact=impact,
                    breaking_change_risk_score=risk_score,
                    risk_factors=[*factors, "Direct exact version pinning"],
                    manifest_path=manifest_path,
                    finding_addressed=f"Exact pin for {cve_id} in {package_name}",
                    evidence_source=evidence_source,
                    confidence=0.90,
                    fix_details={"pin_version": target_ver},
                )
            )

        # 4. Replacement candidate if specified in finding metadata
        if "replacement_package" in finding:
            repl_pkg = finding["replacement_package"]
            repl_ver = finding.get("replacement_version", "1.0.0")
            candidates.append(
                RemediationCandidate(
                    id=f"cand-repl-{uuid.uuid4().hex[:8]}",
                    project_id=project_id,
                    scan_id=scan_id,
                    finding_id=finding_id,
                    purl=purl,
                    evidence_ids=evidence_ids,
                    cve_id=cve_id,
                    package_name=package_name,
                    ecosystem=ecosystem,
                    current_version=current_version,
                    target_version=repl_ver,
                    strategy=RemediationStrategy.REPLACEMENT,
                    semver_impact=SemVerImpact.MAJOR,
                    breaking_change_risk_score=0.75,
                    risk_factors=["Package replacement requires code migration"],
                    manifest_path=manifest_path,
                    finding_addressed=f"Replace deprecated {package_name} with {repl_pkg}",
                    evidence_source=evidence_source,
                    confidence=0.70,
                    fix_details={"replacement_package": repl_pkg, "replacement_version": repl_ver},
                )
            )

        if prefer_patch_only:
            patch_cands = [c for c in candidates if c.semver_impact == SemVerImpact.PATCH]
            if patch_cands:
                return patch_cands

        return candidates

    def _detect_ecosystem(self, manifest_path: str) -> str:
        """Infer ecosystem from manifest file name."""
        p = manifest_path.lower()
        if "package.json" in p or "package-lock.json" in p:
            return "npm"
        if "requirements" in p or "pyproject.toml" in p or "pipfile" in p:
            return "pip"
        if "pom.xml" in p:
            return "maven"
        if "go.mod" in p:
            return "golang"
        if "cargo.toml" in p:
            return "cargo"
        return "generic"
