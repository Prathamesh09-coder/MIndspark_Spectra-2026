"""Comprehensive vulnerability report diff comparator and regression awareness engine."""

from __future__ import annotations

from typing import Any
from app.models.domain import (
    RegressionDetail,
    RegressionType,
    VulnerabilityDiff,
    VulnerabilityStatus,
)

SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 7.0,
    "MEDIUM": 4.0,
    "LOW": 1.0,
    "UNKNOWN": 2.0,
}


class SimulationComparator:
    """Compares baseline vs post-remediation security and architecture metrics."""

    def compare(
        self,
        baseline: dict[str, Any] | list[dict],
        post: dict[str, Any] | list[dict],
    ) -> tuple[
        list[VulnerabilityDiff],
        list[VulnerabilityDiff],
        list[VulnerabilityDiff],
        list[RegressionDetail],
        float,
        str,
        float,
        int,
        str,
    ]:
        """Perform comprehensive before/after comparison."""
        if isinstance(baseline, list):
            baseline = {"findings": baseline}
        if isinstance(post, list):
            post = {"findings": post}

        baseline_findings = baseline.get("findings", [])
        post_findings = post.get("findings", [])

        base_map = {self._finding_key(f): f for f in baseline_findings}
        post_map = {self._finding_key(f): f for f in post_findings}

        resolved: list[VulnerabilityDiff] = []
        new_regressions: list[VulnerabilityDiff] = []
        persisting: list[VulnerabilityDiff] = []
        detected_regressions: list[RegressionDetail] = []

        # 1. Vulnerability Diff
        for key, f in base_map.items():
            if key not in post_map:
                resolved.append(
                    VulnerabilityDiff(
                        cve_id=f.get("id") or f.get("cve_id") or "UNKNOWN",
                        package=f.get("package") or f.get("package_name") or "",
                        version=str(f.get("version") or f.get("package_version") or ""),
                        status=VulnerabilityStatus.RESOLVED,
                        severity=str(f.get("severity") or "MEDIUM").upper(),
                        cvss_score=f.get("cvss_score"),
                        description=str(f.get("description") or ""),
                        reachability=str(f.get("reachability") or "UNKNOWN"),
                        attack_paths_count=int(f.get("attack_paths_count") or 0),
                        blast_radius_score=float(f.get("blast_radius_score") or 0.0),
                    )
                )
            else:
                persisting.append(
                    VulnerabilityDiff(
                        cve_id=f.get("id") or f.get("cve_id") or "UNKNOWN",
                        package=f.get("package") or f.get("package_name") or "",
                        version=str(f.get("version") or f.get("package_version") or ""),
                        status=VulnerabilityStatus.PERSISTING,
                        severity=str(f.get("severity") or "MEDIUM").upper(),
                        cvss_score=f.get("cvss_score"),
                        description=str(f.get("description") or ""),
                        reachability=str(f.get("reachability") or "UNKNOWN"),
                        attack_paths_count=int(f.get("attack_paths_count") or 0),
                        blast_radius_score=float(f.get("blast_radius_score") or 0.0),
                    )
                )

        for key, f in post_map.items():
            if key not in base_map:
                diff_entry = VulnerabilityDiff(
                    cve_id=f.get("id") or f.get("cve_id") or "UNKNOWN",
                    package=f.get("package") or f.get("package_name") or "",
                    version=str(f.get("version") or f.get("package_version") or ""),
                    status=VulnerabilityStatus.NEW_REGRESSION,
                    severity=str(f.get("severity") or "MEDIUM").upper(),
                    cvss_score=f.get("cvss_score"),
                    description=str(f.get("description") or ""),
                    reachability=str(f.get("reachability") or "UNKNOWN"),
                    attack_paths_count=int(f.get("attack_paths_count") or 0),
                    blast_radius_score=float(f.get("blast_radius_score") or 0.0),
                )
                new_regressions.append(diff_entry)
                # Case 2: New CVE introduced -> REGRESSION
                detected_regressions.append(
                    RegressionDetail(
                        regression_type=RegressionType.NEW_VULNERABILITY,
                        message=f"Candidate introduced new vulnerability {diff_entry.cve_id} in {diff_entry.package}",
                        severity=diff_entry.severity,
                        details={"cve_id": diff_entry.cve_id, "package": diff_entry.package},
                    )
                )

        # 2. License Regression Check (Case 3)
        base_licenses = set(baseline.get("licenses", []))
        post_licenses = set(post.get("licenses", []))
        new_licenses = post_licenses - base_licenses
        restricted = {"GPL-3.0", "AGPL-3.0", "SSPL", "Commons-Clause"}
        for lic in new_licenses:
            if lic in restricted or "GPL" in lic:
                detected_regressions.append(
                    RegressionDetail(
                        regression_type=RegressionType.LICENSE_VIOLATION,
                        message=f"Candidate introduced copyleft license violation: {lic}",
                        severity="CRITICAL",
                        details={"license": lic},
                    )
                )

        # 3. Build Status Check (Case 4)
        build_status = post.get("build_status", "PASS")
        if build_status == "FAIL":
            detected_regressions.append(
                RegressionDetail(
                    regression_type=RegressionType.BUILD_FAILURE,
                    message="Candidate broke project build or unit test suite compilation",
                    severity="CRITICAL",
                    details={"build_error": post.get("build_error", "")},
                )
            )

        # 4. Attack Paths Check (Case 5)
        base_paths = baseline.get("attack_paths_count", 0)
        post_paths = post.get("attack_paths_count", 0)
        attack_paths_delta = post_paths - base_paths
        if attack_paths_delta > 0:
            detected_regressions.append(
                RegressionDetail(
                    regression_type=RegressionType.NEW_ATTACK_PATH,
                    message=f"Candidate introduced {attack_paths_delta} new exploitable attack paths",
                    severity="HIGH",
                    details={"paths_delta": attack_paths_delta},
                )
            )

        # 5. Blast Radius Check (Case 6)
        base_radius = baseline.get("blast_radius_score", 0.0)
        post_radius = post.get("blast_radius_score", 0.0)
        blast_radius_delta = round(post_radius - base_radius, 2)
        if blast_radius_delta > 0.15:
            detected_regressions.append(
                RegressionDetail(
                    regression_type=RegressionType.INCREASED_BLAST_RADIUS,
                    message=f"Candidate increased blast radius score by {blast_radius_delta}",
                    severity="MEDIUM",
                    details={"blast_radius_delta": blast_radius_delta},
                )
            )

        # 6. Reachability Check (Case 7)
        base_reachability = baseline.get("reachability", "UNREACHABLE")
        post_reachability = post.get("reachability", "UNREACHABLE")
        reachability_status = "STABLE"
        if base_reachability in ("UNREACHABLE", "UNKNOWN") and post_reachability in ("DIRECT_CALL", "REACHABLE"):
            reachability_status = "WORSE"
            detected_regressions.append(
                RegressionDetail(
                    regression_type=RegressionType.WORSE_REACHABILITY,
                    message=f"Vulnerability became directly reachable via active execution path",
                    severity="HIGH",
                    details={"from": base_reachability, "to": post_reachability},
                )
            )
        elif base_reachability in ("DIRECT_CALL", "REACHABLE") and post_reachability == "UNREACHABLE":
            reachability_status = "IMPROVED"

        # 7. Net Risk Score
        base_score = sum(SEVERITY_WEIGHTS.get(f.get("severity", "MEDIUM").upper(), 2.0) for f in baseline_findings)
        post_score = sum(SEVERITY_WEIGHTS.get(f.get("severity", "MEDIUM").upper(), 2.0) for f in post_findings)

        if base_score > 0:
            reduction = max(0.0, min(100.0, ((base_score - post_score) / base_score) * 100.0))
        else:
            reduction = 100.0 if not post_findings else 0.0

        return (
            resolved,
            new_regressions,
            persisting,
            detected_regressions,
            round(reduction, 2),
            build_status,
            blast_radius_delta,
            attack_paths_delta,
            reachability_status,
        )

    def _finding_key(self, finding: dict) -> str:
        cve = finding.get("id") or finding.get("cve_id") or ""
        pkg = finding.get("package") or finding.get("package_name") or ""
        return f"{cve}:{pkg}"
