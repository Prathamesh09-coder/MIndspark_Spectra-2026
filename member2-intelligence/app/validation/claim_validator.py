"""ClaimValidator — Deterministic checks against individual AI assertions."""

from __future__ import annotations

import re
from app.schemas.ai_response import AIClaim
from app.schemas.enums import ReachabilityStatus, ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.validation import CheckResult


class ClaimValidator:
    """Verifies individual claims made by the LLM analyst against factual evidence."""

    def validate_cve_claim(self, claim: AIClaim, valid_cves: set[str]) -> CheckResult:
        """Reject invented or hallucinated CVEs."""
        cited_cves = set(re.findall(r"CVE-\d{4}-\d{4,7}", claim.statement, re.IGNORECASE))
        for cve in cited_cves:
            if cve.upper() not in valid_cves:
                return CheckResult(
                    check_name="cve_grounding",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=f"Invented CVE cited: {cve}",
                    rejection_reason=f"CVE {cve} does not exist in ingested scan findings.",
                )
        return CheckResult(check_name="cve_grounding", passed=True)

    def validate_exploitation_claim(self, claim: AIClaim) -> CheckResult:
        """Reject unauthorized claims of runtime exploitation from static analysis."""
        forbidden_patterns = [
            r"runtime exploitation (?:has been )?confirmed",
            r"exploitation confirmed",
            r"actively being exploited in runtime",
            r"exploit confirmed",
        ]
        for pattern in forbidden_patterns:
            if re.search(pattern, claim.statement, re.IGNORECASE):
                return CheckResult(
                    check_name="exploitation_claim_bounds",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=claim.statement,
                    rejection_reason="Claimed runtime exploitation confirmed from static analysis alone.",
                )
        return CheckResult(check_name="exploitation_claim_bounds", passed=True)

    def validate_reachability_claim(
        self,
        claim: AIClaim,
        deterministic_status: ReachabilityStatus,
    ) -> CheckResult:
        """Reject model overriding deterministic reachability or manufacturing certainty from UNKNOWN."""
        if deterministic_status in (ReachabilityStatus.UNKNOWN, ReachabilityStatus.UNAVAILABLE):
            if re.search(r"\b(is definitely reachable|confirmed reachable|proven reachable)\b", claim.statement, re.IGNORECASE):
                return CheckResult(
                    check_name="reachability_fidelity",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=claim.statement,
                    rejection_reason="Model claimed confirmed reachability while deterministic state is UNKNOWN.",
                )
        return CheckResult(check_name="reachability_fidelity", passed=True)

    def validate_remediation_claim(
        self,
        claim: AIClaim,
        known_fixed_versions: list[str],
    ) -> CheckResult:
        """Reject invented version upgrades not supported by evidence."""
        # Find any mentioned version strings like 'version 2.1.5' or 'upgrade to 2.1.5'
        version_mentions = re.findall(r"(?:version|to)\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", claim.statement, re.IGNORECASE)
        if not known_fixed_versions and version_mentions:
            return CheckResult(
                check_name="remediation_version_grounding",
                passed=False,
                status=ValidationStatus.REJECTED_CLAIM,
                details=claim.statement,
                rejection_reason=f"Model suggested fix version(s) {version_mentions} without supporting fixed_version evidence.",
            )

        for ver in version_mentions:
            if known_fixed_versions and ver not in known_fixed_versions:
                return CheckResult(
                    check_name="remediation_version_grounding",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=claim.statement,
                    rejection_reason=f"Model invented remediation version {ver} not found in known fixed versions {known_fixed_versions}.",
                )

        return CheckResult(check_name="remediation_version_grounding", passed=True)
