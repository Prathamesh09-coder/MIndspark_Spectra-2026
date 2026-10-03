"""SecurityValidator — Structural cross-checking against deterministic scan facts."""

from __future__ import annotations

from app.schemas.enums import ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.validation import CheckResult


class SecurityValidator:
    """Verifies that the AI response honors deterministic finding parameters."""

    def validate_finding_alignment(
        self,
        finding: FindingBase,
        response_summary: str,
    ) -> list[CheckResult]:
        """Verify package name and vulnerability ID are accurately reflected."""
        results: list[CheckResult] = []

        # Package name check
        if finding.package_name and finding.package_name.lower() not in response_summary.lower():
            results.append(
                CheckResult(
                    check_name="package_name_alignment",
                    passed=False,
                    status=ValidationStatus.WARNING,
                    details=f"Package {finding.package_name} not clearly mentioned in summary.",
                )
            )
        else:
            results.append(CheckResult(check_name="package_name_alignment", passed=True))

        # Vulnerability ID check
        if finding.vulnerability_id.lower() not in response_summary.lower():
            results.append(
                CheckResult(
                    check_name="vulnerability_id_alignment",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=f"Vulnerability {finding.vulnerability_id} missing from response summary.",
                    rejection_reason=f"Model failed to address the required vulnerability {finding.vulnerability_id}.",
                )
            )
        else:
            results.append(CheckResult(check_name="vulnerability_id_alignment", passed=True))

        return results
