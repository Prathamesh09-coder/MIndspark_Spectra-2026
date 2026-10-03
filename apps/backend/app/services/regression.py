"""Deterministic regression rules over an existing before/after diff."""

from dataclasses import dataclass

from app.schemas.security_diff import Regression, SecurityStateDiff


@dataclass(frozen=True)
class RegressionRules:
    critical_vulnerability: bool = True
    high_vulnerability: bool = True
    new_attack_path: bool = True
    new_license_conflict: bool = True
    build_failure: bool = True
    test_failure: bool = True
    owasp_failure: bool = True


class RegressionService:
    def __init__(self, rules: RegressionRules | None = None):
        self.rules = rules or RegressionRules()

    def detect(self, diff: SecurityStateDiff) -> list[Regression]:
        reasons: list[Regression] = []

        for finding in diff.vulnerabilities.new:
            severity = str(finding.get("severity", "")).upper()
            if severity == "CRITICAL" and self.rules.critical_vulnerability:
                reasons.append(
                    Regression(
                        type="NEW_CRITICAL_VULNERABILITY",
                        severity=severity,
                        package_id=finding.get("package_id"),
                        description=(
                            f"New critical vulnerability {finding.get('vulnerability_id', 'unknown')} "
                            "was introduced."
                        ),
                    )
                )
            elif severity == "HIGH" and self.rules.high_vulnerability:
                reasons.append(
                    Regression(
                        type="NEW_HIGH_VULNERABILITY",
                        severity=severity,
                        package_id=finding.get("package_id"),
                        description=(
                            f"New high vulnerability {finding.get('vulnerability_id', 'unknown')} "
                            "was introduced."
                        ),
                    )
                )

        if self.rules.new_attack_path:
            reasons.extend(
                Regression(
                    type="NEW_ATTACK_PATH",
                    description=f"New attack path {path.get('path_id', 'unknown')} was introduced.",
                )
                for path in diff.attack_paths.added
            )

        if self.rules.new_license_conflict:
            reasons.extend(
                Regression(
                    type="NEW_LICENSE_CONFLICT",
                    package_id=issue.get("package_id"),
                    description=f"A new license conflict was introduced for {issue.get('package_id', 'unknown')}.",
                )
                for issue in diff.licenses.new_issues
            )

        checks = diff.verification
        for enabled, status, reason_type, label in (
            (self.rules.build_failure, checks.build, "BUILD_FAILURE", "Build"),
            (self.rules.test_failure, checks.tests, "TEST_FAILURE", "Tests"),
            (self.rules.owasp_failure, checks.owasp_rescan, "OWASP_VERIFICATION_FAILURE", "OWASP verification"),
        ):
            if enabled and status.strip().upper() != "PASS":
                reasons.append(
                    Regression(
                        type=reason_type,
                        description=f"{label} did not pass (status: {status}).",
                    )
                )

        return reasons
