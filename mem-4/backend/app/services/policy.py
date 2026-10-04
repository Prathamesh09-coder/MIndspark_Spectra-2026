"""Configurable policy evaluation over shared security contracts."""

from dataclasses import dataclass
from typing import Any

from app.schemas.policy import PolicyDecision, PolicyReason, PolicyResult
from app.schemas.security_diff import SecurityStateDiff
from app.schemas.security_state import SecurityState
from app.schemas.verification import VerificationResult


@dataclass(frozen=True)
class PolicyRules:
    critical_vulnerability: PolicyDecision | None = "BLOCK"
    known_exploited_vulnerability: PolicyDecision | None = "BLOCK"
    high_vulnerability: PolicyDecision | None = "REVIEW"
    new_critical_vulnerability: PolicyDecision | None = "BLOCK"
    new_high_vulnerability: PolicyDecision | None = "REVIEW"
    new_attack_path: PolicyDecision | None = "BLOCK"
    license_conflict: PolicyDecision | None = "REVIEW"
    verification_failure: PolicyDecision | None = "BLOCK"


class PolicyEngine:
    def __init__(self, rules: PolicyRules | None = None):
        self.rules = rules or PolicyRules()

    def evaluate(
        self,
        *,
        security_state: SecurityState | None = None,
        diff: SecurityStateDiff | None = None,
        verification: VerificationResult | str | None = None,
    ) -> PolicyResult:
        reasons: list[PolicyReason] = []
        current_findings = (
            list(security_state.vulnerabilities.findings)
            if security_state is not None
            else self._diff_current_findings(diff)
        )
        new_findings = list(diff.vulnerabilities.new) if diff is not None else []

        for finding in current_findings:
            if not _active(finding):
                continue
            severity = str(_value(finding, "severity", "")).upper()
            vulnerability_id = _value(finding, "vulnerability_id")
            package_id = _value(finding, "package_id")
            if severity == "CRITICAL":
                self._add(reasons, "critical_vulnerability", "Critical vulnerability is present.", vulnerability_id, package_id)
            if _known_exploited(finding):
                self._add(reasons, "known_exploited_vulnerability", "Known exploited vulnerability is present.", vulnerability_id, package_id)
            if severity == "HIGH":
                self._add(reasons, "high_vulnerability", "High severity vulnerability is present.", vulnerability_id, package_id)

        for finding in new_findings:
            if not _active(finding):
                continue
            severity = str(_value(finding, "severity", "")).upper()
            vulnerability_id = _value(finding, "vulnerability_id")
            package_id = _value(finding, "package_id")
            if severity == "CRITICAL":
                self._add(reasons, "new_critical_vulnerability", "New critical vulnerability was introduced.", vulnerability_id, package_id)
            elif severity == "HIGH":
                self._add(reasons, "new_high_vulnerability", "New high severity vulnerability was introduced.", vulnerability_id, package_id)

        if diff is not None:
            for path in diff.attack_paths.added:
                self._add(
                    reasons,
                    "new_attack_path",
                    f"New attack path {_value(path, 'path_id', 'unknown')} was introduced.",
                )
            for issue in diff.licenses.new_issues:
                self._add(
                    reasons,
                    "license_conflict",
                    "A license conflict is present.",
                    package_id=_value(issue, "package_id"),
                )

        failed_checks = self._failed_checks(diff, verification)
        if failed_checks:
            self._add(
                reasons,
                "verification_failure",
                f"Verification failed: {', '.join(failed_checks)}.",
            )

        decision = max(
            (reason.decision for reason in reasons),
            key={"PASS": 0, "REVIEW": 1, "BLOCK": 2}.get,
            default="PASS",
        )
        return PolicyResult(decision=decision, reasons=reasons)

    def _add(
        self,
        reasons: list[PolicyReason],
        rule: str,
        message: str,
        vulnerability_id: str | None = None,
        package_id: str | None = None,
    ) -> None:
        action = getattr(self.rules, rule)
        if action in {"BLOCK", "REVIEW"}:
            reasons.append(
                PolicyReason(
                    rule=rule,
                    decision=action,
                    message=message,
                    vulnerability_id=vulnerability_id,
                    package_id=package_id,
                )
            )

    @staticmethod
    def _diff_current_findings(diff: SecurityStateDiff | None) -> list[dict[str, Any]]:
        if diff is None:
            return []
        return list(diff.vulnerabilities.new) + list(diff.vulnerabilities.unchanged)

    @staticmethod
    def _failed_checks(
        diff: SecurityStateDiff | None,
        verification: VerificationResult | str | None,
    ) -> list[str]:
        status = verification if isinstance(verification, str) else getattr(verification, "status", None)
        failed = []
        if status == "VERIFICATION_FAILED":
            failed.append(status)
        if diff is not None:
            checks = diff.verification
            failed.extend(
                f"{name}={value}"
                for name, value in (
                    ("build", checks.build),
                    ("tests", checks.tests),
                    ("owasp_rescan", checks.owasp_rescan),
                )
                if str(value).strip().upper() != "PASS"
            )
        return failed


def _value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _active(finding: Any) -> bool:
    return str(_value(finding, "status", "OPEN")).upper() not in {"RESOLVED", "IGNORED"}


def _known_exploited(finding: Any) -> bool:
    return _value(finding, "known_exploited", False) is True
