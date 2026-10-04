"""Combine verification evidence into the existing result contract."""

from datetime import datetime, timezone

from app.schemas.security_diff import Regression, SecurityStateDiff
from app.schemas.security_state import SecurityState
from app.schemas.verification import (
    ExecutionResult,
    OWASPRescanResult,
    VerificationConditions,
    VerificationResult,
)


class VerificationEngine:
    def evaluate(
        self,
        *,
        verification_id: str,
        project_id: str,
        fix_id: str,
        patch_applied: bool,
        build: ExecutionResult,
        tests: ExecutionResult,
        owasp_rescan: OWASPRescanResult,
        before_state: SecurityState,
        after_state: SecurityState,
        diff: SecurityStateDiff,
        diff_id: str,
        target_vulnerability_id: str,
        regressions: list[Regression],
        started_at: datetime | None = None,
    ) -> VerificationResult:
        started = started_at or datetime.now(timezone.utc)
        build_passed = build.status == "PASS"
        tests_passed = tests.status == "PASS"
        owasp_passed = owasp_rescan.status == "PASS"
        target_existed = any(
            finding.vulnerability_id == target_vulnerability_id
            for finding in before_state.vulnerabilities.findings
        )
        target_resolved = target_existed and any(
            finding.get("vulnerability_id") == target_vulnerability_id
            for finding in diff.vulnerabilities.resolved
        )
        security_regressions = [
            reason
            for reason in regressions
            if reason.type
            not in {
                "BUILD_FAILURE",
                "TEST_FAILURE",
                "OWASP_VERIFICATION_FAILURE",
            }
        ]

        if not patch_applied or not build_passed or not tests_passed or not owasp_passed:
            status = "VERIFICATION_FAILED"
        elif security_regressions:
            status = "REGRESSION_DETECTED"
        elif not target_resolved:
            status = "FIX_APPLIED_NOT_VERIFIED"
        else:
            status = "VERIFIED_FIXED"

        return VerificationResult(
            verification_id=verification_id,
            project_id=project_id,
            fix_id=fix_id,
            started_at=started,
            completed_at=datetime.now(timezone.utc),
            patch_applied=patch_applied,
            build=build,
            tests=tests,
            owasp_rescan=owasp_rescan,
            before_state_id=before_state.state_id,
            after_state_id=after_state.state_id,
            diff_id=diff_id,
            conditions=VerificationConditions(
                patch_applied=patch_applied,
                build_passed=build_passed,
                tests_passed=tests_passed,
                owasp_rescan_passed=owasp_passed,
                vulnerability_resolved=target_resolved,
                no_unacceptable_regression=not security_regressions,
            ),
            status=status,
        )
