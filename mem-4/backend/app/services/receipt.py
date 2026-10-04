"""Convert completed verification evidence into the TrustReceipt contract."""

from uuid import uuid4

from app.schemas.fix import Fix
from app.schemas.receipt import ReceiptFinding, TrustReceipt
from app.schemas.security_diff import Regression, SecurityStateDiff
from app.schemas.security_state import SecurityState
from app.schemas.verification import VerificationResult


class ReceiptService:
    def generate(
        self,
        *,
        verification: VerificationResult,
        fix: Fix,
        before_state: SecurityState,
        after_state: SecurityState,
        diff: SecurityStateDiff,
        regressions: list[Regression] | None = None,
    ) -> TrustReceipt:
        original_finding = next(
            (
                finding
                for finding in before_state.vulnerabilities.findings
                if _matches_package(finding.package_id, finding.package, fix)
                and finding.version == fix.from_version
            ),
            next(
                (
                    finding
                    for finding in before_state.vulnerabilities.findings
                    if _matches_package(finding.package_id, finding.package, fix)
                ),
                None,
            ),
        )
        applied_package = next(
            (
                package
                for package in after_state.dependencies.packages
                if _matches_package(package.package_id, package.name, fix)
            ),
            None,
        )
        regression_reasons = regressions if regressions is not None else diff.regressions
        evidence_ids = list(
            dict.fromkeys(before_state.evidence.evidence_ids + after_state.evidence.evidence_ids)
        )

        return TrustReceipt(
            receipt_id=str(uuid4()),
            verification_id=verification.verification_id,
            project_id=verification.project_id,
            scan_id_before=before_state.scan_id,
            scan_id_after=after_state.scan_id,
            timestamp=verification.completed_at,
            finding=ReceiptFinding(
                vulnerability_id=(original_finding.vulnerability_id if original_finding else None),
                package=fix.package,
                original_version=fix.from_version,
                fixed_version=(applied_package.version if applied_package else fix.to_version),
                recommended_version=fix.to_version,
            ),
            original_risk=before_state.risk.overall,
            final_risk=after_state.risk.overall,
            files_changed=[change.path for change in fix.files_changed],
            build_status=verification.build.status,
            tests_status=verification.tests.status,
            owasp_rescan_status=verification.owasp_rescan.status,
            vulnerabilities_before=before_state.vulnerabilities.total,
            vulnerabilities_after=after_state.vulnerabilities.total,
            attack_paths_before=before_state.attack_paths.total,
            attack_paths_after=after_state.attack_paths.total,
            regressions=[
                f"{reason.type}: {reason.description}"
                for reason in regression_reasons
            ],
            evidence_ids=evidence_ids,
            verification_status=verification.status,
        )


def _matches_package(package_id: str, package: str, fix: Fix) -> bool:
    return package_id == fix.package_id or package.casefold() == fix.package.casefold()
