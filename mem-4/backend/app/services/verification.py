"""Orchestrate existing verification services without duplicating their logic."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from uuid import uuid4

from app.schemas.security_diff import (
    ReachabilityDiff,
    SecurityStateDiff,
    VerificationChecks,
)
from app.schemas.security_state import EvidenceState, SecurityState
from app.schemas.verification import OWASPRescanResult, VerificationResult
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.regression import RegressionService
from app.services.security_diff import BeforeAfterDiffService
from app.services.verification_engine import VerificationEngine
from app.services.verification_adapters import (
    ExecutionResultProvider,
    FixPilotPatchProvider,
    OwaspResultProvider,
    SecurityStateProvider,
)


class VerificationService:
    def __init__(
        self,
        *,
        sandbox,
        patch_applier: FixPilotPatchProvider,
        workspace_stager: Callable[[Path, Path], None],
        build_service: ExecutionResultProvider,
        test_service: ExecutionResultProvider,
        owasp_service: OwaspResultProvider,
        security_state_provider: SecurityStateProvider | None = None,
        diff_service: BeforeAfterDiffService | None = None,
        regression_service: RegressionService | None = None,
        verification_engine: VerificationEngine | None = None,
    ):
        self.sandbox = sandbox
        self.patch_applier = patch_applier
        self.workspace_stager = workspace_stager
        self.build_service = build_service
        self.test_service = test_service
        self.owasp_service = owasp_service
        self.security_state_provider = security_state_provider
        self.diff_service = diff_service or BeforeAfterDiffService()
        self.regression_service = regression_service or RegressionService()
        self.verification_engine = verification_engine or VerificationEngine()

    def verify(
        self,
        *,
        project: Path,
        before_state: SecurityState,
        verification_id: str,
        project_id: str,
        fix_id: str,
        target_vulnerability_id: str,
        diff_id: str,
        sbom: Path | None = None,
    ) -> VerificationResult:
        started_at = datetime.now(timezone.utc)
        workspace = self.sandbox.create_workspace()
        try:
            self.workspace_stager(project, workspace)
            patch_applied = self.patch_applier(workspace, fix_id)
            build_result = self.build_service.run(workspace)
            test_result = self.test_service.run(workspace)
            owasp_result = self.owasp_service.scan(workspace, sbom=sbom)

            after_state = self._after_state(
                owasp_result,
                before_state,
                project_id=project_id,
            )
            diff = self._calculate_diff(
                before_state,
                after_state,
                build_status=build_result.status,
                test_status=test_result.status,
                owasp_status=owasp_result.status,
            )
            regressions = self.regression_service.detect(diff)
            return self.verification_engine.evaluate(
                verification_id=verification_id,
                project_id=project_id,
                fix_id=fix_id,
                patch_applied=patch_applied,
                build=build_result,
                tests=test_result,
                owasp_rescan=owasp_result,
                before_state=before_state,
                after_state=after_state,
                diff=diff,
                diff_id=diff_id,
                target_vulnerability_id=target_vulnerability_id,
                regressions=regressions,
                started_at=started_at,
            )
        finally:
            self.sandbox.cleanup(workspace)

    def _after_state(
        self,
        owasp_result: OWASPRescanResult,
        before_state: SecurityState,
        *,
        project_id: str,
    ) -> SecurityState:
        if self.security_state_provider is not None:
            return self.security_state_provider.after_state(project_id)

        scan_id = str(uuid4())
        if owasp_result.status == "PASS" and owasp_result.raw_result is not None:
            return OwaspNormalizer.normalize(
                owasp_result.raw_result,
                project_id=project_id,
                scan_id=scan_id,
            )

        evidence = EvidenceState(source_scan_id=scan_id)
        if hasattr(before_state, "model_copy"):
            return before_state.model_copy(
                update={"state_id": str(uuid4()), "scan_id": scan_id, "status": "ERROR", "evidence": evidence}
            )
        return before_state.copy(
            update={"state_id": str(uuid4()), "scan_id": scan_id, "status": "ERROR", "evidence": evidence}
        )

    def _calculate_diff(
        self,
        before: SecurityState,
        after: SecurityState,
        *,
        build_status: str,
        test_status: str,
        owasp_status: str,
    ) -> SecurityStateDiff:
        return SecurityStateDiff(
            before_state_id=before.state_id,
            after_state_id=after.state_id,
            dependencies=self.diff_service.compare_dependencies(before, after),
            vulnerabilities=self.diff_service.compare_vulnerabilities(before, after),
            reachability=ReachabilityDiff(),
            attack_paths=self.diff_service.compare_attack_paths(before, after),
            licenses=self.diff_service.compare_licenses(before, after),
            risk=self.diff_service.compare_risk(before, after),
            verification=VerificationChecks(
                build=build_status,
                tests=test_status,
                owasp_rescan=owasp_status,
            ),
        )
