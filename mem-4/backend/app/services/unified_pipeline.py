"""Canonical Unified End-to-End Pipeline.

Executes the full ChainGuard workflow across all 4 authoritative boundaries:
SCAN (Member 1) -> INTELLIGENCE (Member 2) -> REMEDIATION (Member 3) -> PATCH (FixPilot) -> VERIFY (Member 4) -> RECEIPT (Member 4)
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

import sys
MEM3_PATH = Path(__file__).parents[4] / "member3-remediation"
if str(MEM3_PATH) not in sys.path:
    sys.path.insert(0, str(MEM3_PATH))

from chainguard.remediation.fixpilot import FixPilot
from chainguard.remediation.models import MinimalFixPlan, RemediationCandidate
from chainguard.verification.adapter import Member3VerificationAdapter

from app.schemas.fix import Fix
from app.schemas.receipt import TrustReceipt
from app.schemas.security_diff import SecurityStateDiff
from app.schemas.security_state import SecurityState
from app.schemas.verification import ExecutionResult, OWASPRescanResult, VerificationResult
from app.services.receipt import ReceiptService
from app.services.regression import RegressionService
from app.services.sandbox import SandboxService
from app.services.security_diff import BeforeAfterDiffService
from app.services.verification import VerificationService
from app.services.verification_engine import VerificationEngine


@dataclass(frozen=True)
class PipelineExecutionResult:
    verification: VerificationResult
    receipt: TrustReceipt
    diff: SecurityStateDiff
    before_state: SecurityState
    after_state: SecurityState
    fixes: list[Fix]


class UnifiedSecurityPipeline:
    """Production orchestrator wiring Member 1 -> Member 2 -> Member 3 -> Member 4."""

    def __init__(
        self,
        *,
        sandbox: SandboxService | None = None,
        verification_engine: VerificationEngine | None = None,
        diff_service: BeforeAfterDiffService | None = None,
        regression_service: RegressionService | None = None,
        receipt_service: ReceiptService | None = None,
    ) -> None:
        self.sandbox = sandbox or SandboxService()
        self.diff_service = diff_service or BeforeAfterDiffService()
        self.regression_service = regression_service or RegressionService()
        self.verification_engine = verification_engine or VerificationEngine()
        self.receipt_service = receipt_service or ReceiptService()
        self.m3_adapter = Member3VerificationAdapter()

    def run_pipeline(
        self,
        *,
        project_path: Path,
        project_id: str,
        scan_id: str,
        remediation_candidate: RemediationCandidate,
        build_provider: Any,
        test_provider: Any,
        owasp_rescan_provider: Any,
        verification_id: str | None = None,
        diff_id: str | None = None,
        workspace_stager: Callable[[Path, Path], None] | None = None,
    ) -> PipelineExecutionResult:
        ver_id = verification_id or f"verif-{uuid4().hex[:8]}"
        d_id = diff_id or f"diff-{uuid4().hex[:8]}"
        stager = workspace_stager or (lambda src, dst: shutil.copytree(src, dst, dirs_exist_ok=True))

        # 1. Member 3: Construct canonical before state from candidate/evidence
        before_state = self.m3_adapter.build_before_security_state(
            [remediation_candidate],
            project_id=project_id,
            scan_id=scan_id,
        )

        # 2. Member 3: Wire FixPilot patch applier
        patch_applier = self.m3_adapter.create_fixpilot_patch_applier([remediation_candidate])

        # 3. Member 4: Verification Service
        ver_service = VerificationService(
            sandbox=self.sandbox,
            patch_applier=patch_applier,
            workspace_stager=stager,
            build_service=build_provider,
            test_service=test_provider,
            owasp_service=owasp_rescan_provider,
            diff_service=self.diff_service,
            regression_service=self.regression_service,
            verification_engine=self.verification_engine,
        )

        # 4. Member 4: Execute Verification
        ver_result = ver_service.verify(
            project=project_path,
            before_state=before_state,
            verification_id=ver_id,
            project_id=project_id,
            fix_id=remediation_candidate.id,
            target_vulnerability_id=remediation_candidate.cve_id,
            diff_id=d_id,
        )

        # 5. Member 4: Compute after state & diff
        rescan_result = owasp_rescan_provider.scan(project_path)
        after_state = ver_service._after_state(
            rescan_result,
            before_state,
            project_id=project_id,
        )
        diff = ver_service._calculate_diff(
            before_state,
            after_state,
            build_status=ver_result.build.status,
            test_status=ver_result.tests.status,
            owasp_status=ver_result.owasp_rescan.status,
        )

        # 6. Member 4: Generate Trust Receipt
        fix = self.m3_adapter.candidate_to_fix(
            remediation_candidate,
            expected_project_id=project_id,
            expected_scan_id=scan_id,
        )
        receipt = self.receipt_service.generate(
            verification=ver_result,
            fix=fix,
            before_state=before_state,
            after_state=after_state,
            diff=diff,
        )

        return PipelineExecutionResult(
            verification=ver_result,
            receipt=receipt,
            diff=diff,
            before_state=before_state,
            after_state=after_state,
            fixes=[fix],
        )
