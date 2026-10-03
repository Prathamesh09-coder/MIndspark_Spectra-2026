from __future__ import annotations

import shutil
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.repositories.verification import VerificationRepository
from app.schemas.security_diff import SecurityStateDiff, VerificationChecks
from app.schemas.receipt import TrustReceipt
from app.schemas.verification import VerificationRequest, VerificationResult
from app.services.receipt import ReceiptService
from app.services.sandbox import SandboxService
from app.services.security_diff import BeforeAfterDiffService
from app.services.regression import RegressionService
from app.services.verification import VerificationService
from app.services.verification_adapters import SecurityStateProvider, VerificationAdapterFactory


router = APIRouter(prefix="/api/verification", tags=["verification"])
_repository = VerificationRepository()
_adapter_factory: VerificationAdapterFactory | None = None


def get_verification_repository() -> VerificationRepository:
    return _repository


def get_verification_adapter_factory() -> VerificationAdapterFactory:
    if _adapter_factory is None:
        raise RuntimeError("No verification adapter factory has been configured")
    return _adapter_factory


def configure_verification_adapter_factory(factory: VerificationAdapterFactory) -> None:
    global _adapter_factory
    _adapter_factory = factory


def _service(scenario: str) -> tuple[VerificationService, SecurityStateProvider]:
    adapters = get_verification_adapter_factory().for_scenario(scenario)
    return (
        VerificationService(
            sandbox=SandboxService(),
            patch_applier=adapters.patch_provider,
            workspace_stager=lambda source, destination: shutil.copytree(
                source, destination, dirs_exist_ok=True
            ),
            build_service=adapters.build_provider,
            test_service=adapters.test_provider,
            owasp_service=adapters.owasp_result_provider,
            security_state_provider=adapters.security_state_provider,
        ),
        adapters.security_state_provider,
    )


@router.post("/run", response_model=VerificationResult)
def run_verification(
    request: VerificationRequest,
    repository=Depends(get_verification_repository),
) -> VerificationResult:
    project = request.project_path
    if not project.is_dir():
        raise HTTPException(status_code=400, detail="Project path must be an existing directory")

    service, analyzer = _service(request.scenario)
    before_state = analyzer.before_state(request.project_id)
    result = service.verify(
        project=project,
        before_state=before_state,
        verification_id=request.verification_id,
        project_id=request.project_id,
        fix_id=request.fix_id,
        target_vulnerability_id=request.target_vulnerability_id,
        diff_id=request.diff_id,
    )
    after_state = analyzer.after_state(request.project_id)
    diff_service = BeforeAfterDiffService()
    diff = SecurityStateDiff(
        before_state_id=before_state.state_id,
        after_state_id=after_state.state_id,
        dependencies=diff_service.compare_dependencies(before_state, after_state),
        vulnerabilities=diff_service.compare_vulnerabilities(before_state, after_state),
        reachability={},
        attack_paths=diff_service.compare_attack_paths(before_state, after_state),
        licenses=diff_service.compare_licenses(before_state, after_state),
        risk=diff_service.compare_risk(before_state, after_state),
        verification=VerificationChecks(
            build=result.build.status,
            tests=result.tests.status,
            owasp_rescan=result.owasp_rescan.status,
        ),
    )
    regressions = RegressionService().detect(diff)
    receipt = ReceiptService().generate(
        verification=result,
        fix=(
            get_verification_adapter_factory()
            .for_scenario(request.scenario)
            .fix_details_provider.get(request.fix_id)
        ),
        before_state=before_state,
        after_state=after_state,
        diff=diff,
        regressions=regressions,
    )
    repository.save(result, diff, regressions, receipt, before_state, after_state)
    return result


@router.get("/{verification_id}", response_model=VerificationResult)
def get_verification(
    verification_id: str,
    repository=Depends(get_verification_repository),
) -> VerificationResult:
    result = repository.get_verification(verification_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Verification not found")
    return result
