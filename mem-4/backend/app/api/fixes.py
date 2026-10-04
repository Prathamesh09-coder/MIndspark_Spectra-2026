from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException

from app.api.scans import _security_state
from app.api.verification import get_verification_adapter_factory, get_verification_repository
from app.repositories.verification import VerificationRepository
from app.schemas.scan import FixRequest, FixResult
from app.services.fix import FixPilotService


router = APIRouter(prefix="/api/fix", tags=["fix"])


@router.post("", response_model=FixResult)
def apply_fix(request: FixRequest, repository: VerificationRepository = Depends(get_verification_repository)):
    project = request.project_path.resolve()
    if not project.is_dir():
        raise HTTPException(status_code=400, detail="Project path must be an existing directory")

    adapters = get_verification_adapter_factory().for_scenario("success")
    try:
        fix = adapters.fix_details_provider.get(request.fix_id)
    except Exception as exc:
        return FixResult(
            fix_id=request.fix_id,
            adapter="fixture FixPilot adapter",
            target_vulnerability_id=request.vulnerability_id,
            status="UNAVAILABLE",
            patch_applied=False,
            patch_summary="No FixPilot fix details are available for this fix ID.",
            error=str(exc),
        )

    vulnerability_id = request.vulnerability_id
    project_id = project.name
    if request.scan_id:
        state = _security_state(request.scan_id, repository)
        scan = repository.get_scan(request.scan_id)
        project_id = scan.project_id
        if Path(scan.project_path).resolve() != project:
            raise HTTPException(status_code=400, detail="Project path does not match the selected scan")
        matching = [
            finding for finding in state.vulnerabilities.findings
            if finding.package.casefold() == fix.package.casefold()
        ]
        if vulnerability_id:
            matching = [finding for finding in matching if finding.vulnerability_id == vulnerability_id]
        if not matching:
            raise HTTPException(status_code=404, detail="The selected scan has no matching finding for this fix")
        vulnerability_id = vulnerability_id or matching[0].vulnerability_id

    result = FixPilotService(
        adapters.patch_provider,
        adapters.fix_details_provider,
        provider_name="fixture FixPilot adapter",
    ).apply(project, request.fix_id, vulnerability_id)
    result.project_id = project_id
    result.project_path = str(project)
    return result
