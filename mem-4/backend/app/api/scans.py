from fastapi import APIRouter, Depends, HTTPException

from app.api.verification import get_verification_repository
from app.repositories.verification import VerificationRepository
from app.schemas.scan import ScanRequest, ScanResult
from app.services.project_scan import CommandProjectSecurityAnalyzer, ProjectScanService


router = APIRouter(tags=["scans"])


def get_project_scan_service() -> ProjectScanService:
    return ProjectScanService(CommandProjectSecurityAnalyzer())


@router.post("/api/scan", response_model=ScanResult)
@router.post("/api/scans", response_model=ScanResult)
def create_scan(
    request: ScanRequest,
    repository: VerificationRepository = Depends(get_verification_repository),
    service: ProjectScanService = Depends(get_project_scan_service),
):
    project = request.project_path
    if not project.is_dir():
        raise HTTPException(status_code=400, detail="Project path must be an existing directory")
    result = service.scan(project, request.project_id)
    repository.save_scan(result)
    if result.status == "ERROR":
        raise HTTPException(status_code=503, detail={"code": "ANALYZER_UNAVAILABLE", "message": result.error, "scan_id": result.scan_id})
    return result


@router.get("/api/scans")
def list_scans(project_id: str | None = None, repository=Depends(get_verification_repository)):
    return repository.list_scans(project_id)


@router.get("/api/scans/latest", response_model=ScanResult)
def latest_scan(project_id: str | None = None, repository=Depends(get_verification_repository)):
    result = repository.get_latest_scan(project_id)
    if result is None:
        raise HTTPException(status_code=404, detail="No persisted scan was found")
    return result


@router.get("/api/scans/{scan_id}", response_model=ScanResult)
def get_scan(scan_id: str, repository=Depends(get_verification_repository)):
    result = repository.get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return result


def _security_state(scan_id: str, repository: VerificationRepository):
    scan = repository.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan.status == "ERROR" or scan.security_state is None:
        raise HTTPException(status_code=409, detail="Scan has no security-state result")
    return scan.security_state


@router.get("/api/findings")
def findings(scan_id: str, repository=Depends(get_verification_repository)):
    state = _security_state(scan_id, repository)
    result = []
    for finding in state.vulnerabilities.findings:
        data = finding.model_dump() if hasattr(finding, "model_dump") else finding.dict()
        data["attack_paths"] = [
            path.model_dump() if hasattr(path, "model_dump") else path.dict()
            for path in state.attack_paths.paths
            if path.vulnerability_id == finding.vulnerability_id
        ]
        result.append(data)
    return {"scan_id": scan_id, "findings": result}


@router.get("/api/dependencies")
def dependencies(scan_id: str, repository=Depends(get_verification_repository)):
    state = _security_state(scan_id, repository)
    return {"scan_id": scan_id, "dependencies": state.dependencies}


@router.get("/api/attack-paths")
def attack_paths(scan_id: str, repository=Depends(get_verification_repository)):
    state = _security_state(scan_id, repository)
    return {"scan_id": scan_id, "attack_paths": state.attack_paths}
