"""FixPilot API routes for patch preview, apply, and rollback."""

from __future__ import annotations

from pathlib import Path
from fastapi import APIRouter, HTTPException, status

from app.core.logging import get_logger
from app.fixpilot.patcher import FixPatcher
from app.fixpilot.rollback import RollbackManager
from app.models.domain import (
    PatchApplyResult,
    PatchPreview,
)
from app.models.schemas import (
    PatchApplyRequest,
    PatchPreviewRequest,
    RollbackRequest,
    RollbackResponse,
)

logger = get_logger("fixpilot_api")
router = APIRouter(prefix="/fixpilot", tags=["FixPilot"])

patcher = FixPatcher()
rollback_mgr = RollbackManager()


@router.post(
    "/preview",
    response_model=list[PatchPreview],
    status_code=status.HTTP_200_OK,
)
async def preview_patch(request: PatchPreviewRequest) -> list[PatchPreview]:
    """Generate unified diff preview for candidate fixes without modifying disk."""
    project_dir = Path(request.project_path).resolve()
    if not project_dir.exists():
        raise HTTPException(status_code=404, detail=f"Project directory not found: {request.project_path}")

    previews = patcher.preview_patch(project_dir, request.candidates)
    return previews


@router.post(
    "/apply",
    response_model=list[PatchApplyResult],
    status_code=status.HTTP_200_OK,
)
async def apply_patch(request: PatchApplyRequest) -> list[PatchApplyResult]:
    """Safely apply candidate fixes to project with automated backup and stale patch protection."""
    project_dir = Path(request.project_path).resolve()
    if not project_dir.exists():
        raise HTTPException(status_code=404, detail=f"Project directory not found: {request.project_path}")

    try:
        results = await patcher.apply_patch(
            project_dir=project_dir,
            candidates=request.candidates,
            create_backup=request.create_backup,
            verify_with_dep_scan=request.verify_with_dep_scan,
            expected_hashes=request.expected_hashes,
            project_id=request.project_id,
        )
        return results
    except Exception as e:
        logger.error("patch_application_error", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to apply patch: {str(e)}") from e


@router.post(
    "/rollback",
    response_model=RollbackResponse,
    status_code=status.HTTP_200_OK,
)
async def rollback_patch(request: RollbackRequest) -> RollbackResponse:
    """Restore manifest from backup file."""
    backup_file = Path(request.backup_file_path).resolve()
    target_file = Path(request.target_file_path).resolve()

    if not backup_file.exists():
        raise HTTPException(status_code=404, detail=f"Backup file not found: {request.backup_file_path}")

    try:
        rollback_mgr.restore_backup(backup_file, target_file)
        return RollbackResponse(
            target_file=str(target_file),
            restored_from=str(backup_file),
            status="RESTORED",
            success=True,
            message="Successfully rolled back manifest to backup snapshot",
        )
    except Exception as e:
        logger.error("rollback_error", error=str(e))
        raise HTTPException(status_code=500, detail=f"Rollback failed: {str(e)}") from e
