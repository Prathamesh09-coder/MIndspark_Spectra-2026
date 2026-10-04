from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from app.api.verification import get_verification_repository
from app.repositories.verification import VerificationRepository
from app.schemas.security_state import SecurityState
from app.services.security_diff import BeforeAfterDiffService


router = APIRouter(prefix="/api/history", tags=["history"])


@router.get("")
def list_history(repository: VerificationRepository = Depends(get_verification_repository)):
    items = []
    for record in repository.list_records():
        diff = record["before_after_diff"] or {}
        receipt = record["trust_receipt"] or {}
        finding = record["finding"] or {}
        vuln_diff = diff.get("vulnerabilities", {})
        items.append(
            {
                "verification_id": record["verification_id"],
                "timestamp": record["completed_at"],
                "project_id": record["project_id"],
                "package_finding": finding,
                "vulnerability_summary": {
                    "before": receipt.get("vulnerabilities_before"),
                    "after": receipt.get("vulnerabilities_after"),
                    "resolved": vuln_diff.get("resolved", []),
                    "new": vuln_diff.get("new", []),
                },
                "risk_summary": diff.get("risk", {}),
                "verification_status": record["status"],
            }
        )
    return items


@router.get("/compare")
def compare_history(
    before: str,
    after: str,
    repository: VerificationRepository = Depends(get_verification_repository),
):
    before_record = _get_record(repository, before)
    after_record = _get_record(repository, after)
    if before_record["after_security_state"] is None or after_record["after_security_state"] is None:
        raise HTTPException(
            status_code=409,
            detail="Security state snapshots are unavailable for one or both verification runs",
        )

    before_state = _as_security_state(before_record["after_security_state"])
    after_state = _as_security_state(after_record["after_security_state"])
    diff_service = BeforeAfterDiffService()
    before_status = _verification_status(before_record)
    after_status = _verification_status(after_record)
    return {
        "before_verification_id": before,
        "after_verification_id": after,
        "dependencies": diff_service.compare_dependencies(before_state, after_state),
        "vulnerabilities": diff_service.compare_vulnerabilities(before_state, after_state),
        "attack_paths": diff_service.compare_attack_paths(before_state, after_state),
        "licenses": diff_service.compare_licenses(before_state, after_state),
        "risk": diff_service.compare_risk(before_state, after_state),
        "verification_status": {
            "before": before_status,
            "after": after_status,
            "changed": before_status != after_status,
        },
    }


@router.get("/{verification_id}")
def get_history_record(
    verification_id: str,
    repository: VerificationRepository = Depends(get_verification_repository),
):
    record = repository.get_record(verification_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Verification not found")
    return record


def _get_record(repository: VerificationRepository, verification_id: str) -> dict[str, Any]:
    record = repository.get_record(verification_id)
    if record is None:
        raise HTTPException(
            status_code=404,
            detail=f"Verification not found: {verification_id}",
        )
    return record


def _as_security_state(value: dict[str, Any]) -> SecurityState:
    if hasattr(SecurityState, "model_validate"):
        return SecurityState.model_validate(value)
    return SecurityState.parse_obj(value)


def _verification_status(record: dict[str, Any]) -> str:
    return (record.get("verification_result") or {}).get("status", record["status"])
