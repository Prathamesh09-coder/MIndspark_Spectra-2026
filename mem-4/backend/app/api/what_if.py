from fastapi import APIRouter, Depends, HTTPException

from app.api.scans import _security_state
from app.api.verification import get_verification_repository
from app.repositories.verification import VerificationRepository
from app.schemas.scan import WhatIfRequest
from app.services.what_if import (
    HypotheticalStateProvider,
    UnavailableHypotheticalStateProvider,
    WhatIfService,
    WhatIfUnavailable,
)


router = APIRouter(prefix="/api/what-if", tags=["what-if"])
_provider: HypotheticalStateProvider = UnavailableHypotheticalStateProvider()


def configure_hypothetical_state_provider(provider: HypotheticalStateProvider) -> None:
    global _provider
    _provider = provider


def get_hypothetical_state_provider() -> HypotheticalStateProvider:
    return _provider


@router.post("")
def what_if(
    request: WhatIfRequest,
    repository: VerificationRepository = Depends(get_verification_repository),
    provider: HypotheticalStateProvider = Depends(get_hypothetical_state_provider),
):
    before = _security_state(request.scan_id, repository)
    try:
        return WhatIfService(provider).simulate(before, request.package, request.proposed_version)
    except WhatIfUnavailable as exc:
        raise HTTPException(status_code=503, detail={"code": "WHAT_IF_UNAVAILABLE", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
