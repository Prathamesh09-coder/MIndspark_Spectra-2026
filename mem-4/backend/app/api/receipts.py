from fastapi import APIRouter, Depends, HTTPException

from app.api.verification import get_verification_repository
from app.schemas.receipt import TrustReceipt


router = APIRouter(prefix="/api/receipts", tags=["receipts"])


@router.get("/{verification_id}", response_model=TrustReceipt)
def get_receipt(
    verification_id: str,
    repository=Depends(get_verification_repository),
) -> TrustReceipt:
    receipt = repository.get_receipt(verification_id)
    if receipt is None:
        raise HTTPException(status_code=404, detail="Receipt not found")
    return receipt
