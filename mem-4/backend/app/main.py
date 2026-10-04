from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.verification import (
    configure_verification_adapter_factory,
    router as verification_router,
)
from app.api.receipts import router as receipts_router
from app.api.history import router as history_router
from dev.verification_mocks import FixtureVerificationAdapterFactory


configure_verification_adapter_factory(FixtureVerificationAdapterFactory())

app = FastAPI(
    title="ChainGuard Verification API",
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(verification_router)

app.include_router(receipts_router)
app.include_router(history_router)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "verification"
    }
