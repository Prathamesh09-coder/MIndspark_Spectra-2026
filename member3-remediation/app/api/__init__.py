"""API routers for Member 3 Remediation Intelligence + FixPilot."""

from app.api.health import router as health_router
from app.api.remediation import router as remediation_router
from app.api.fixpilot import router as fixpilot_router

__all__ = [
    "health_router",
    "remediation_router",
    "fixpilot_router",
]
