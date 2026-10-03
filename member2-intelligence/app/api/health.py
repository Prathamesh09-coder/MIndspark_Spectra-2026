"""Health-check endpoint.

GET /api/v1/health — returns platform health status including database connectivity.
"""

from __future__ import annotations

from fastapi import APIRouter

from app.core.config import get_settings
from app.db.session import check_db_health

router = APIRouter(tags=["health"])


@router.get("/health")
async def health_check() -> dict:
    """Return platform health status.

    Response shape:
        {
            "status": "healthy" | "degraded",
            "database": "healthy" | "unhealthy",
            "version": "<app version>"
        }
    """
    settings = get_settings()
    db_healthy = await check_db_health()

    overall = "healthy" if db_healthy else "degraded"

    return {
        "status": overall,
        "database": "healthy" if db_healthy else "unhealthy",
        "version": settings.app_version,
    }
