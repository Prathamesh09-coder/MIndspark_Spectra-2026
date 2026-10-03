"""ChainGuard Member 3: Remediation Intelligence + FixPilot FastAPI Application."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.fixpilot import router as fixpilot_router
from app.api.health import router as health_router
from app.api.remediation import router as remediation_router
from app.core.config import get_settings
from app.core.logging import get_logger, setup_logging
from app.core.security import RequestIDMiddleware

logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan events."""
    settings = get_settings()
    setup_logging(log_level=settings.log_level, json_output=settings.is_production)
    logger.info(
        "member3_remediation_starting",
        version=settings.app_version,
        env=settings.app_env,
    )
    yield
    logger.info("member3_remediation_shutdown")


def create_app() -> FastAPI:
    """Factory function to build and configure the FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Member 3 — Remediation Intelligence + FixPilot. "
            "Automated Candidate Fix Generation, What-If Simulation Sandbox, "
            "Minimal-Fix Optimization Solver, and FixPilot Patch/Rollback engine."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include routers under /api/v1 prefix
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(remediation_router, prefix="/api/v1")
    app.include_router(fixpilot_router, prefix="/api/v1")

    # Also expose /health at root for orchestrator probes
    app.include_router(health_router)

    return app


app = create_app()
