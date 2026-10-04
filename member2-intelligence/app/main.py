"""ChainGuard — FastAPI application entry point.

Startup:
    1. Configure structured logging.
    2. Initialize database (FTS, tables).

Shutdown:
    1. Dispose database connections.

All intelligence logic lives in service/domain layers — NOT in route handlers.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Ensure workspace root (for chainguard package) and member directory are in sys.path
_repo_root = str(Path(__file__).resolve().parent.parent.parent)
_member_root = str(Path(__file__).resolve().parent.parent)
for _p in (_repo_root, _member_root):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from contextlib import asynccontextmanager
from collections.abc import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.core.logging import get_logger, setup_logging
from app.core.security import RequestIDMiddleware
from app.db.session import init_db, close_db

# ── Route imports ─────────────────────────────────────────────────────────
from app.api.health import router as health_router
from app.api.scans import router as scans_router
from app.api.findings import router as findings_router
from app.api.rag import router as rag_router
from app.api.jev import router as jev_router
from app.api.ai import router as ai_router
from app.api.projects import router as projects_router

logger = get_logger("main")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Application lifespan: startup and shutdown hooks."""
    settings = get_settings()

    # ── Startup ───────────────────────────────────────────────────────
    setup_logging(log_level=settings.log_level, json_output=settings.is_production)
    logger.info(
        "chainguard_starting",
        version=settings.app_version,
        env=settings.app_env,
    )

    await init_db()
    logger.info("chainguard_ready")

    yield

    # ── Shutdown ──────────────────────────────────────────────────────
    await close_db()
    logger.info("chainguard_shutdown")


def create_app() -> FastAPI:
    """Factory function — builds and returns the configured FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "End-to-End Security Intelligence Platform. "
            "Built on top of OWASP dep-scan — adds context, graphs, "
            "attack paths, blast radius, choke points, evidence, "
            "Vectorless RAG, JEV scoring, and AI security analysis."
        ),
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
    )

    # ── Middleware ────────────────────────────────────────────────────
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ── Routes ───────────────────────────────────────────────────────
    app.include_router(health_router, prefix="/api/v1")
    app.include_router(scans_router, prefix="/api/v1")
    app.include_router(findings_router, prefix="/api/v1")
    app.include_router(rag_router, prefix="/api/v1")
    app.include_router(jev_router, prefix="/api/v1")
    app.include_router(ai_router, prefix="/api/v1")
    app.include_router(projects_router, prefix="/api/v1")

    return app


# ── Module-level application instance for uvicorn ─────────────────────────
app = create_app()
