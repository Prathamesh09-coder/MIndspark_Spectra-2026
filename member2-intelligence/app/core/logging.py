"""Structured JSON logging for ChainGuard.

Every log entry carries contextual fields (request_id, project_id, scan_id,
finding_id, evidence_id) so pipeline operations are fully traceable.

NEVER log: API keys, passwords, tokens, private keys, secrets.
"""

from __future__ import annotations

import logging
import sys
from contextvars import ContextVar
from typing import Any

import structlog

# ── Context variables for structured correlation ──────────────────────────
request_id_ctx: ContextVar[str | None] = ContextVar("request_id", default=None)
project_id_ctx: ContextVar[str | None] = ContextVar("project_id", default=None)
scan_id_ctx: ContextVar[str | None] = ContextVar("scan_id", default=None)
finding_id_ctx: ContextVar[str | None] = ContextVar("finding_id", default=None)
evidence_id_ctx: ContextVar[str | None] = ContextVar("evidence_id", default=None)


def _add_context_vars(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Inject context variables into every log entry."""
    ctx_fields = {
        "request_id": request_id_ctx.get(None),
        "project_id": project_id_ctx.get(None),
        "scan_id": scan_id_ctx.get(None),
        "finding_id": finding_id_ctx.get(None),
        "evidence_id": evidence_id_ctx.get(None),
    }
    for key, value in ctx_fields.items():
        if value is not None:
            event_dict.setdefault(key, value)
    return event_dict


def setup_logging(log_level: str = "INFO", json_output: bool = True) -> None:
    """Configure structlog with JSON rendering for production observability."""

    shared_processors: list[structlog.types.Processor] = [
        structlog.contextvars.merge_contextvars,
        _add_context_vars,
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
    ]

    if json_output:
        renderer: structlog.types.Processor = structlog.processors.JSONRenderer()
    else:
        renderer = structlog.dev.ConsoleRenderer()

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            renderer,
        ],
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))

    # Quiet noisy libraries
    for lib in ("uvicorn.access", "sqlalchemy.engine", "httpx", "httpcore"):
        logging.getLogger(lib).setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a structured logger with optional name binding."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name or "chainguard")
    return logger
