"""Shared test fixtures for ChainGuard.

Provides:
    - AsyncClient for API testing (without a real database)
    - Settings override for test environment
"""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings, get_settings


@pytest.fixture
def test_settings() -> Settings:
    """Return settings configured for testing."""
    return Settings(
        app_env="development",
        debug=True,
        log_level="DEBUG",
        database_url="sqlite+aiosqlite:///:memory:",
        database_sync_url="sqlite:///:memory:",
        llm_provider="mock",
        redis_enabled=False,
    )


@pytest.fixture
async def async_client() -> AsyncClient:
    """Provide an httpx AsyncClient wired to the ChainGuard app.

    Database health-check is mocked so tests run without PostgreSQL.
    """
    # Ensure the target modules are imported before patching
    import app.db.session  # noqa: F401
    import app.api.health  # noqa: F401

    with patch("app.db.session.init_db", new_callable=AsyncMock), \
         patch("app.db.session.close_db", new_callable=AsyncMock), \
         patch("app.db.session.check_db_health", new_callable=AsyncMock, return_value=True), \
         patch("app.api.health.check_db_health", new_callable=AsyncMock, return_value=True):
        from app.main import create_app
        test_app = create_app()

        transport = ASGITransport(app=test_app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            yield client
