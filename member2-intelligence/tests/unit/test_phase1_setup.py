"""Phase 1 tests — project setup verification.

Tests:
    1. Health endpoint returns correct shape
    2. Configuration loads with defaults
    3. Logging context variables work
    4. Request-ID middleware injects header
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.core.logging import (
    request_id_ctx,
    project_id_ctx,
    scan_id_ctx,
    finding_id_ctx,
    evidence_id_ctx,
)


# ── Health Endpoint ───────────────────────────────────────────────────────

class TestHealthEndpoint:
    """Verify GET /api/v1/health returns expected response."""

    @pytest.mark.asyncio
    async def test_health_returns_200(self, async_client: AsyncClient) -> None:
        response = await async_client.get("/api/v1/health")
        assert response.status_code == 200

    @pytest.mark.asyncio
    async def test_health_response_shape(self, async_client: AsyncClient) -> None:
        response = await async_client.get("/api/v1/health")
        data = response.json()

        assert "status" in data
        assert "database" in data
        assert "version" in data

    @pytest.mark.asyncio
    async def test_health_database_healthy(self, async_client: AsyncClient) -> None:
        response = await async_client.get("/api/v1/health")
        data = response.json()

        assert data["status"] == "healthy"
        assert data["database"] == "healthy"

    @pytest.mark.asyncio
    async def test_health_has_version(self, async_client: AsyncClient) -> None:
        response = await async_client.get("/api/v1/health")
        data = response.json()

        assert data["version"]  # non-empty


# ── Configuration ─────────────────────────────────────────────────────────

class TestConfiguration:
    """Verify Pydantic settings load correctly."""

    def test_default_settings(self) -> None:
        settings = Settings()
        assert settings.app_name == "ChainGuard"
        assert settings.app_env == "development"
        assert settings.llm_provider == "mock"

    def test_log_level_validation_valid(self) -> None:
        settings = Settings(log_level="debug")
        assert settings.log_level == "DEBUG"

    def test_log_level_validation_invalid(self) -> None:
        with pytest.raises(Exception):
            Settings(log_level="INVALID_LEVEL")

    def test_is_production(self) -> None:
        settings = Settings(app_env="production")
        assert settings.is_production is True

    def test_is_not_production(self) -> None:
        settings = Settings(app_env="development")
        assert settings.is_production is False

    def test_rag_weights_sum(self) -> None:
        settings = Settings()
        total = (
            settings.rag_exact_weight
            + settings.rag_keyword_weight
            + settings.rag_metadata_weight
            + settings.rag_graph_weight
            + settings.rag_confidence_weight
        )
        assert abs(total - 1.0) < 1e-9

    def test_jev_weights_sum(self) -> None:
        settings = Settings()
        total = (
            settings.jev_severity_weight
            + settings.jev_graph_complexity_weight
            + settings.jev_reachability_uncertainty_weight
            + settings.jev_attack_path_complexity_weight
            + settings.jev_blast_radius_weight
            + settings.jev_remediation_complexity_weight
            + settings.jev_evidence_uncertainty_weight
        )
        assert abs(total - 1.0) < 1e-9

    def test_blast_radius_weights_sum(self) -> None:
        settings = Settings()
        total = (
            settings.blast_radius_dependents_weight
            + settings.blast_radius_services_weight
            + settings.blast_radius_endpoints_weight
            + settings.blast_radius_attack_paths_weight
            + settings.blast_radius_centrality_weight
        )
        assert abs(total - 1.0) < 1e-9


# ── Logging Context Variables ─────────────────────────────────────────────

class TestLoggingContext:
    """Verify context variables for structured logging work correctly."""

    def test_request_id_context(self) -> None:
        assert request_id_ctx.get(None) is None
        token = request_id_ctx.set("req-123")
        assert request_id_ctx.get() == "req-123"
        request_id_ctx.reset(token)

    def test_project_id_context(self) -> None:
        token = project_id_ctx.set("proj-456")
        assert project_id_ctx.get() == "proj-456"
        project_id_ctx.reset(token)

    def test_scan_id_context(self) -> None:
        token = scan_id_ctx.set("scan-789")
        assert scan_id_ctx.get() == "scan-789"
        scan_id_ctx.reset(token)

    def test_finding_id_context(self) -> None:
        token = finding_id_ctx.set("find-abc")
        assert finding_id_ctx.get() == "find-abc"
        finding_id_ctx.reset(token)

    def test_evidence_id_context(self) -> None:
        token = evidence_id_ctx.set("ev-def")
        assert evidence_id_ctx.get() == "ev-def"
        evidence_id_ctx.reset(token)


# ── Request ID Middleware ─────────────────────────────────────────────────

class TestRequestIDMiddleware:
    """Verify request-ID middleware injects X-Request-ID header."""

    @pytest.mark.asyncio
    async def test_response_has_request_id(self, async_client: AsyncClient) -> None:
        response = await async_client.get("/api/v1/health")
        assert "x-request-id" in response.headers

    @pytest.mark.asyncio
    async def test_custom_request_id_preserved(self, async_client: AsyncClient) -> None:
        custom_id = "my-custom-request-id"
        response = await async_client.get(
            "/api/v1/health",
            headers={"X-Request-ID": custom_id},
        )
        assert response.headers["x-request-id"] == custom_id
