"""Integration tests for FastAPI REST endpoints."""

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_health_endpoint(async_client: AsyncClient):
    response = await async_client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"


@pytest.mark.asyncio
async def test_api_candidates_and_simulate(async_client: AsyncClient, temp_project_dir):
    # 1. Candidate Generation Endpoint
    cand_resp = await async_client.post(
        "/api/v1/remediation/candidates",
        json={
            "project_path": str(temp_project_dir),
            "findings": [
                {
                    "id": "CVE-2023-32681",
                    "package": "requests",
                    "version": "2.25.0",
                    "fixed_versions": ["2.31.0"],
                    "ecosystem": "pip",
                }
            ],
        },
    )
    assert cand_resp.status_code == 200
    cands_data = cand_resp.json()
    assert cands_data["total_candidates"] >= 1
    candidates = cands_data["candidates"]

    # 2. Minimal Fix Endpoint
    min_resp = await async_client.post(
        "/api/v1/remediation/minimal-fix",
        json={
            "project_path": str(temp_project_dir),
            "candidates": candidates,
            "max_risk_tolerance": 0.8,
        },
    )
    assert min_resp.status_code == 200
    plan = min_resp.json()
    assert plan["total_vulnerabilities_addressed"] >= 1

    # 3. Simulate Endpoint
    sim_resp = await async_client.post(
        "/api/v1/remediation/simulate",
        json={
            "project_path": str(temp_project_dir),
            "candidates": candidates,
            "run_dep_scan": False,
        },
    )
    assert sim_resp.status_code == 200
    sim_data = sim_resp.json()
    assert sim_data["status"] == "SUCCESS"

    # 4. Patch Preview Endpoint
    preview_resp = await async_client.post(
        "/api/v1/fixpilot/preview",
        json={
            "project_path": str(temp_project_dir),
            "candidates": candidates,
        },
    )
    assert preview_resp.status_code == 200
    previews = preview_resp.json()
    assert len(previews) >= 1

    # 5. Explain Endpoint
    explain_resp = await async_client.post(
        "/api/v1/remediation/explain",
        json={
            "candidate": candidates[0],
            "context_notes": ["Note 1"],
        },
    )
    assert explain_resp.status_code == 200
    explain_data = explain_resp.json()
    assert "requests" in explain_data["summary"]

    # 6. Patch Apply Endpoint
    apply_resp = await async_client.post(
        "/api/v1/fixpilot/apply",
        json={
            "project_path": str(temp_project_dir),
            "candidates": candidates,
            "create_backup": True,
            "verify_with_dep_scan": False,
        },
    )
    assert apply_resp.status_code == 200
    apply_data = apply_resp.json()
    assert len(apply_data) >= 1
    backup_path = apply_data[0]["backup_file_path"]

    # 7. Verification Endpoint
    verif_resp = await async_client.post(
        f"/api/v1/remediation/{sim_data['simulation_id']}/verify",
        json={
            "project_path": str(temp_project_dir),
            "simulation_id": sim_data["simulation_id"],
            "baseline_findings": [
                {
                    "id": "CVE-2023-32681",
                    "package": "requests",
                    "version": "2.25.0",
                }
            ],
        },
    )
    assert verif_resp.status_code == 200
    verif_data = verif_resp.json()
    assert verif_data["status"] in ("VERIFIED", "PARTIAL", "REGRESSION", "FAILED", "UNKNOWN")

    # 8. Rollback Endpoint
    rollback_resp = await async_client.post(
        "/api/v1/fixpilot/rollback",
        json={
            "project_path": str(temp_project_dir),
            "backup_file_path": backup_path,
            "target_file_path": str(temp_project_dir / "requirements.txt"),
        },
    )
    assert rollback_resp.status_code == 200
    rollback_data = rollback_resp.json()
    assert rollback_data["status"] == "RESTORED"
