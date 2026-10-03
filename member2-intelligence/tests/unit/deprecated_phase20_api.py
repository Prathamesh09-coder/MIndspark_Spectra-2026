"""Phase 20 & 21 tests — API Endpoints and End-to-End Orchestrator.

Tests verify:
1. POST /api/v1/scans/{scan_id}/ingest loads OWASP report.
2. GET /api/v1/findings/{finding_id} retrieves normalized finding.
3. GET /api/v1/findings/{finding_id}/attack-paths returns structural paths.
4. GET /api/v1/findings/{finding_id}/blast-radius returns impact score.
5. GET /api/v1/findings/{finding_id}/choke-points returns choke point evaluation.
6. POST /api/v1/findings/{finding_id}/analyze returns Phase 28 final structured output.
7. POST /api/v1/rag/search performs vectorless search.
8. POST /api/v1/jev/score returns tier and reasoning budget.
9. GET /api/v1/projects/{project_id}/risk-context summarizes project risk.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
from httpx import AsyncClient

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


class TestAPIEndpoints:
    @pytest.mark.asyncio
    async def test_full_api_workflow(self, async_client: AsyncClient) -> None:
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        with open(report_path) as f:
            owasp_payload = json.load(f)

        # 1. Ingest scan
        ingest_resp = await async_client.post(
            "/api/v1/scans/scan-api-1/ingest?project_id=proj-api-1",
            json=owasp_payload,
        )
        assert ingest_resp.status_code == 200
        ingest_data = ingest_resp.json()
        assert ingest_data["status"] == "success"
        assert ingest_data["findings_ingested"] == 1

        # Fetch finding ID from project risk context
        ctx_resp = await async_client.get("/api/v1/projects/proj-api-1/risk-context")
        assert ctx_resp.status_code == 200
        ctx_data = ctx_resp.json()
        assert ctx_data["total_findings"] == 1

        # Find the finding ID from graph
        graph_resp = await async_client.get("/api/v1/projects/proj-api-1/graph")
        assert graph_resp.status_code == 200
        finding_nodes = [n for n in graph_resp.json()["nodes"] if n["type"] == "FINDING"]
        assert len(finding_nodes) == 1
        finding_id = finding_nodes[0]["label"]

        # 2. Get Finding details
        find_resp = await async_client.get(f"/api/v1/findings/{finding_id}?project_id=proj-api-1")
        assert find_resp.status_code == 200
        find_data = find_resp.json()
        assert find_data["vulnerability_id"] == "CVE-2025-0001"
        assert find_data["purl"] == "pkg:pypi/vulnerable-lib@1.2.3"

        # 3. Get Attack Paths
        ap_resp = await async_client.get(f"/api/v1/findings/{finding_id}/attack-paths?project_id=proj-api-1")
        assert ap_resp.status_code == 200
        ap_data = ap_resp.json()
        assert len(ap_data) >= 1
        assert "vulnerable-lib" in str(ap_data[0]["nodes"])

        # 4. Get Blast Radius
        br_resp = await async_client.get(f"/api/v1/findings/{finding_id}/blast-radius?project_id=proj-api-1")
        assert br_resp.status_code == 200
        br_data = br_resp.json()
        assert br_data["score"] >= 0.0

        # 5. Get Choke Point status
        cp_resp = await async_client.get(f"/api/v1/findings/{finding_id}/choke-points?project_id=proj-api-1")
        assert cp_resp.status_code == 200
        cp_data = cp_resp.json()
        assert "is_choke_point" in cp_data

        # 6. RAG Search
        rag_resp = await async_client.post(
            "/api/v1/rag/search",
            json={
                "query": "CVE-2025-0001 vulnerable-lib",
                "project_id": "proj-api-1",
                "top_k": 3,
            },
        )
        assert rag_resp.status_code == 200
        rag_data = rag_resp.json()
        assert rag_data["total_results"] >= 1
        assert rag_data["retrieval_method"] == "vectorless"

        # 7. JEV Score
        jev_resp = await async_client.post(
            "/api/v1/jev/score",
            json={
                "finding_id": finding_id,
                "project_id": "proj-api-1",
            },
        )
        assert jev_resp.status_code == 200
        jev_data = jev_resp.json()
        assert "jev_score" in jev_data
        assert "tier" in jev_data

        # 8. Full End-to-End Analysis (Phase 28 Response Verification)
        analyze_resp = await async_client.post(f"/api/v1/findings/{finding_id}/analyze?project_id=proj-api-1")
        assert analyze_resp.status_code == 200
        final_output = analyze_resp.json()

        # Check all required Phase 28 sections
        assert "finding" in final_output
        assert "reachability" in final_output
        assert "attack_paths" in final_output
        assert "blast_radius" in final_output
        assert "choke_point" in final_output
        assert "ai_analysis" in final_output
        assert "validation" in final_output

        # Verify values
        assert final_output["finding"]["vulnerability_id"] == "CVE-2025-0001"
        assert final_output["reachability"]["status"] == "REACHABLE"
        assert final_output["validation"]["status"] == "PASS"
        assert "1.3.0" in final_output["ai_analysis"]["recommended_action"]

    @pytest.mark.asyncio
    async def test_api_error_handling_and_validation(self, async_client: AsyncClient) -> None:
        # 1. 404 on nonexistent finding
        resp_404 = await async_client.get("/api/v1/findings/nonexistent-id-999")
        assert resp_404.status_code == 404

        # 2. 422 Unprocessable Entity on missing required field in RAG search
        resp_422 = await async_client.post("/api/v1/rag/search", json={"query": "test"})
        assert resp_422.status_code == 422

        # 3. Unknown query returns 200 with 0 results and vectorless method
        unknown_resp = await async_client.post(
            "/api/v1/rag/search",
            json={
                "query": "nonexistent-cve-9999-9999",
                "project_id": "isolated-proj-xyz",
            },
        )
        assert unknown_resp.status_code == 200
        data = unknown_resp.json()
        assert data["total_results"] == 0
        assert data["results"] == []
        assert data["retrieval_method"] == "vectorless"
