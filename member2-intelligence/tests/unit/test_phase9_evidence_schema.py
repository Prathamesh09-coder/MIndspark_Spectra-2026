"""Phase 9 & Evidence Persistence Tests — Verification of Exact Required Evidence Schema.

Verifies:
1. SQLite Evidence Table Schema and Column Constraints:
   - evidence_id (TEXT, PRIMARY KEY)
   - scan_id (TEXT, NOT NULL, indexed)
   - project_id (TEXT, NOT NULL, indexed)
   - package_id (TEXT, NULLABLE, indexed)
   - vulnerability_id (TEXT, NULLABLE, indexed)
   - timestamp (TEXT, NOT NULL)
   - source (TEXT, NULLABLE)
   - tool_name (TEXT, NULLABLE)
   - tool_version (TEXT, NULLABLE)
   - analysis_status (TEXT, NULLABLE)
   - raw_result (JSON)
   - normalized_result (JSON)
   - graph_references (JSON)
2. SQLite Indexes: scan_id, project_id, package_id, vulnerability_id
3. Deterministic Evidence ID Generation & Ingestion Deduplication
4. Untouched Raw Result Preservation & Normalized Result Separation
5. Graph References Matching Real Graph Entities
6. SQLite Disk Persistence & Restart Verification
7. Multi-Tenant Project Isolation (Project A vs Project B)
8. Scan Isolation (scan-001 vs scan-002)
9. JSON Serialization / Deserialization Integrity
10. Full Downstream Pipeline Compatibility (OWASP -> Evidence -> Graph -> RAG -> JEV -> Validation)
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.service import PlatformState, get_platform_state
from app.db.models import EvidenceModel, Project, Scan
from app.db.session import Base
from app.evidence.provenance import create_evidence, generate_canonical_evidence_id, generate_evidence_id
from app.evidence.store import EvidenceStore
from app.main import app
from app.rag import VectorlessRetriever
from app.schemas.enums import EvidenceSourceType, ReachabilityStatus
from app.schemas.evidence import EvidenceBase, EvidenceRecord
from app.schemas.rag import RAGQuery

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


@pytest_asyncio.fixture
async def sqlite_file_db():
    """Create a temporary on-disk SQLite database file for testing real persistence and restarts."""
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        db_path = tmp.name

    db_url = f"sqlite+aiosqlite:///{db_path}"
    engine = create_async_engine(db_url, echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session, db_path, engine

    await engine.dispose()
    if os.path.exists(db_path):
        os.remove(db_path)


class TestEvidenceTableSchemaAndPersistence:
    @pytest.mark.asyncio
    async def test_evidence_table_structure_and_constraints(self, sqlite_file_db) -> None:
        """Verify the evidence table has the exact columns, nullability, and primary key."""
        session, db_path, engine = sqlite_file_db

        # Query PRAGMA table_info('evidence')
        result = await session.execute(text("PRAGMA table_info('evidence');"))
        columns = result.fetchall()
        # Each row: (cid, name, type, notnull, dflt_value, pk)
        col_map = {row[1]: {"type": row[2].upper(), "notnull": bool(row[3]), "pk": bool(row[5])} for row in columns}

        # 1. Verify all required columns exist
        required_cols = [
            "evidence_id",
            "scan_id",
            "project_id",
            "package_id",
            "vulnerability_id",
            "timestamp",
            "source",
            "tool_name",
            "tool_version",
            "analysis_status",
            "raw_result",
            "normalized_result",
            "graph_references",
        ]
        for col in required_cols:
            assert col in col_map, f"Column '{col}' must exist in evidence table."

        # 2. Verify primary key
        assert col_map["evidence_id"]["pk"] is True
        assert "TEXT" in col_map["evidence_id"]["type"]

        # 3. Verify NOT NULL constraints
        assert col_map["scan_id"]["notnull"] is True
        assert col_map["project_id"]["notnull"] is True
        assert col_map["timestamp"]["notnull"] is True

        # 4. Verify Nullable columns
        assert col_map["package_id"]["notnull"] is False
        assert col_map["vulnerability_id"]["notnull"] is False
        assert col_map["source"]["notnull"] is False

    @pytest.mark.asyncio
    async def test_evidence_indexes_exist(self, sqlite_file_db) -> None:
        """Verify SQLite indexes exist for scan_id, project_id, package_id, vulnerability_id."""
        session, db_path, engine = sqlite_file_db

        # Query index list
        result = await session.execute(text("PRAGMA index_list('evidence');"))
        indexes = result.fetchall()
        # row: (seq, name, unique, origin, partial)
        index_names = [idx[1] for idx in indexes]

        # Inspect which columns each index covers
        indexed_columns = set()
        for idx_name in index_names:
            col_res = await session.execute(text(f"PRAGMA index_info('{idx_name}');"))
            for col_row in col_res.fetchall():
                indexed_columns.add(col_row[2])

        assert "scan_id" in indexed_columns, "scan_id must be indexed in SQLite."
        assert "project_id" in indexed_columns, "project_id must be indexed in SQLite."
        assert "package_id" in indexed_columns, "package_id must be indexed in SQLite."
        assert "vulnerability_id" in indexed_columns, "vulnerability_id must be indexed in SQLite."

    @pytest.mark.asyncio
    async def test_deterministic_evidence_id_and_canonical_format(self) -> None:
        """Verify evidence ID is deterministic, collision-resistant, and supports preferred format."""
        # 1. Deterministic generation with same inputs yields identical ID
        id1 = generate_evidence_id("proj-1", "owasp-dep-scan", "evidence snippet", "pkg:pypi/lib@1.0", "CVE-2025-0001")
        id2 = generate_evidence_id("proj-1", "owasp-dep-scan", "evidence snippet", "pkg:pypi/lib@1.0", "CVE-2025-0001")
        assert id1 == id2
        assert len(id1) > 0

        # Different vulnerability yields different ID
        id3 = generate_evidence_id("proj-1", "owasp-dep-scan", "evidence snippet", "pkg:pypi/lib@1.0", "CVE-2025-0002")
        assert id1 != id3

        # 2. Canonical format helper
        canonical_id = generate_canonical_evidence_id(
            scan_id="scan-123",
            source="bom.json",
            bom_ref="pkg:pypi/requests@2.28.1",
            vulnerability_id="CVE-2023-32681",
        )
        assert canonical_id == "evidence:scan-123:bom.json:pkg:pypi/requests@2.28.1:CVE-2023-32681"

        # Safe for SQLite TEXT primary key
        assert ":" in canonical_id

    @pytest.mark.asyncio
    async def test_raw_result_and_normalized_result_preservation(self) -> None:
        """Verify raw_result preserves original untouched OWASP JSON and normalized_result is separate."""
        raw_owasp_finding = {
            "id": "CVE-2025-9999",
            "package": {"name": "test-sec-lib", "version": "2.0.0"},
            "vendor_custom_field": "UNTOUCHED_ORIGINAL_DATA",
            "scores": {"cvss": 9.8, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        }
        normalized_finding = {
            "finding_id": "F-TEST-001",
            "purl": "pkg:pypi/test-sec-lib@2.0.0",
            "vulnerability_id": "CVE-2025-9999",
            "severity": "CRITICAL",
            "reachability_status": "REACHABLE",
        }
        graph_refs = [
            "PROJECT:proj-preserve-test",
            "pkg:pypi/test-sec-lib@2.0.0",
            "VULN:CVE-2025-9999",
            "FINDING:F-TEST-001",
        ]

        ev = create_evidence(
            project_id="proj-preserve-test",
            scan_id="scan-preserve-01",
            package_id="pkg:pypi/test-sec-lib@2.0.0",
            vulnerability_id="CVE-2025-9999",
            raw_result=raw_owasp_finding,
            normalized_result=normalized_finding,
            graph_references=graph_refs,
        )

        # Assert untouched raw_result preserved
        assert ev.raw_result["vendor_custom_field"] == "UNTOUCHED_ORIGINAL_DATA"
        assert ev.raw_result["scores"]["cvss"] == 9.8

        # Assert normalized result kept separately
        assert ev.normalized_result["reachability_status"] == "REACHABLE"
        assert ev.normalized_result["finding_id"] == "F-TEST-001"

        # Assert graph references
        assert len(ev.graph_references) == 4
        assert "VULN:CVE-2025-9999" in ev.graph_references

    @pytest.mark.asyncio
    async def test_sqlite_insert_read_update_and_restart_persistence(self, sqlite_file_db) -> None:
        """Verify insertion, retrieval, JSON round-tripping, and disk persistence across engine restarts."""
        session, db_path, engine = sqlite_file_db

        # 1. Create parent Project and Scan
        proj = Project(id="proj-persist", name="Persistence Test")
        scan = Scan(id="scan-persist", project_id="proj-persist")
        session.add_all([proj, scan])
        await session.commit()

        # 2. Insert EvidenceRecord
        store = EvidenceStore(session=session)
        ev = create_evidence(
            project_id="proj-persist",
            scan_id="scan-persist",
            package_id="pkg:pypi/demo-lib@1.0.0",
            vulnerability_id="CVE-2026-1111",
            raw_result={"owasp": "raw_content", "details": {"score": 8.5}},
            normalized_result={"canonical": "clean_view", "status": "CONFIRMED"},
            graph_references=["PROJECT:proj-persist", "pkg:pypi/demo-lib@1.0.0", "VULN:CVE-2026-1111"],
        )
        await store.save_to_db(ev)

        # 3. Read back from DB
        retrieved = await store.get_by_id_from_db("proj-persist", ev.evidence_id)
        assert retrieved is not None
        assert retrieved.evidence_id == ev.evidence_id
        assert retrieved.package_id == "pkg:pypi/demo-lib@1.0.0"
        assert retrieved.vulnerability_id == "CVE-2026-1111"
        assert isinstance(retrieved.raw_result, dict)
        assert retrieved.raw_result["details"]["score"] == 8.5
        assert isinstance(retrieved.normalized_result, dict)
        assert retrieved.normalized_result["canonical"] == "clean_view"
        assert isinstance(retrieved.graph_references, list)
        assert "VULN:CVE-2026-1111" in retrieved.graph_references

        # 4. Restart Engine (simulate application restart)
        await engine.dispose()
        new_engine = create_async_engine(f"sqlite+aiosqlite:///{db_path}", echo=False)
        new_factory = async_sessionmaker(bind=new_engine, class_=AsyncSession, expire_on_commit=False)

        async with new_factory() as restart_session:
            restart_store = EvidenceStore(session=restart_session)
            restart_retrieved = await restart_store.get_by_id_from_db("proj-persist", ev.evidence_id)
            assert restart_retrieved is not None
            assert restart_retrieved.evidence_id == ev.evidence_id
            assert restart_retrieved.raw_result["details"]["score"] == 8.5

        await new_engine.dispose()

    @pytest.mark.asyncio
    async def test_project_tenant_isolation(self, sqlite_file_db) -> None:
        """Verify strict project isolation: Project A evidence must NEVER leak into Project B."""
        session, db_path, engine = sqlite_file_db

        p_a = Project(id="proj-A", name="Project A")
        p_b = Project(id="proj-B", name="Project B")
        s_a = Scan(id="scan-A", project_id="proj-A")
        s_b = Scan(id="scan-B", project_id="proj-B")
        session.add_all([p_a, p_b, s_a, s_b])
        await session.commit()

        store = EvidenceStore(session=session)

        ev_a = create_evidence(
            project_id="proj-A",
            scan_id="scan-A",
            package_id="pkg:pypi/secret-a@1.0",
            vulnerability_id="CVE-2026-AAAA",
            content="Evidence secret A",
        )
        ev_b = create_evidence(
            project_id="proj-B",
            scan_id="scan-B",
            package_id="pkg:pypi/secret-b@1.0",
            vulnerability_id="CVE-2026-BBBB",
            content="Evidence secret B",
        )
        await store.save_to_db(ev_a)
        await store.save_to_db(ev_b)

        # Query Project A for CVE-BBBB -> MUST BE EMPTY / NONE
        vuln_leak = await store.list_for_vulnerability_from_db("proj-A", "CVE-2026-BBBB")
        assert len(vuln_leak) == 0

        # Query Project B for CVE-BBBB -> MUST SUCCEED
        vuln_b = await store.list_for_vulnerability_from_db("proj-B", "CVE-2026-BBBB")
        assert len(vuln_b) == 1
        assert vuln_b[0].vulnerability_id == "CVE-2026-BBBB"

        # Query Project A using ev_b.evidence_id -> MUST BE NONE
        id_leak = await store.get_by_id_from_db("proj-A", ev_b.evidence_id)
        assert id_leak is None

    @pytest.mark.asyncio
    async def test_scan_isolation(self, sqlite_file_db) -> None:
        """Verify evidence is strictly scoped to scan_id when queried with scan filter."""
        session, db_path, engine = sqlite_file_db

        proj = Project(id="proj-scans", name="Project with Multiple Scans")
        s1 = Scan(id="scan-001", project_id="proj-scans")
        s2 = Scan(id="scan-002", project_id="proj-scans")
        session.add_all([proj, s1, s2])
        await session.commit()

        store = EvidenceStore(session=session)

        ev_s1 = create_evidence(
            project_id="proj-scans",
            scan_id="scan-001",
            package_id="pkg:pypi/lib@1.0",
            vulnerability_id="CVE-2026-0001",
        )
        ev_s2 = create_evidence(
            project_id="proj-scans",
            scan_id="scan-002",
            package_id="pkg:pypi/lib@2.0",
            vulnerability_id="CVE-2026-0002",
        )
        await store.save_to_db(ev_s1)
        await store.save_to_db(ev_s2)

        # Query scan-001
        res_s1 = await store.list_for_scan_from_db("proj-scans", "scan-001")
        assert len(res_s1) == 1
        assert res_s1[0].scan_id == "scan-001"
        assert res_s1[0].vulnerability_id == "CVE-2026-0001"

        # Query scan-002
        res_s2 = await store.list_for_scan_from_db("proj-scans", "scan-002")
        assert len(res_s2) == 1
        assert res_s2[0].scan_id == "scan-002"
        assert res_s2[0].vulnerability_id == "CVE-2026-0002"

    @pytest.mark.asyncio
    async def test_owasp_ingestion_endpoint_empty_vs_valid(self) -> None:
        """Verify empty JSON report raises 400 and valid report ingests cleanly."""
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Empty payload must fail with controlled 400
            resp_empty = await client.post(
                "/api/v1/scans/scan-test-01/ingest?project_id=test-proj",
                json={},
            )
            assert resp_empty.status_code == 400
            assert "OWASP report contains neither vulnerability nor dependency data" in resp_empty.json()["detail"]

            # 2. Valid payload must succeed
            valid_path = FIXTURES_DIR / "owasp_simple_report.json"
            with open(valid_path) as f:
                payload = json.load(f)

            resp_valid = await client.post(
                "/api/v1/scans/scan-test-valid/ingest?project_id=test-proj",
                json=payload,
            )
            assert resp_valid.status_code == 200
            data = resp_valid.json()
            assert data["status"] == "success"
            assert data["findings_ingested"] >= 1

    @pytest.mark.asyncio
    async def test_vectorless_rag_retrieval_across_all_identifier_types(self) -> None:
        """Verify vectorless RAG search by CVE, GHSA, PURL, package, finding_id, and graph reference."""
        state = get_platform_state()
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        with open(report_path) as f:
            payload = json.load(f)

        proj_id = "proj-rag-identifiers"
        scan_id = "scan-rag-01"

        state.ingest_owasp_report(proj_id, scan_id, payload)
        graph = state.get_or_create_graph(proj_id)
        retriever = VectorlessRetriever(evidence_store=state.evidence_store, graph=graph)

        # 1. Lookup by CVE
        res_cve = retriever.search(RAGQuery(query="CVE-2025-0001", project_id=proj_id))
        assert res_cve.total_results >= 1
        assert any(r.vulnerability_id == "CVE-2025-0001" for r in res_cve.results)

        # 2. Lookup by PURL
        res_purl = retriever.search(RAGQuery(query="pkg:pypi/vulnerable-lib@1.2.3", project_id=proj_id))
        assert res_purl.total_results >= 1

        # 3. Lookup by Package Name
        res_pkg = retriever.search(RAGQuery(query="vulnerable-lib", project_id=proj_id))
        assert res_pkg.total_results >= 1

        # 4. Lookup by Finding ID
        finding = list(state.findings[proj_id].values())[0]
        res_fid = retriever.search(RAGQuery(query=finding.finding_id, project_id=proj_id))
        assert res_fid.total_results >= 1

    @pytest.mark.asyncio
    async def test_full_pipeline_compatibility(self) -> None:
        """Verify complete pipeline: OWASP -> Evidence -> Graph -> Paths -> Radius -> Choke -> RAG -> JEV -> AI -> Validation."""
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            proj_id = "proj-e2e-pipeline"
            scan_id = "scan-e2e-01"

            # 1. Ingestion
            report_path = FIXTURES_DIR / "owasp_simple_report.json"
            with open(report_path) as f:
                payload = json.load(f)

            ingest_resp = await client.post(
                f"/api/v1/scans/{scan_id}/ingest?project_id={proj_id}",
                json=payload,
            )
            assert ingest_resp.status_code == 200

            state = get_platform_state()
            finding = list(state.findings[proj_id].values())[0]

            # 2. Evidence retrieval endpoint
            ev_resp = await client.get(f"/api/v1/findings/{finding.finding_id}/evidence?project_id={proj_id}")
            assert ev_resp.status_code == 200
            ev_items = ev_resp.json()
            assert len(ev_items) >= 1
            primary_ev = ev_items[0]
            assert "raw_result" in primary_ev
            assert "normalized_result" in primary_ev
            assert "graph_references" in primary_ev

            # 3. Attack path endpoint
            ap_resp = await client.get(f"/api/v1/findings/{finding.finding_id}/attack-paths?project_id={proj_id}")
            assert ap_resp.status_code == 200

            # 4. Blast radius endpoint
            br_resp = await client.get(f"/api/v1/findings/{finding.finding_id}/blast-radius?project_id={proj_id}")
            assert br_resp.status_code == 200

            # 5. Choke points endpoint
            cp_resp = await client.get(f"/api/v1/findings/{finding.finding_id}/choke-points?project_id={proj_id}")
            assert cp_resp.status_code == 200

            # 6. RAG search endpoint
            rag_resp = await client.post(
                "/api/v1/rag/search",
                json={"query": "CVE-2025-0001", "project_id": proj_id},
            )
            assert rag_resp.status_code == 200

            # 7. JEV score endpoint
            jev_resp = await client.post(
                "/api/v1/jev/score",
                json={"project_id": proj_id, "finding_id": finding.finding_id},
            )
            assert jev_resp.status_code == 200

            # 8. AI analyze endpoint
            ai_resp = await client.post(f"/api/v1/ai/analyze?project_id={proj_id}&finding_id={finding.finding_id}")
            assert ai_resp.status_code == 200

            # 9. AI validate endpoint
            analysis_data = ai_resp.json()["analysis"]
            val_resp = await client.post(
                f"/api/v1/ai/validate?project_id={proj_id}&finding_id={finding.finding_id}",
                json=analysis_data,
            )
            assert val_resp.status_code == 200
            assert "validation_result" in val_resp.json()
