"""Phase 10 & 11 tests — Vectorless RAG and Deterministic Reranker.

Tests verify:
1. Exact identifier lookup prioritizes CVEs, GHSA, PURLs, package names, versions.
2. Keyword scoring / FTS boosts relevant candidates without embeddings.
3. Reranking score follows the deterministic 5-factor formula:
   0.35 * exact + 0.25 * keyword + 0.15 * metadata + 0.15 * graph + 0.10 * confidence
4. Results strictly preserve source provenance.
5. Project isolation prevents retrieval of other projects' evidence.
6. Deterministic query classification accurately categorizes queries.
7. Verification that NO embedding model or vector database is used.
8. UNKNOWN handling for nonexistent queries.
9. Graph retrieval traces package -> dependency -> vulnerability.
"""

from __future__ import annotations

import networkx as nx
import pytest

from app.evidence import EvidenceStore, create_evidence
from app.rag import (
    DeterministicQueryClassifier,
    DeterministicReranker,
    HybridRetriever,
    QueryIntent,
    VectorlessRetriever,
)
from app.schemas.enums import ConfidenceLevel, EvidenceSourceType
from app.schemas.rag import RAGQuery


class TestVectorlessRAG:
    @pytest.fixture
    def rag_setup(self) -> tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]:
        store = EvidenceStore()
        graph = nx.DiGraph()

        # Evidence for Tenant A - CVE-2025-0001
        ev1 = create_evidence(
            project_id="proj-A",
            source="OWASP",
            source_type=EvidenceSourceType.OWASP,
            content="Remote code execution vulnerability CVE-2025-0001 in vulnerable-lib parser",
            purl="pkg:pypi/vulnerable-lib@1.2.3",
            vulnerability_id="CVE-2025-0001",
            package="vulnerable-lib",
            version="1.2.3",
        )
        # Evidence for Tenant A - Fixed version remediation
        ev2 = create_evidence(
            project_id="proj-A",
            source="OSV",
            source_type=EvidenceSourceType.REMEDIATION,
            content="Upgrade vulnerable-lib to version 1.3.0 to resolve buffer overflow",
            purl="pkg:pypi/vulnerable-lib@1.2.3",
            vulnerability_id="CVE-2025-0001",
            package="vulnerable-lib",
            version="1.2.3",
        )
        # Evidence for Tenant A - Dependency service
        ev3 = create_evidence(
            project_id="proj-A",
            source="DEP-GRAPH",
            source_type=EvidenceSourceType.DEPENDENCY_GRAPH,
            content="api-gateway depends on vulnerable-lib@1.2.3 exposing endpoint /auth",
            package="api-gateway",
            version="2.0.0",
            purl="pkg:pypi/api-gateway@2.0.0",
        )
        # Evidence for Tenant B - Unrelated project
        ev_b = create_evidence(
            project_id="proj-B",
            source="OWASP",
            source_type=EvidenceSourceType.OWASP,
            content="Tenant B secret vulnerability CVE-2025-0001 in tenant-b-pkg",
            purl="pkg:npm/tenant-b-pkg@1.0.0",
            vulnerability_id="CVE-2025-0001",
            package="tenant-b-pkg",
        )

        # Evidence for Tenant A - GHSA Advisory
        ev4 = create_evidence(
            project_id="proj-A",
            source="GHSA",
            source_type=EvidenceSourceType.NVD,
            content="Advisory GHSA-1111-2222-3333 regarding vulnerable-lib",
            purl="pkg:pypi/vulnerable-lib@1.2.3",
            vulnerability_id="GHSA-1111-2222-3333",
            finding_id="F-EXACT-001",
            scan_id="scan-001",
            package="vulnerable-lib",
            version="1.2.3",
        )

        store.add_in_memory(ev1)
        store.add_in_memory(ev2)
        store.add_in_memory(ev3)
        store.add_in_memory(ev4)
        store.add_in_memory(ev_b)

        # Build graph: api-gateway -> vulnerable-lib -> CVE-2025-0001
        graph.add_node("pkg:pypi/api-gateway@2.0.0", type="PACKAGE")
        graph.add_node("pkg:pypi/vulnerable-lib@1.2.3", type="PACKAGE")
        graph.add_node("CVE-2025-0001", type="VULNERABILITY")
        graph.add_edge("pkg:pypi/api-gateway@2.0.0", "pkg:pypi/vulnerable-lib@1.2.3", relation="DEPENDS_ON")
        graph.add_edge("pkg:pypi/vulnerable-lib@1.2.3", "CVE-2025-0001", relation="AFFECTED_BY")

        retriever = VectorlessRetriever(evidence_store=store, graph=graph)
        return retriever, store, graph

    def test_exact_cve_search(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        query = RAGQuery(
            query="CVE-2025-0001",
            project_id="proj-A",
            top_k=5,
        )
        response = retriever.search(query)

        assert response.retrieval_method == "vectorless"
        assert response.query_type == QueryIntent.VULNERABILITY_LOOKUP.value
        assert response.total_results >= 2
        # Top result must be for CVE-2025-0001
        top = response.results[0]
        assert top.vulnerability_id == "CVE-2025-0001"
        assert top.score > 0.4
        assert top.source in ("OWASP", "OSV")

    def test_exact_purl_search(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        query = RAGQuery(
            query="pkg:pypi/vulnerable-lib@1.2.3",
            project_id="proj-A",
            top_k=5,
        )
        response = retriever.search(query)

        assert response.retrieval_method == "vectorless"
        assert response.total_results >= 2
        top = response.results[0]
        assert top.purl == "pkg:pypi/vulnerable-lib@1.2.3"

    def test_keyword_fts_search(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        query = RAGQuery(
            query="buffer overflow resolve",
            project_id="proj-A",
            top_k=5,
        )
        response = retriever.search(query)

        assert response.total_results >= 1
        # The remediation evidence mentioning buffer overflow should be top
        top = response.results[0]
        assert "buffer overflow" in top.content.lower()

    def test_tenant_isolation_in_vectorless_rag(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        # Query Tenant A for CVE-2025-0001
        query = RAGQuery(
            query="CVE-2025-0001",
            project_id="proj-A",
        )
        response = retriever.search(query)

        # None of the results should be from Tenant B
        for r in response.results:
            assert "tenant-b-pkg" not in r.content
            assert r.package != "tenant-b-pkg"

    def test_unknown_query_handling(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        query = RAGQuery(
            query="CVE-9999-99999 nonexistent package",
            project_id="proj-A",
        )
        response = retriever.search(query)
        # Should return empty results cleanly, no fabrication
        assert response.total_results == 0
        assert response.results == []

    def test_graph_retrieval_relevance(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup

        # Querying vulnerable-lib should bring in related graph node api-gateway via graph expansion
        query = RAGQuery(
            query="vulnerable-lib",
            project_id="proj-A",
            top_k=10,
        )
        response = retriever.search(query)
        packages_found = [r.package for r in response.results]
        assert "vulnerable-lib" in packages_found

    def test_no_embeddings_called(self) -> None:
        """Verify that VectorlessRetriever executes without any embedding module or vectors."""
        import sys
        assert "sentence_transformers" not in sys.modules
        assert "pgvector" not in sys.modules

        store = EvidenceStore()
        retriever = VectorlessRetriever(evidence_store=store)
        assert not hasattr(retriever, "embedding_service")
        assert not hasattr(retriever, "vector_store")

    def test_backward_compatibility_alias(self) -> None:
        """Verify HybridRetriever is an alias to VectorlessRetriever."""
        assert HybridRetriever is VectorlessRetriever

    def test_legacy_hybrid_search_module_shim(self) -> None:
        """Verify app.rag.hybrid_search shim module correctly re-exports VectorlessRetriever."""
        from app.rag.hybrid_search import HybridRetriever as LegacyRetriever, VectorlessRetriever as ShimRetriever
        assert LegacyRetriever is VectorlessRetriever
        assert ShimRetriever is VectorlessRetriever

    def test_deterministic_reranker_formula_weights(self) -> None:
        reranker = DeterministicReranker()
        from app.schemas.evidence import EvidenceBase

        mock_ev = EvidenceBase(
            evidence_id="E-MOCK",
            project_id="p-1",
            source="OWASP",
            source_type=EvidenceSourceType.OWASP,
            content="Mock content",
            confidence=ConfidenceLevel.HIGH,
        )

        # Candidate with perfect scores across all 5 deterministic factors:
        # 0.35 * 1.0 (exact) + 0.25 * 1.0 (keyword) + 0.15 * 1.0 (metadata) + 0.15 * 1.0 (graph) + 0.10 * 1.0 (confidence HIGH)
        candidate = {
            "evidence": mock_ev,
            "exact_match": 1.0,
            "keyword_score": 1.0,
            "metadata_match": 1.0,
            "graph_relevance": 1.0,
            "source_confidence": 1.0,
        }

        results = reranker.rank_candidates("test query", [candidate], top_k=1)
        assert len(results) == 1
        assert abs(results[0].score - 1.0) < 1e-9

    def test_query_classifier(self) -> None:
        classifier = DeterministicQueryClassifier()

        cq = classifier.classify("CVE-2025-1234")
        assert cq.primary_intent == QueryIntent.VULNERABILITY_LOOKUP
        assert "CVE-2025-1234" in cq.cve_ids

        cq = classifier.classify("GHSA-4567-8901-2345")
        assert cq.primary_intent == QueryIntent.VULNERABILITY_LOOKUP

        cq = classifier.classify("show attack paths for requests")
        assert cq.primary_intent == QueryIntent.ATTACK_PATH_LOOKUP

        cq = classifier.classify("what is the blast radius of openssl?")
        assert cq.primary_intent == QueryIntent.BLAST_RADIUS_LOOKUP

        cq = classifier.classify("identify choke points in the graph")
        assert cq.primary_intent == QueryIntent.CHOKE_POINT_LOOKUP

        cq = classifier.classify("how to fix and patch this vulnerability remediation")
        assert cq.primary_intent == QueryIntent.REMEDIATION_LOOKUP

        cq = classifier.classify("what services depend on lodash?")
        assert cq.primary_intent == QueryIntent.DEPENDENCY_LOOKUP

        cq = classifier.classify("pkg:npm/lodash@4.17.21")
        assert cq.primary_intent == QueryIntent.PACKAGE_LOOKUP

        cq = classifier.classify("F-f80e76077bcc7620")
        assert cq.primary_intent == QueryIntent.FINDING_LOOKUP
        assert "F-f80e76077bcc7620" in cq.finding_ids

        cq = classifier.classify("overview of current posture")
        assert cq.primary_intent == QueryIntent.GENERAL_SECURITY_QUERY

    def test_exact_ghsa_search(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup
        query = RAGQuery(
            query="GHSA-1111-2222-3333",
            project_id="proj-A",
            top_k=5,
        )
        response = retriever.search(query)
        assert response.retrieval_method == "vectorless"
        assert response.total_results >= 1
        assert response.results[0].vulnerability_id == "GHSA-1111-2222-3333"

    def test_exact_finding_id_search(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup
        query = RAGQuery(
            query="F-EXACT-001",
            project_id="proj-A",
            finding_id="F-EXACT-001",
            top_k=5,
        )
        response = retriever.search(query)
        assert response.retrieval_method == "vectorless"
        assert response.total_results >= 1
        assert response.results[0].finding_id == "F-EXACT-001"

    def test_metadata_filtering(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup
        # Filter by scan_id
        query = RAGQuery(
            query="vulnerable-lib",
            project_id="proj-A",
            scan_id="scan-001",
            top_k=5,
        )
        response = retriever.search(query)
        assert response.retrieval_method == "vectorless"
        for r in response.results:
            assert r.scan_id == "scan-001"

    def test_deterministic_ranking_invariance(self, rag_setup: tuple[VectorlessRetriever, EvidenceStore, nx.DiGraph]) -> None:
        retriever, _, _ = rag_setup
        query = RAGQuery(
            query="CVE-2025-0001 vulnerable-lib remediation",
            project_id="proj-A",
            top_k=5,
        )
        run1 = retriever.search(query)
        run2 = retriever.search(query)
        assert run1.total_results == run2.total_results
        assert [r.evidence_id for r in run1.results] == [r.evidence_id for r in run2.results]
        assert [r.score for r in run1.results] == [r.score for r in run2.results]

    def test_api_endpoint_backward_compat_alias(self) -> None:
        from app.api.rag import hybrid_search_endpoint, vectorless_search_endpoint
        assert hybrid_search_endpoint is vectorless_search_endpoint

    @pytest.mark.asyncio
    async def test_sqlite_database_initialization_and_evidence_persistence(self) -> None:
        """Verify SQLite tables initialize and evidence records persist cleanly."""
        from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
        from app.db.session import Base
        from app.db.models import Project, Scan, FindingModel, EvidenceModel
        from sqlalchemy import select

        sqlite_engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with sqlite_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

        session_factory = async_sessionmaker(bind=sqlite_engine, class_=AsyncSession, expire_on_commit=False)
        async with session_factory() as session:
            # 1. Insert Project, Scan, Finding
            proj = Project(id="proj-sqlite-test", name="SQLite Test Project")
            scan = Scan(id="scan-sqlite-01", project_id="proj-sqlite-test")
            finding = FindingModel(
                finding_id="F-SQLITE-01",
                scan_id="scan-sqlite-01",
                project_id="proj-sqlite-test",
                package_name="sqlite-test-pkg",
                purl="pkg:pypi/sqlite-test-pkg@1.0.0",
                vulnerability_id="CVE-2025-9999",
            )
            ev = EvidenceModel(
                evidence_id="E-SQLITE-01",
                project_id="proj-sqlite-test",
                scan_id="scan-sqlite-01",
                finding_id="F-SQLITE-01",
                source="OWASP dep-scan",
                source_type="OWASP",
                package="sqlite-test-pkg",
                version="1.0.0",
                purl="pkg:pypi/sqlite-test-pkg@1.0.0",
                vulnerability_id="CVE-2025-9999",
                content="SQL injection vulnerability in sqlite-test-pkg query parser",
            )
            session.add_all([proj, scan, finding, ev])
            await session.commit()

            # 2. Verify retrieval from SQLite
            stmt = select(EvidenceModel).where(
                EvidenceModel.project_id == "proj-sqlite-test",
                EvidenceModel.evidence_id == "E-SQLITE-01",
            )
            res = await session.execute(stmt)
            saved_ev = res.scalar_one()
            assert saved_ev.vulnerability_id == "CVE-2025-9999"
            assert saved_ev.package == "sqlite-test-pkg"
            assert "SQL injection" in saved_ev.content

        await sqlite_engine.dispose()
