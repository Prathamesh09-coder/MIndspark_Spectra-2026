"""Adversarial Isolation and Canonical Provenance Test Suite — Fix 2.

Proves:
1. Finding Isolation:
   - Project A finding requested in Project B context returns 404 / NOT_FOUND.
   - No global project fallback search exists.

2. Scan Isolation:
   - Project A scan requested in Project B context returns 404 / NOT_FOUND.
   - Scan ownership cannot be hijacked across projects.

3. Evidence Isolation:
   - Project A evidence requested in Project B context returns None / empty.
   - Cross-scan evidence lookup is strictly rejected.

4. RAG Isolation:
   - Project A RAG query cannot retrieve Project B evidence.
   - Same PURL in Project A and B does not cross-contaminate results.
   - Same CVE in Project A and B does not cross-contaminate results.
   - Scan-specific retrieval cannot retrieve another scan's evidence.

5. Attack Path / Blast Radius / Choke Point Isolation:
   - Project A graph cannot resolve or expose Project B nodes/edges.
   - Cross-project finding passed to engine returns safe empty results.

6. JEV Isolation:
   - Mismatched attack paths or blast radius from Project B passed to Project A finding raises ValueError.

7. AI Analyst Context Isolation:
   - Prompt passed to LLM provider strictly scrubs any cross-project evidence.

8. Validator Isolation:
   - Claim or response citing Project B evidence is rejected and scrubbed.

9. Canonical Provenance & Identity Preservation:
   - Member 2 cannot generate canonical evidence IDs (RuntimeError raised).
   - Member 1 canonical evidence IDs remain 100% preserved.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
import networkx as nx
from httpx import ASGITransport, AsyncClient

from app.api.service import PlatformState, get_platform_state
from app.evidence.confidence import calculate_evidence_confidence
from app.evidence.provenance import (
    create_evidence,
    generate_canonical_evidence_id,
    generate_evidence_id,
)
from app.evidence.store import EvidenceStore
from app.graph.builder import GraphBuilder
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.jev.router import JEVRouter
from app.llm.analyst import AISecurityAnalyst
from app.llm.base import LLMGenerationResult, LLMProvider
from app.main import create_app
from app.rag.retriever import VectorlessRetriever
from app.schemas.ai_response import AIAnalysisRecord, AIAnalystResponse, AIClaim
from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.enums import (
    ConfidenceLevel,
    EvidenceSourceType,
    NodeType,
    ReachabilityStatus,
    SeverityLevel,
    ValidationStatus,
)
from app.schemas.evidence import EvidenceBase
from app.schemas.finding import FindingBase
from app.schemas.rag import RAGQuery
from app.validation.evidence_validator import EvidenceValidator
from app.validation.schema_validator import AIResponseValidator
from chainguard.store import EvidenceStore as Member1EvidenceStore


# ── Helpers & Fixtures ────────────────────────────────────────────────────────

def make_test_finding(
    project_id: str,
    finding_id: str,
    vuln_id: str = "CVE-2025-1000",
    purl: str = "pkg:npm/left-pad@1.3.0",
    scan_id: str = "scan-1",
    evidence_ids: list[str] | None = None,
) -> FindingBase:
    return FindingBase(
        finding_id=finding_id,
        project_id=project_id,
        scan_id=scan_id,
        package_name=purl.split("/")[-1].split("@")[0],
        package_version=purl.split("@")[-1],
        ecosystem="npm",
        purl=purl,
        vulnerability_id=vuln_id,
        severity=SeverityLevel.HIGH,
        cvss=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        source="OWASP",
        description=f"Test vulnerability {vuln_id}",
        recommendation="Upgrade dependency",
        affected_versions=["< 1.4.0"],
        fixed_versions=["1.4.0"],
        reachability_status=ReachabilityStatus.REACHABLE,
        reachability_confidence=0.9,
        evidence_ids=evidence_ids or [],
        dependency_paths=[],
    )


class MockCapturingLLMProvider(LLMProvider):
    """Mock LLM provider that captures the exact prompt and system prompt passed to it."""

    def __init__(self):
        self.last_prompt: str | None = None
        self.last_system_prompt: str | None = None

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.2,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        self.last_prompt = prompt
        self.last_system_prompt = system_prompt
        json_resp = (
            '{"summary": "Test summary", "why_it_matters": "Matters", "impact": "High", '
            '"reachability_explanation": "Reachable via entry", "attack_path_explanation": "Path exists", '
            '"blast_radius_explanation": "Limited", "recommended_action": "Upgrade to 1.4.0", '
            '"confidence": "HIGH", "evidence_ids": ["ev-1"], "unknowns": []}'
        )
        return LLMGenerationResult(content=json_resp, model_name="mock-model", prompt_tokens=100, completion_tokens=50)


# ── Test Cases ────────────────────────────────────────────────────────────────

class TestFix2AdversarialIsolation:
    """Rigorous negative tests verifying that zero cross-tenant leakage is possible."""

    @pytest.mark.asyncio
    async def test_1_finding_isolation_negative(self) -> None:
        """Finding in Project A requested with Project B context MUST return 404 NOT_FOUND."""
        app = create_app()
        state = get_platform_state()

        finding_a = make_test_finding(project_id="proj-A", finding_id="finding-A-001")
        state.findings.setdefault("proj-A", {})["finding-A-001"] = finding_a

        # 1. Direct PlatformState method
        assert state.find_finding("proj-A", "finding-A-001") is not None
        assert state.find_finding("proj-B", "finding-A-001") is None

        # 2. HTTP Endpoint verification
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Authorized request
            resp_ok = await client.get("/api/v1/findings/finding-A-001?project_id=proj-A")
            assert resp_ok.status_code == 200
            assert resp_ok.json()["finding_id"] == "finding-A-001"

            # Adversarial request: Project B requesting Project A finding
            resp_unauth = await client.get("/api/v1/findings/finding-A-001?project_id=proj-B")
            assert resp_unauth.status_code == 404
            assert "not found" in resp_unauth.json()["detail"].lower()

            # Adversarial analyze endpoint: Project B attempting to analyze Project A finding
            resp_analyze_unauth = await client.post("/api/v1/findings/finding-A-001/analyze?project_id=proj-B")
            assert resp_analyze_unauth.status_code == 404

    @pytest.mark.asyncio
    async def test_2_scan_isolation_negative(self) -> None:
        """Scan in Project A requested with Project B context MUST return 404 NOT_FOUND."""
        app = create_app()
        state = get_platform_state()

        state.scans["scan-A-100"] = {
            "scan_id": "scan-A-100",
            "project_id": "proj-A",
            "status": "COMPLETED",
        }

        # 1. Direct state lookup
        assert state.get_scan("proj-A", "scan-A-100") is not None
        assert state.get_scan("proj-B", "scan-A-100") is None

        # 2. HTTP Endpoints
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # Authorized scan lookup
            resp_ok = await client.get("/api/v1/scans/scan-A-100?project_id=proj-A")
            assert resp_ok.status_code == 200
            assert resp_ok.json()["scan_id"] == "scan-A-100"

            # Adversarial scan lookup with Project B
            resp_fail = await client.get("/api/v1/scans/scan-A-100?project_id=proj-B")
            assert resp_fail.status_code == 404

            # Adversarial scan findings lookup
            resp_findings_fail = await client.get("/api/v1/scans/scan-A-100/findings?project_id=proj-B")
            assert resp_findings_fail.status_code == 404

        # 3. Ingestion scan hijacking protection: attempting to ingest existing scan-A-100 under proj-B
        with pytest.raises(ValueError, match="already belongs to project 'proj-A'"):
            state.ingest_owasp_report("proj-B", "scan-A-100", {})

    def test_3_evidence_isolation_negative(self, tmp_path) -> None:
        """Evidence belonging to Project A MUST NOT be returned in Project B context."""
        db_path = str(tmp_path / "test_m1_evidence.db")
        m1_store = Member1EvidenceStore(db_path)
        m1_store.store_evidence(
            evidence_id="evidence:scan-A:bom.json:pkgA:CVE-1",
            scan_id="scan-A",
            project_id="proj-A",
            timestamp="2026-10-03T00:00:00Z",
            source="bom.json",
            tool_name="owasp-dep-scan",
            tool_version="5.0.0",
            analysis_status="NEW",
            package_id="pkg:npm/foo@1.0.0",
            vulnerability_id="CVE-1",
        )

        store = EvidenceStore(m1_store=m1_store)
        # Also add in-memory evidence for proj-A
        ev_mem = EvidenceBase(
            evidence_id="ev-A-mem-1",
            project_id="proj-A",
            scan_id="scan-A",
            finding_id="finding-A-1",
            package_id="pkg:npm/foo@1.0.0",
            vulnerability_id="CVE-1",
            content="Project A confidential evidence",
        )
        store.add_in_memory(ev_mem)

        # Adversarial lookup 1: get_by_id_in_memory with wrong project_id
        assert store.get_by_id_in_memory("proj-B", "ev-A-mem-1") is None
        assert store.get_by_id_in_memory("proj-B", "evidence:scan-A:bom.json:pkgA:CVE-1") is None

        # Adversarial lookup 2: list_all_for_project_in_memory for proj-B
        proj_b_evidences = store.list_all_for_project_in_memory("proj-B")
        assert len(proj_b_evidences) == 0

        # Adversarial lookup 3: list_by_finding_in_memory for proj-B
        finding_ev = store.list_by_finding_in_memory("proj-B", "finding-A-1")
        assert len(finding_ev) == 0

        # Adversarial lookup 4: wrong scan_id within Project A
        assert store.get_by_id_in_memory("proj-A", "ev-A-mem-1", scan_id="scan-WRONG") is None

    def test_4_rag_isolation_adversarial(self) -> None:
        """RAG queries from Project A MUST NEVER retrieve Project B evidence, even with identical PURLs and CVEs."""
        m1_store = Member1EvidenceStore(":memory:")
        store = EvidenceStore(m1_store=m1_store)

        # Same PURL and same CVE exist in both Project A and Project B
        SHARED_PURL = "pkg:npm/shared-auth@2.1.0"
        SHARED_CVE = "CVE-2025-9999"

        ev_a = EvidenceBase(
            evidence_id="ev-proj-A-unique",
            project_id="proj-A",
            scan_id="scan-A-1",
            package_id=SHARED_PURL,
            purl=SHARED_PURL,
            package="shared-auth",
            version="2.1.0",
            vulnerability_id=SHARED_CVE,
            content="Fix available in 2.1.1 for Project A internal build",
        )
        ev_b = EvidenceBase(
            evidence_id="ev-proj-B-confidential",
            project_id="proj-B",
            scan_id="scan-B-1",
            package_id=SHARED_PURL,
            purl=SHARED_PURL,
            package="shared-auth",
            version="2.1.0",
            vulnerability_id=SHARED_CVE,
            content="Project B proprietary secret auth tokens exposed",
        )
        store.add_in_memory(ev_a)
        store.add_in_memory(ev_b)

        retriever_a = VectorlessRetriever(evidence_store=store, graph=nx.DiGraph())

        # Test A: Project A query
        query_a = RAGQuery(
            query=f"{SHARED_CVE} shared-auth 2.1.0 vulnerability fix",
            project_id="proj-A",
            top_k=10,
        )
        resp_a = retriever_a.search(query_a)
        retrieved_ids = [r.evidence_id for r in resp_a.results]
        retrieved_contents = [r.content for r in resp_a.results]

        assert "ev-proj-A-unique" in retrieved_ids
        # MUST NOT retrieve Project B evidence!
        assert "ev-proj-B-confidential" not in retrieved_ids
        assert not any("Project B proprietary secret" in c for c in retrieved_contents)

        # Test B: Scan-specific retrieval isolation
        ev_a_scan2 = EvidenceBase(
            evidence_id="ev-proj-A-scan-2",
            project_id="proj-A",
            scan_id="scan-A-2",
            package_id=SHARED_PURL,
            vulnerability_id=SHARED_CVE,
            content="Scan 2 evidence",
        )
        store.add_in_memory(ev_a_scan2)

        query_scan1 = RAGQuery(
            query=f"{SHARED_CVE} shared-auth fix",
            project_id="proj-A",
            scan_id="scan-A-1",
            top_k=10,
        )
        resp_scan1 = retriever_a.search(query_scan1)
        scan1_ids = [r.evidence_id for r in resp_scan1.results]
        assert "ev-proj-A-unique" in scan1_ids
        assert "ev-proj-A-scan-2" not in scan1_ids

    def test_5_attack_path_blast_radius_choke_point_isolation(self) -> None:
        """Graph intelligence operations MUST NOT traverse or expose another project's nodes."""
        # Create Project A graph: EntryA -> ServiceA -> PkgA
        graph_a = nx.DiGraph()
        graph_a.add_node("https://api.proj-a.com/login", node_type="ENDPOINT", label="Endpoint A")
        graph_a.add_node("ServiceA", node_type="SERVICE", label="Service A")
        graph_a.add_node("pkg:npm/lib-a@1.0.0", node_type="PACKAGE", label="lib-a@1.0.0")
        graph_a.add_node("VULN:CVE-2025-A", node_type="VULNERABILITY", label="CVE-2025-A")
        graph_a.add_edge("https://api.proj-a.com/login", "ServiceA")
        graph_a.add_edge("ServiceA", "pkg:npm/lib-a@1.0.0")
        graph_a.add_edge("pkg:npm/lib-a@1.0.0", "VULN:CVE-2025-A")

        # Create Project B finding
        finding_b = make_test_finding(
            project_id="proj-B",
            finding_id="finding-B-999",
            vuln_id="CVE-2025-B",
            purl="pkg:npm/lib-b@2.0.0",
        )

        # 1. Attack paths on Graph A with Finding B
        ap_engine = AttackPathEngine(graph_a)
        paths = ap_engine.generate_attack_paths_for_finding(finding_b)
        assert len(paths) == 0  # Cannot find path for Project B purl in Project A graph

        # 2. Blast radius on Graph A with Finding B
        br_engine = BlastRadiusEngine(graph_a)
        br = br_engine.calculate_blast_radius(finding_b)
        assert br.affected_package_count == 0
        assert br.score == 0.0

        # 3. Choke points on Graph A
        cp_engine = ChokePointEngine(graph_a)
        chokes = cp_engine.identify_project_choke_points("proj-A", findings=[])
        choke_purls = [cp.purl for cp in chokes]
        assert "pkg:npm/lib-b@2.0.0" not in choke_purls

    def test_6_jev_isolation_negative(self) -> None:
        """JEV router MUST reject context objects belonging to a different project or finding."""
        router = JEVRouter()
        finding_a = make_test_finding(project_id="proj-A", finding_id="finding-A-1")

        # Malicious / cross-project attack path from Project B
        attack_path_b = AttackPathBase(
            path_id="AP-CROSS-PROJECT",
            project_id="proj-B",
            finding_id="finding-B-1",
            nodes=["EntryB", "lib-b"],
            confidence=0.9,
            reachability_status=ReachabilityStatus.REACHABLE,
        )

        with pytest.raises(ValueError, match="Cross-project context violation in JEV routing"):
            router.route_finding(finding=finding_a, attack_paths=[attack_path_b])

        # Malicious / cross-project blast radius from Project B
        blast_radius_b = BlastRadiusBase(
            finding_id="finding-B-1",
            project_id="proj-B",
            score=0.9,
            affected_packages=["lib-b"],
        )

        with pytest.raises(ValueError, match="Cross-project context violation in JEV routing"):
            router.route_finding(finding=finding_a, blast_radius=blast_radius_b)

    @pytest.mark.asyncio
    async def test_7_ai_analyst_prompt_isolation(self) -> None:
        """Prompt passed to the LLM provider MUST NEVER contain cross-project evidence."""
        mock_provider = MockCapturingLLMProvider()
        analyst = AISecurityAnalyst(provider=mock_provider)

        finding_a = make_test_finding(
            project_id="proj-A",
            finding_id="finding-A-1",
            scan_id="scan-A-1",
        )

        ev_proj_a = EvidenceBase(
            evidence_id="ev-A-1",
            project_id="proj-A",
            scan_id="scan-A-1",
            finding_id="finding-A-1",
            source="owasp-dep-scan",
            content="Legitimate Project A vulnerability details",
        )
        ev_proj_b = EvidenceBase(
            evidence_id="ev-B-SECRET",
            project_id="proj-B",
            scan_id="scan-B-1",
            finding_id="finding-B-1",
            source="owasp-dep-scan",
            content="CONFIDENTIAL_PROJECT_B_SECURITY_PAYLOAD",
        )

        store = EvidenceStore()
        store.add_in_memory(ev_proj_a)
        store.add_in_memory(ev_proj_b)

        # Attempt to pass both Project A and Project B search results
        retrieved_results = [
            store.list_all_for_project_in_memory("proj-A")[0],
            store.list_all_for_project_in_memory("proj-B")[0],
        ]
        # Convert to EvidenceSearchResult schema format
        search_results = [
            retriever_a.search(RAGQuery(query="test", project_id="proj-A")).results
            if False else None
        ]

        from app.schemas.rag import EvidenceSearchResult
        mock_retrieved = [
            EvidenceSearchResult(
                evidence_id=ev_proj_a.evidence_id,
                score=0.9,
                reason="Match A",
                source="OWASP",
                source_type=EvidenceSourceType.OWASP,
                content=ev_proj_a.content,
                project_id="proj-A",
                finding_id="finding-A-1",
                scan_id="scan-A-1",
            ),
            EvidenceSearchResult(
                evidence_id=ev_proj_b.evidence_id,
                score=0.9,
                reason="Match B",
                source="OWASP",
                source_type=EvidenceSourceType.OWASP,
                content=ev_proj_b.content,
                project_id="proj-B",
                finding_id="finding-B-1",
                scan_id="scan-B-1",
            ),
        ]

        resp, record = await analyst.analyze_finding(
            finding=finding_a,
            attack_paths=[],
            blast_radius=None,
            choke_point=None,
            retrieved_evidence=mock_retrieved,
        )

        prompt = mock_provider.last_prompt
        assert prompt is not None
        # Assert Project A evidence IS in the prompt
        assert "ev-A-1" in prompt
        assert "Legitimate Project A vulnerability details" in prompt
        # Assert Project B evidence is STRICTLY FILTERED OUT of the prompt
        assert "ev-B-SECRET" not in prompt
        assert "CONFIDENTIAL_PROJECT_B_SECURITY_PAYLOAD" not in prompt

    def test_8_validator_isolation_negative(self) -> None:
        """Validator MUST reject and scrub claims citing Project B evidence in Project A analysis."""
        store = EvidenceStore()
        finding_a = make_test_finding(project_id="proj-A", finding_id="finding-A-1")

        # Evidence in Project A
        store.add_in_memory(
            EvidenceBase(
                evidence_id="ev-A-valid",
                project_id="proj-A",
                scan_id="scan-1",
                finding_id="finding-A-1",
                content="Valid evidence in project A",
            )
        )
        # Evidence in Project B
        store.add_in_memory(
            EvidenceBase(
                evidence_id="ev-B-cross-project",
                project_id="proj-B",
                scan_id="scan-2",
                finding_id="finding-B-1",
                content="Cross-project evidence in project B",
            )
        )

        validator = AIResponseValidator(evidence_store=store)

        # AI response maliciously citing Project B evidence
        ai_resp = AIAnalystResponse(
            summary="Vulnerability summary",
            why_it_matters="Critical",
            impact="Exploitable",
            reachability_explanation="Reachable",
            attack_path_explanation="None",
            blast_radius_explanation="None",
            recommended_action="Upgrade",
            confidence=ConfidenceLevel.HIGH,
            evidence_ids=["ev-A-valid", "ev-B-cross-project"],  # ev-B-cross-project is from Project B!
            unknowns=[],
        )

        record = AIAnalysisRecord(
            analysis_id="rec-1",
            finding_id="finding-A-1",
            project_id="proj-A",
            model_name="mock-model",
            claims=[
                AIClaim(
                    claim_id="clm-1",
                    finding_id="finding-A-1",
                    claim_type="CVE",
                    statement="CVE-2025-1000 confirmed",
                    cited_evidence_ids=["ev-B-cross-project"],  # Cross-project citation in claim!
                )
            ],
        )

        val_result, sanitized = validator.validate_analysis(
            finding=finding_a,
            response=ai_resp,
            record=record,
        )

        # Validation MUST fail / reject
        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert len(val_result.rejected_claims) > 0
        assert any("cross-project" in r.lower() or "unrecognized" in r.lower() for r in val_result.rejected_claims)

        # Sanitized response MUST have scrubbed the cross-project evidence ID!
        assert "ev-B-cross-project" not in sanitized.evidence_ids
        assert "ev-A-valid" in sanitized.evidence_ids

    def test_9_canonical_provenance_and_preservation(self) -> None:
        """Member 2 must NEVER generate evidence IDs, and Member 1 canonical evidence IDs must remain identical."""
        # 1. Member 2 cannot generate evidence IDs
        with pytest.raises(RuntimeError, match="Member 2 must not generate evidence IDs"):
            generate_evidence_id()

        # 2. Member 2 cannot generate canonical evidence IDs
        with pytest.raises(RuntimeError, match="Member 2 must not generate canonical evidence IDs"):
            generate_canonical_evidence_id()

        # 3. Member 2 create_evidence without canonical evidence_id raises RuntimeError
        with pytest.raises(RuntimeError, match="Evidence IDs must originate from Member 1"):
            create_evidence(project_id="proj-1", evidence_id=None)

        # 4. Canonical evidence_id is preserved identically
        canonical_m1_id = "evidence:scan-123:bom.json:pkg:npm/left-pad@1.3.0:CVE-2025-1000"
        ev = create_evidence(
            project_id="proj-1",
            evidence_id=canonical_m1_id,
            content="Canonical evidence from Member 1",
        )
        assert ev.evidence_id == canonical_m1_id
