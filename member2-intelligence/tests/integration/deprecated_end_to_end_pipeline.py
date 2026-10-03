"""Phase 25 — Comprehensive End-to-End Integration Test.

Executes the entire ChainGuard pipeline without a real external LLM:
OWASP JSON
↓
Ingestion
↓
Normalization
↓
Database (async SQLite in-memory)
↓
Dependency Graph (NetworkX)
↓
Attack Path Engine
↓
Blast Radius Engine
↓
Choke Point Engine
↓
Evidence Store & Provenance
↓
Vectorless RAG
↓
JEV Adaptive Routing
↓
Mock LLM Security Analyst
↓
Deterministic Validator & Hallucination Filter
↓
Final Response
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker

from app.db.session import Base
from app.db.models import Project, Scan, FindingModel
from app.evidence import EvidenceStore, create_evidence
from app.graph.builder import GraphBuilder
from app.ingestion.normalizer import OWASPNormalizer
from app.ingestion.owasp_parser import DefaultOWASPAdapter
from app.ingestion.validators import IngestionValidator
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.orchestrator import FindingAnalysisOrchestrator
from app.jev.router import JEVRouter
from app.llm.analyst import AISecurityAnalyst
from app.llm.provider import MockLLMProvider
from app.rag import VectorlessRetriever
from app.schemas.enums import EvidenceSourceType, ReachabilityStatus, SeverityLevel
from app.schemas.finding import FindingBase
from app.schemas.rag import RAGQuery
from app.validation.schema_validator import AIResponseValidator

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


class TestFullIntegrationPipeline:
    @pytest_asyncio.fixture
    async def db_session(self) -> AsyncSession:
        engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
        async with session_factory() as session:
            yield session
        await engine.dispose()

    @pytest.mark.asyncio
    async def test_complete_pipeline_flow(self, db_session: AsyncSession) -> None:
        project_id = "proj-e2e"
        scan_id = "scan-e2e-01"

        # 1. Ingestion: Load raw OWASP JSON fixture
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        with open(report_path) as f:
            raw_owasp = json.load(f)

        adapter = DefaultOWASPAdapter()
        parsed = adapter.parse_reports(raw_owasp)

        validator = IngestionValidator()
        validator.validate(parsed)
        assert len(parsed.vulnerabilities) == 1
        assert len(parsed.dependencies) == 3

        # 2. Normalization
        normalizer = OWASPNormalizer()
        findings, deps = normalizer.normalize(parsed, scan_id=scan_id, project_id=project_id)
        assert len(findings) == 1
        norm_finding = findings[0]

        # 3. Database Persistence
        proj_model = Project(id=project_id, name="E2E Project")
        scan_model = Scan(id=scan_id, project_id=project_id, source_tool="owasp-dep-scan")
        find_model = FindingModel(
            finding_id=norm_finding.finding_id,
            scan_id=scan_id,
            project_id=project_id,
            package_name=norm_finding.package_name,
            package_version=norm_finding.package_version,
            purl=norm_finding.purl,
            vulnerability_id=norm_finding.vulnerability_id,
            severity=norm_finding.severity,
            cvss=norm_finding.cvss_score,
            reachability_status=norm_finding.reachability_status,
            reachability_confidence=norm_finding.reachability_confidence,
            fixed_versions=norm_finding.fixed_versions,
        )
        db_session.add_all([proj_model, scan_model, find_model])
        await db_session.commit()

        # 4. Dependency Graph Construction
        graph_builder = GraphBuilder(project_id=project_id)
        from app.schemas.dependency import DependencyBase
        for d in deps:
            dep_schema = DependencyBase(
                dependency_id=d.dependency_id,
                project_id=project_id,
                name=d.name,
                version=d.version,
                purl=d.purl,
                ecosystem=d.ecosystem,
                direct=d.direct,
                depends_on=d.depends_on,
            )
            graph_builder.add_dependency(dep_schema)

        finding_schema = FindingBase(
            finding_id=norm_finding.finding_id,
            scan_id=scan_id,
            project_id=project_id,
            package_name=norm_finding.package_name,
            package_version=norm_finding.package_version,
            purl=norm_finding.purl,
            vulnerability_id=norm_finding.vulnerability_id,
            severity=SeverityLevel(norm_finding.severity),
            cvss=norm_finding.cvss_score,
            reachability_status=ReachabilityStatus(norm_finding.reachability_status),
            reachability_confidence=norm_finding.reachability_confidence,
            fixed_versions=norm_finding.fixed_versions,
            recommendation=norm_finding.recommendation,
        )
        graph_builder.add_finding(finding_schema)

        # Add reachability flow
        graph_builder.add_reachability_flow(
            endpoint_route="POST /upload",
            service_name="UploadService",
            target_purl=norm_finding.purl,
            flow_path=["ParserAdapter"],
        )

        graph = graph_builder.graph
        assert "ENDPOINT:POST /upload" in graph.nodes
        assert norm_finding.purl in graph.nodes

        # 5. Attack Path Engine
        ap_engine = AttackPathEngine(graph)
        paths = ap_engine.generate_attack_paths_for_finding(finding_schema)
        assert len(paths) >= 1
        assert paths[0].confidence > 0.0
        assert "runtime exploitation has NOT been demonstrated" in paths[0].explanation

        # 6. Blast Radius Engine
        br_engine = BlastRadiusEngine(graph)
        blast_radius = br_engine.calculate_blast_radius(finding_schema, attack_paths_count=len(paths))
        assert blast_radius.score > 0.0

        # 7. Choke Point Engine
        cp_engine = ChokePointEngine(graph)
        choke_points = cp_engine.identify_project_choke_points(project_id, [finding_schema])
        assert len(choke_points) >= 1

        # 8. Evidence Store
        evidence_store = EvidenceStore()
        ev1 = create_evidence(
            project_id=project_id,
            scan_id=scan_id,
            finding_id=finding_schema.finding_id,
            source="OWASP dep-scan",
            source_type=EvidenceSourceType.OWASP,
            content=f"Identified {finding_schema.vulnerability_id} in {finding_schema.purl}",
            purl=finding_schema.purl,
            vulnerability_id=finding_schema.vulnerability_id,
        )
        evidence_store.add_in_memory(ev1)
        finding_schema.evidence_ids.append(ev1.evidence_id)

        # 9. Vectorless RAG
        retriever = VectorlessRetriever(evidence_store=evidence_store, graph=graph)
        rag_res = retriever.search(RAGQuery(query="CVE-2025-0001", project_id=project_id))
        assert rag_res.total_results >= 1
        assert rag_res.retrieval_method == "vectorless"

        # 10. JEV Routing
        router = JEVRouter()
        jev_res = router.route_finding(finding_schema, paths, blast_radius)
        assert jev_res.jev_score > 0

        # 11. LLM Analyst (Mock)
        mock_provider = MockLLMProvider()
        analyst = AISecurityAnalyst(provider=mock_provider)
        ai_resp, record = await analyst.analyze_finding(
            finding=finding_schema,
            attack_paths=paths,
            blast_radius=blast_radius,
            choke_point=choke_points[0],
            retrieved_evidence=rag_res.results,
            jev_decision=jev_res,
        )

        # 12. Deterministic Validation
        validator = AIResponseValidator(evidence_store)
        val_result, final_ai = validator.validate_analysis(finding_schema, ai_resp, record)
        assert val_result.overall_status == "PASS"

        # 13. Orchestrator End-to-End
        orchestrator = FindingAnalysisOrchestrator(
            graph=graph,
            evidence_store=evidence_store,
            analyst=analyst,
            retriever=retriever,
            router=router,
            validator=validator,
        )
        final_experience = await orchestrator.analyze_finding(finding_schema, [finding_schema])

        # Validate final output structure matches Phase 28 requirements
        assert final_experience["finding"]["vulnerability_id"] == "CVE-2025-0001"
        assert final_experience["reachability"]["status"] == "REACHABLE"
        assert len(final_experience["attack_paths"]) >= 1
        assert final_experience["blast_radius"]["score"] > 0
        assert "ai_analysis" in final_experience
        assert final_experience["validation"]["status"] == "PASS"
