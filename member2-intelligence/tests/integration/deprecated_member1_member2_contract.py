"""Contract compatibility test between Member 1 (Ingestion / Evidence Foundation)
and Member 2 (Intelligence, Graph Analytics, Vectorless RAG, and Validation).

Verifies that Member 2 consumes Member 1's authoritative outputs directly without
mutating, redefining, or transforming IDs or canonical contracts.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from app.api.service import get_platform_state
from app.graph.builder import GraphBuilder
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.rag import VectorlessRetriever
from app.schemas.enums import ReachabilityStatus, SeverityLevel
from app.schemas.rag import RAGQuery

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


class TestMember1Member2ContractCompatibility:
    @pytest.mark.asyncio
    async def test_authoritative_contract_preservation(self) -> None:
        """Verify project_id, scan_id, PURLs, finding_id, evidence_id, reachability,
        and graph references pass from Member 1 to Member 2 unchanged.
        """
        # 1. Load Member 1 input fixture (OWASP report artifact)
        report_path = FIXTURES_DIR / "owasp_simple_report.json"
        with open(report_path) as f:
            owasp_payload = json.load(f)

        project_id = "proj-contract-verify"
        scan_id = "scan-contract-2026"

        state = get_platform_state()

        # 2. Member 1 Foundation: Ingest, Normalize, Graph, Evidence Store
        ingest_res = state.ingest_owasp_report(
            project_id=project_id,
            scan_id=scan_id,
            report_data=owasp_payload,
        )
        assert ingest_res["status"] == "success"
        assert ingest_res["findings_ingested"] >= 1
        assert ingest_res["dependencies_ingested"] >= 1

        # 3. Verify Member 1 Canonical Identities
        proj_findings = list(state.findings[project_id].values())
        finding = proj_findings[0]
        graph = state.graphs[project_id]

        # Verify field identity preservation
        assert finding.project_id == project_id
        assert finding.scan_id == scan_id
        assert finding.vulnerability_id == "CVE-2025-0001"
        assert finding.package_name == "vulnerable-lib"
        assert finding.package_version == "1.2.3"
        assert finding.purl == "pkg:pypi/vulnerable-lib@1.2.3"
        assert finding.reachability_status == ReachabilityStatus.REACHABLE
        assert finding.severity == SeverityLevel.CRITICAL

        # 4. Verify Member 1 Authoritative Evidence Store
        evidence_list = state.evidence_store.list_all_for_project_in_memory(project_id)
        assert len(evidence_list) >= 2

        primary_ev = next(e for e in evidence_list if e.finding_id == finding.finding_id and e.source == "OWASP dep-scan")
        assert primary_ev.project_id == project_id
        assert primary_ev.scan_id == scan_id
        assert primary_ev.vulnerability_id == finding.vulnerability_id
        assert primary_ev.purl == finding.purl
        assert primary_ev.evidence_id.startswith("E-")

        # 5. Member 2 Consumption: Intelligence Engines
        attack_engine = AttackPathEngine(graph)
        paths = attack_engine.generate_attack_paths_for_finding(finding)
        assert len(paths) >= 1
        assert paths[0].finding_id == finding.finding_id
        assert paths[0].project_id == project_id
        assert paths[0].nodes[-1] == f"VULN:{finding.vulnerability_id}"

        blast_engine = BlastRadiusEngine(graph)
        blast = blast_engine.calculate_blast_radius(finding, attack_paths_count=len(paths))
        assert blast.finding_id == finding.finding_id
        assert blast.project_id == project_id

        choke_engine = ChokePointEngine(graph)
        choke_points = choke_engine.identify_project_choke_points(project_id, [finding])
        assert any(cp.purl == finding.purl for cp in choke_points)

        # 6. Member 2 Consumption: Vectorless RAG Retrieval (Zero Transformation)
        retriever = VectorlessRetriever(evidence_store=state.evidence_store, graph=graph)
        rag_res = retriever.search(
            RAGQuery(
                query=f"{finding.vulnerability_id} {finding.package_name}",
                project_id=project_id,
                finding_id=finding.finding_id,
            )
        )
        assert rag_res.retrieval_method == "vectorless"
        assert rag_res.total_results >= 1
        top_res = rag_res.results[0]
        # Crucial contract assertion: Authoritative Evidence IDs preserved and retrieved untouched
        retrieved_ids = {r.evidence_id for r in rag_res.results}
        assert primary_ev.evidence_id in retrieved_ids
        for r in rag_res.results:
            assert r.evidence_id in {e.evidence_id for e in evidence_list}
            assert r.purl == finding.purl
