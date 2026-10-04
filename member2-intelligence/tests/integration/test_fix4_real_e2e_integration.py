"""Fix 4 — Comprehensive Member 1 -> Member 2 Real Integration Test Suite.

Proves:
1. Real Member 1 -> Member 2 End-to-End Pipeline:
   Project Fixture
   -> Member 1 Project Ingestion (ingest_project)
   -> Member 1 ScanManager (run_scan_pipeline)
   -> Member 1 OWASP Executor (DepScanExecutor)
   -> Actual local OWASP dep-scan CLI execution
   -> Actual generated OWASP output (sbom-universal.cdx.json & sbom-universal.vdr.json)
   -> Member 1 Normalization (DepScanNormalizer)
   -> Member 1 Security Evidence Graph (EvidenceGraph)
   -> Member 1 EvidenceStore (EvidenceStore)
   -> Member 1 Scan Result (get_scan)
   -> Member 2 Member1Adapter / Member1GraphAdapter
   -> Attack Paths (AttackPathEngine)
   -> Blast Radius (BlastRadiusEngine)
   -> Choke Points (ChokePointEngine)
   -> Contextual Risk (ContextualRiskEngine)
   -> Vectorless RAG (VectorlessRetriever)
   -> JEV (JEVRouter)
   -> AI Security Analyst (AISecurityAnalyst)
   -> Deterministic Validator (AIResponseValidator)

2. Member 1 Evidence Ownership & RAG Flow:
   Member 1 EvidenceStore -> Member 1 adapter -> Member 2 Vectorless RAG -> retrieved evidence.
   Member 2 does not maintain independent canonical persistence.

3. Exact Canonical Identity Parity:
   Asserts exact set equality between Member 1 canonical evidence and Member 2 views:
   member2_consumed_evidence_ids == member1_authoritative_evidence_ids

4. Graph Provenance:
   Member1GraphAdapter is the sole canonical graph boundary.
   AttackPath, BlastRadius, ChokePoint, and ContextualRisk engines consume Member 1 graph data.

5. Multi-Tenant & Multi-Scan RAG Isolation:
   Overlapping PURLs, CVEs, package names between Project A/B and Scan A/B remain strictly isolated.

6. AI Context Isolation:
   Prompt context contains only authorized project evidence and static-analysis limitations.

7. Adversarial Validator Security:
   Rejects fabricated CVEs, cross-project/cross-scan evidence IDs, invented fix versions, and runtime claims.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import pytest
from typing import AsyncGenerator

import apsw
from vdb.lib import db6, cve as vcve, CvssV3, VulnerabilityDetail
from vdb.lib.cve import Vulnerability, CVE1, Containers

from chainguard.ingestion import ingest_project
from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore as Member1EvidenceStore
from chainguard.graph import EvidenceGraph

from app.adapter.member1_client import Member1Adapter
from app.adapter.graph_adapter import Member1GraphAdapter
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.contextual_risk import ContextualRiskEngine
from app.evidence.store import EvidenceStore
from app.rag.retriever import VectorlessRetriever
from app.jev.router import JEVRouter
from app.llm.base import LLMGenerationResult, LLMProvider
from app.llm.analyst import AISecurityAnalyst
from app.schemas.enums import ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.rag import RAGQuery
from app.validation.schema_validator import AIResponseValidator


def seed_canonical_test_vdb() -> None:
    """Seeds the local vdb SQLite database with verified CVE test records for genuine scan matching."""
    detail_jinja = VulnerabilityDetail.from_dict({
        "cpe_uri": "cpe:2.3:a:jinja2:jinja2:*:*:*:*:*:python:*:*",
        "package": "jinja2",
        "mii": "0",
        "mai": None,
        "mie": None,
        "mae": "2.11.3",
        "severity": "HIGH",
        "description": "ReDoS vulnerability in Jinja2",
        "fixed_location": "2.11.3",
        "package_type": "pypi",
        "is_obsolete": "0",
        "source_update_time": "2021-02-01T00:00:00",
    })
    cvss_jinja = CvssV3(
        base_score=7.5,
        exploitability_score=3.9,
        impact_score=3.6,
        vector_string="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        attack_vector="NETWORK",
        attack_complexity="LOW",
        privileges_required="NONE",
        user_interaction="NONE",
        scope="UNCHANGED",
        confidentiality_impact="NONE",
        integrity_impact="NONE",
        availability_impact="HIGH",
    )
    vuln_jinja = Vulnerability(
        vid="CVE-2020-28493",
        assigner="nvd",
        problem_type="CWE-400",
        score=7.5,
        severity="HIGH",
        description="ReDoS vulnerability in Jinja2",
        related_urls=["https://nvd.nist.gov"],
        details=[detail_jinja],
        cvss_v3=cvss_jinja,
        source_update_time="2021-02-01T00:00:00",
        source_orig_time="2021-02-01T00:00:00",
    )
    meta_jinja = vcve.to_cve_metadata(vuln_jinja)
    cont_jinja = Containers(cna=vcve.to_cve_containers(vuln_jinja))
    rec_jinja = CVE1(
        dataType=vcve.DataType.CVE_RECORD,
        dataVersion=vcve.DataVersion.field_5_1,
        cveMetadata=meta_jinja,
        containers=cont_jinja,
    )
    bytes_jinja = apsw.jsonb_encode(rec_jinja.model_dump(mode="json"))

    db6.reset_connections()
    db_conn, index_conn = db6.get(read_only=False)

    cve_id = "CVE-2020-28493"
    purl_prefix = "pkg:pypi/jinja2"
    vers = "vers:pypi/>=0|<2.11.3"

    db_conn.execute(
        "INSERT OR REPLACE INTO cve_data VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (cve_id, "pypi", "", "jinja2", None, "hash-jinja-123", vers, purl_prefix),
    )
    db_conn.execute(
        "INSERT OR REPLACE INTO cve_source_data VALUES (?, ?)",
        ("hash-jinja-123", bytes_jinja),
    )
    index_conn.execute(
        "INSERT OR REPLACE INTO cve_index VALUES (?, ?, ?, ?, ?, ?)",
        (cve_id, "pypi", "", "jinja2", vers, purl_prefix),
    )
    index_conn.execute(
        "INSERT OR REPLACE INTO cve_metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (cve_id, vers, purl_prefix, "NVD", "HIGH", 7.5, "2021-02-01", "2021-02-01", 0),
    )
    index_conn.execute(
        "INSERT OR REPLACE INTO cve_metadata_text VALUES (?, ?, ?, ?, ?)",
        (cve_id, "GHSA-0000", "", "ReDoS vulnerability in Jinja2", ""),
    )
    db6.reset_connections()


class ControlledMockLLMProvider(LLMProvider):
    """Deterministic, configurable LLM provider capturing exact prompt context."""

    def __init__(self, response_override: dict | None = None):
        self.response_override = response_override
        self.last_prompt = ""
        self.last_system_prompt = ""

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        self.last_prompt = prompt
        self.last_system_prompt = system_prompt or ""

        if self.response_override:
            content = json.dumps(self.response_override)
        else:
            content = json.dumps({
                "summary": "Verified security analysis based on canonical Member 1 evidence.",
                "why_it_matters": "Component is an upstream dependency in the call graph.",
                "impact": "Static graph reachability identified from endpoint to vulnerable dependency.",
                "reachability_explanation": "Reachability confirmed through static call chain analysis.",
                "attack_path_explanation": "Direct entry point path identified.",
                "blast_radius_explanation": "Affects dependent packages in project.",
                "recommended_action": "Review available vendor updates (e.g., jinja2 2.11.3).",
                "confidence": "HIGH",
                "evidence_ids": [],
                "unknowns": [],
            })
        return LLMGenerationResult(
            content=content,
            prompt_tokens=150,
            completion_tokens=80,
            model_name="mock-analyst-model",
        )

    async def stream(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> AsyncGenerator[str, None]:
        yield "mock-chunk"

    async def estimate_cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        return 0.0

    async def health_check(self) -> bool:
        return True


@pytest.fixture
def test_env():
    """Create isolated temporary environment for genuine Member 1 execution."""
    seed_canonical_test_vdb()

    temp_dir = tempfile.mkdtemp(prefix="cg_fix4_real_")
    fixture_dir = os.path.join(temp_dir, "test_project")
    os.makedirs(fixture_dir, exist_ok=True)
    with open(os.path.join(fixture_dir, "requirements.txt"), "w") as f:
        f.write("jinja2==2.10.0\n")

    db_path = os.path.join(temp_dir, "chainguard_canonical.db")
    m1_store = Member1EvidenceStore(db_path=db_path)
    scan_manager = ScanManager(db_path=db_path)

    try:
        yield {
            "temp_dir": temp_dir,
            "db_path": db_path,
            "fixture_dir": fixture_dir,
            "m1_store": m1_store,
            "scan_manager": scan_manager,
        }
    finally:
        try:
            shutil.rmtree(temp_dir, ignore_errors=True)
        except Exception:
            pass


class TestFix4RealIntegration:
    @pytest.mark.asyncio
    async def test_1_real_owasp_depscan_execution_pipeline_e2e(self, test_env: dict) -> None:
        """Task 1: Genuine end-to-end execution through real OWASP dep-scan CLI to validation."""
        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]
        project_id = "real-proj-alpha"

        # 1. Member 1 Project Ingestion
        metadata = ingest_project(fixture_dir)
        assert metadata.ecosystems == ["python"]
        assert "requirements.txt" in metadata.manifests

        # 2. Member 1 ScanManager runs real DepScanExecutor -> dep-scan CLI -> Normalization -> EvidenceGraph -> EvidenceStore
        scan_id = scan_manager.run_scan_pipeline(
            project_path=fixture_dir,
            project_id=project_id,
            store=m1_store,
        )
        assert scan_id is not None
        m1_scan = scan_manager.get_scan(scan_id)
        assert m1_scan is not None
        assert m1_scan["status"] == "COMPLETED"
        assert m1_scan["project_id"] == project_id
        assert len(m1_scan["result_refs"]) > 0

        # Assert real OWASP dep-scan CLI generated VDR and CDX files
        vdr_files = [ref for ref in m1_scan["result_refs"] if ref.endswith(".vdr.json")]
        cdx_files = [ref for ref in m1_scan["result_refs"] if ref.endswith(".cdx.json")]
        assert len(vdr_files) > 0, "Real OWASP dep-scan CLI execution must produce a .vdr.json file."
        assert len(cdx_files) > 0, "Real OWASP dep-scan CLI execution must produce a .cdx.json file."

        # 3. Canonical Evidence is in Member 1 EvidenceStore
        m1_evidence_records = m1_store.query(scan_id=scan_id, project_id=project_id)
        assert len(m1_evidence_records) > 0, "Member 1 must produce canonical evidence records."

        # 4. Member 2 Adapter transforms Member 1 scan into Read-Only intelligence views
        adapter = Member1Adapter(m1_store)
        adapted = adapter.adapt_from_scan(scan_id, scan_manager)

        findings = adapted["findings"]
        evidence_list = adapted["evidence"]
        graph_adapter: Member1GraphAdapter = adapted["graph_adapter"]

        assert len(findings) > 0, "Member 1 scan must produce findings."
        assert isinstance(graph_adapter, Member1GraphAdapter)
        assert graph_adapter.authoritative_graph is not None

        # Verify Member 2 EvidenceStore wraps Member 1 store directly
        m2_evidence_store = EvidenceStore(m1_store=m1_store)
        for ev in evidence_list:
            m2_evidence_store.add_in_memory(ev)

        # Pick finding to run intelligence pipeline
        finding: FindingBase = next(iter(findings.values()))

        # 5. Attack Paths
        ap_engine = AttackPathEngine(graph_adapter)
        attack_paths = ap_engine.generate_attack_paths_for_finding(finding)
        assert isinstance(attack_paths, list)
        for ap in attack_paths:
            assert ap.project_id == project_id
            assert "runtime exploitation has NOT been demonstrated" in ap.explanation

        # 6. Blast Radius
        br_engine = BlastRadiusEngine(graph_adapter)
        blast_radius = br_engine.calculate_blast_radius(finding, attack_paths_count=len(attack_paths))
        assert blast_radius.finding_id == finding.finding_id
        assert blast_radius.project_id == project_id

        # 7. Choke Points
        cp_engine = ChokePointEngine(graph_adapter)
        choke_points = cp_engine.identify_project_choke_points(project_id, list(findings.values()))
        assert isinstance(choke_points, list)

        target_choke = next((cp for cp in choke_points if cp.purl == finding.purl), None)

        # 8. Contextual Risk
        risk_engine = ContextualRiskEngine()
        contextual_risk = risk_engine.evaluate_risk(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            choke_point=target_choke,
        )
        assert contextual_risk.project_id == project_id
        assert contextual_risk.finding_id == finding.finding_id
        assert 0.0 <= contextual_risk.risk_score <= 100.0
        assert contextual_risk.static_analysis_only is True
        assert "runtime exploitation has NOT been demonstrated" in contextual_risk.explanation

        # 9. Vectorless RAG
        retriever = VectorlessRetriever(evidence_store=m2_evidence_store, graph=graph_adapter)
        rag_query = RAGQuery(
            query=f"{finding.vulnerability_id} {finding.package_name}",
            project_id=project_id,
            scan_id=scan_id,
            finding_id=finding.finding_id,
        )
        rag_resp = retriever.search(rag_query)
        assert rag_resp.project_id == project_id
        assert len(rag_resp.results) > 0
        for r in rag_resp.results:
            assert r.project_id == project_id
            assert r.scan_id == scan_id
            assert r.evidence_id.startswith("evidence:") or r.evidence_id.startswith("ev-")

        # 10. JEV Routing
        router = JEVRouter()
        jev_res = router.route_finding(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
        )
        assert jev_res.project_id == project_id
        assert jev_res.finding_id == finding.finding_id
        assert 0 <= jev_res.jev_score <= 100

        # 11. AI Security Analyst (with controlled mock provider)
        provider = ControlledMockLLMProvider()
        analyst = AISecurityAnalyst(provider=provider)
        ai_resp, record = await analyst.analyze_finding(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            choke_point=target_choke,
            retrieved_evidence=rag_resp.results,
            jev_decision=jev_res,
        )
        assert ai_resp is not None
        assert record.project_id == project_id
        assert record.finding_id == finding.finding_id

        # 12. Deterministic Validator
        validator = AIResponseValidator(evidence_store=m2_evidence_store)
        val_result, validated_ai_resp = validator.validate_analysis(
            finding=finding,
            response=ai_resp,
            record=record,
        )
        assert val_result.project_id == project_id
        assert val_result.finding_id == finding.finding_id
        assert val_result.overall_status == ValidationStatus.PASS

    def test_2_member1_authoritative_evidence_ownership(self, test_env: dict) -> None:
        """Task 2: Vectorless RAG directly queries Member 1 EvidenceStore without Member 2 local DB."""
        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]
        project_id = "proj-m1-ownership"

        scan_id = scan_manager.run_scan_pipeline(
            project_path=fixture_dir,
            project_id=project_id,
            store=m1_store,
        )

        # Create Member 2 EvidenceStore wrapping Member 1 without ANY in-memory pre-population
        m2_store = EvidenceStore(m1_store=m1_store)
        assert len(m2_store._memory_store) == 0, "Memory store must start empty."

        retriever = VectorlessRetriever(evidence_store=m2_store)
        query = RAGQuery(
            query="CVE-2020-28493 jinja2",
            project_id=project_id,
            scan_id=scan_id,
        )
        resp = retriever.search(query)

        # RAG successfully retrieved evidence directly from Member 1 EvidenceStore
        assert resp.total_results > 0
        for r in resp.results:
            assert r.project_id == project_id
            assert r.scan_id == scan_id
            # Verify record exists in Member 1 EvidenceStore
            m1_record = m1_store.get_evidence(r.evidence_id)
            assert m1_record is not None
            assert m1_record["project_id"] == project_id
            assert m1_record["scan_id"] == scan_id

    def test_3_strengthened_evidence_identity_assertion(self, test_env: dict) -> None:
        """Task 3: Exact equality and strict identity parity between Member 1 and Member 2."""
        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]
        project_id = "proj-identity-verification"

        scan_id = scan_manager.run_scan_pipeline(
            project_path=fixture_dir,
            project_id=project_id,
            store=m1_store,
        )
        m1_scan = scan_manager.get_scan(scan_id)
        m1_evidences = m1_store.query(scan_id=scan_id, project_id=project_id)

        adapter = Member1Adapter(m1_store)
        adapted = adapter.adapt_from_scan(scan_id, scan_manager)

        findings = adapted["findings"]
        evidence_list = adapted["evidence"]

        # Exact equality of consumed canonical evidence ID set
        m1_ev_ids = {r["evidence_id"] for r in m1_evidences}
        m2_ev_ids = {e.evidence_id for e in evidence_list}
        assert m2_ev_ids == m1_ev_ids, (
            f"Exact equality required: Member2 evidence IDs {m2_ev_ids} != Member1 evidence IDs {m1_ev_ids}"
        )

        # Assert no Member 2 evidence ID is generated locally
        for ev in evidence_list:
            m1_match = m1_store.get_evidence(ev.evidence_id)
            assert m1_match is not None
            assert ev.project_id == m1_match["project_id"] == project_id
            assert ev.scan_id == m1_match["scan_id"] == scan_id
            assert ev.source == m1_match["source"]
            assert ev.vulnerability_id == m1_match.get("vulnerability_id")
            assert ev.package_id == m1_match.get("package_id")

        # Assert finding identity matches Member 1 canonical evidence
        for f in findings.values():
            assert f.project_id == project_id
            assert f.scan_id == scan_id
            assert f.package_name is not None and len(f.package_name) > 0
            assert f.purl.startswith("pkg:")
            assert f.vulnerability_id in {r.get("vulnerability_id") for r in m1_evidences}
            assert f.reachability_status.value in ["REACHABLE", "PARTIAL", "NOT_REACHABLE", "UNKNOWN", "UNAVAILABLE"]

    def test_4_graph_provenance_and_zero_duplicate_persistence(self, test_env: dict) -> None:
        """Task 4: Member 2 engines consume Member1GraphAdapter without independent graph persistence."""
        import app.db.models as m2_models
        assert not hasattr(m2_models, "GraphNodeModel")
        assert not hasattr(m2_models, "GraphEdgeModel")
        assert not hasattr(m2_models, "DependencyGraphModel")

        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]
        project_id = "proj-graph-provenance"

        scan_id = scan_manager.run_scan_pipeline(
            project_path=fixture_dir,
            project_id=project_id,
            store=m1_store,
        )
        adapter = Member1Adapter(m1_store)
        adapted = adapter.adapt_from_scan(scan_id, scan_manager)
        graph_adapter: Member1GraphAdapter = adapted["graph_adapter"]

        # 1. Member 1 creates EvidenceGraph
        assert isinstance(graph_adapter.authoritative_graph, EvidenceGraph)
        # 2. Member 2 obtains graph through Member1GraphAdapter
        assert len(graph_adapter) > 0

        finding = next(iter(adapted["findings"].values()))

        # 3. AttackPathEngine uses that graph
        ap_engine = AttackPathEngine(graph_adapter)
        paths = ap_engine.generate_attack_paths_for_finding(finding)
        assert isinstance(paths, list)

        # 4. BlastRadiusEngine uses that graph
        br_engine = BlastRadiusEngine(graph_adapter)
        br = br_engine.calculate_blast_radius(finding, attack_paths_count=len(paths))
        assert br.project_id == project_id

        # 5. ChokePointEngine uses that graph
        cp_engine = ChokePointEngine(graph_adapter)
        cps = cp_engine.identify_project_choke_points(project_id, list(adapted["findings"].values()))
        assert isinstance(cps, list)

        # 6. ContextualRiskEngine consumes Member 1 graph-backed intelligence data
        risk_engine = ContextualRiskEngine()
        risk = risk_engine.evaluate_risk(
            finding=finding,
            attack_paths=paths,
            blast_radius=br,
            choke_point=next((cp for cp in cps if cp.purl == finding.purl), None),
        )
        assert risk.project_id == project_id
        assert 0.0 <= risk.risk_score <= 100.0

    def test_5_rag_strict_multi_tenant_and_multi_scan_boundary(self, test_env: dict) -> None:
        """Task 5: Complete boundary isolation across Project A/B and Scan A/B with overlapping metadata."""
        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]

        # Project A: Scan A1 and Scan A2
        scan_a1 = scan_manager.run_scan_pipeline(fixture_dir, "proj-alpha", m1_store)
        scan_a2 = scan_manager.run_scan_pipeline(fixture_dir, "proj-alpha", m1_store)

        # Project B: Scan B1
        scan_b1 = scan_manager.run_scan_pipeline(fixture_dir, "proj-beta", m1_store)

        ev_a1 = m1_store.query(project_id="proj-alpha", scan_id=scan_a1)
        ev_a2 = m1_store.query(project_id="proj-alpha", scan_id=scan_a2)
        ev_b1 = m1_store.query(project_id="proj-beta", scan_id=scan_b1)

        ids_a1 = {e["evidence_id"] for e in ev_a1}
        ids_a2 = {e["evidence_id"] for e in ev_a2}
        ids_b1 = {e["evidence_id"] for e in ev_b1}

        # Assert disjoint evidence IDs across scans and projects
        assert ids_a1.isdisjoint(ids_a2)
        assert ids_a1.isdisjoint(ids_b1)
        assert ids_a2.isdisjoint(ids_b1)

        m2_store = EvidenceStore(m1_store=m1_store)
        retriever = VectorlessRetriever(evidence_store=m2_store)

        # Derive canonical package and vulnerability identities from actual scan evidence
        assert len(ev_a1) > 0, "Scan A1 produced no canonical evidence"
        canonical_vuln = next((e["vulnerability_id"] for e in ev_a1 if e.get("vulnerability_id")), "CVE-2020-28493")
        canonical_purl = next((e["package_id"] for e in ev_a1 if e.get("package_id")), "pkg:pypi/jinja2@2.10")

        # 1. Project A + Scan A1 query -> ONLY Project A + Scan A1 evidence
        res_a1 = retriever.search(RAGQuery(
            query=f"{canonical_vuln} jinja2",
            project_id="proj-alpha",
            scan_id=scan_a1,
        ))
        assert res_a1.total_results > 0
        for r in res_a1.results:
            assert r.project_id == "proj-alpha"
            assert r.scan_id == scan_a1
            assert r.evidence_id in ids_a1
            assert r.evidence_id not in ids_a2
            assert r.evidence_id not in ids_b1

        # 2. Project B + Scan B1 query -> ONLY Project B + Scan B1 evidence
        res_b1 = retriever.search(RAGQuery(
            query=f"{canonical_vuln} jinja2",
            project_id="proj-beta",
            scan_id=scan_b1,
        ))
        assert res_b1.total_results > 0
        for r in res_b1.results:
            assert r.project_id == "proj-beta"
            assert r.scan_id == scan_b1
            assert r.evidence_id in ids_b1
            assert r.evidence_id not in ids_a1
            assert r.evidence_id not in ids_a2

        # 3. Exact PURL, CVE, and Finding queries cannot escape requested project/scan context
        res_purl = retriever.search(RAGQuery(
            query=canonical_purl,
            project_id="proj-alpha",
            scan_id=scan_a1,
        ))
        assert res_purl.total_results > 0
        for r in res_purl.results:
            assert r.project_id == "proj-alpha"
            assert r.scan_id == scan_a1
            assert r.evidence_id in ids_a1
            assert r.evidence_id not in ids_a2
            assert r.evidence_id not in ids_b1

    @pytest.mark.asyncio
    async def test_6_ai_analyst_context_isolation_proof(self, test_env: dict) -> None:
        """Task 6: AI Security Analyst context contains only authorized project evidence."""
        m1_store: Member1EvidenceStore = test_env["m1_store"]
        scan_manager: ScanManager = test_env["scan_manager"]
        fixture_dir = test_env["fixture_dir"]

        scan_a = scan_manager.run_scan_pipeline(fixture_dir, "proj-ai-alpha", m1_store)
        scan_b = scan_manager.run_scan_pipeline(fixture_dir, "proj-ai-beta", m1_store)

        adapter = Member1Adapter(m1_store)
        adapted_a = adapter.adapt_from_scan(scan_a, scan_manager)
        adapted_b = adapter.adapt_from_scan(scan_b, scan_manager)

        finding_a = next(iter(adapted_a["findings"].values()))
        m2_store_a = EvidenceStore(m1_store=m1_store)
        for ev in adapted_a["evidence"]:
            m2_store_a.add_in_memory(ev)

        retriever_a = VectorlessRetriever(evidence_store=m2_store_a, graph=adapted_a["graph_adapter"])
        rag_resp = retriever_a.search(RAGQuery(
            query=f"{finding_a.vulnerability_id} {finding_a.package_name}",
            project_id="proj-ai-alpha",
            scan_id=scan_a,
            finding_id=finding_a.finding_id,
        ))

        provider = ControlledMockLLMProvider()
        analyst = AISecurityAnalyst(provider=provider)

        ai_resp, record = await analyst.analyze_finding(
            finding=finding_a,
            attack_paths=[],
            blast_radius=None,
            choke_point=None,
            retrieved_evidence=rag_resp.results,
        )

        captured_prompt = provider.last_prompt + "\n" + (provider.last_system_prompt or "")
        # Assert captured prompt context contains authorized fields
        assert "proj-ai-alpha" in captured_prompt
        assert scan_a in captured_prompt
        assert finding_a.finding_id in captured_prompt
        assert finding_a.vulnerability_id in captured_prompt
        assert finding_a.purl in captured_prompt
        assert "Never claim runtime exploitation from static analysis alone" in captured_prompt or "STATIC ANALYSIS" in captured_prompt

        # Assert foreign project/scan evidence is completely absent
        assert "proj-ai-beta" not in captured_prompt
        assert scan_b not in captured_prompt
        for ev_b in adapted_b["evidence"]:
            assert ev_b.evidence_id not in captured_prompt

    @pytest.mark.asyncio
    async def test_7_deterministic_validator_adversarial_rejections(self) -> None:
        """Task 7: Comprehensive validator regression rejecting fabricated, cross-project, and invalid claims."""
        tmp_f = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        tmp_f.close()
        m1_store = Member1EvidenceStore(db_path=tmp_f.name)

        # Seed valid evidence for Project A
        m1_store.store_evidence(
            evidence_id="ev-valid-alpha-001",
            scan_id="scan-val-1",
            project_id="proj-val-a",
            package_id="pkg:pypi/jinja2@2.10.0",
            vulnerability_id="CVE-2020-28493",
            timestamp="2026-10-04T00:00:00Z",
            source="owasp-dep-scan",
            tool_name="dep-scan",
            tool_version="6.3.1",
            analysis_status="NEW",
        )
        # Seed evidence for Project B
        m1_store.store_evidence(
            evidence_id="ev-foreign-beta-002",
            scan_id="scan-val-2",
            project_id="proj-val-b",
            package_id="pkg:pypi/jinja2@2.10.0",
            vulnerability_id="CVE-2020-28493",
            timestamp="2026-10-04T00:00:00Z",
            source="owasp-dep-scan",
            tool_name="dep-scan",
            tool_version="6.3.1",
            analysis_status="NEW",
        )

        m2_store = EvidenceStore(m1_store=m1_store)
        validator = AIResponseValidator(evidence_store=m2_store)

        finding = FindingBase(
            finding_id="F-VAL-01",
            scan_id="scan-val-1",
            project_id="proj-val-a",
            package_name="jinja2",
            package_version="2.10.0",
            purl="pkg:pypi/jinja2@2.10.0",
            vulnerability_id="CVE-2020-28493",
            severity="HIGH",
            reachability_status="UNKNOWN",
            fixed_versions=["2.11.3"],
            evidence_ids=["ev-valid-alpha-001"],
        )

        # Adversarial response violating every validation boundary:
        # 1. Fabricated CVE
        # 2. Fabricated evidence ID
        # 3. Cross-project evidence ID (ev-foreign-beta-002)
        # 4. Invented remediation version (99.9.9)
        # 5. Unsupported runtime exploitation claim ("exploitation confirmed")
        # 6. UNKNOWN reachability claimed as "confirmed reachable"
        adversarial_json = {
            "summary": "This finding CVE-2099-9999 is actively exploitable.",
            "why_it_matters": "Zero-day risk.",
            "impact": "Remote code execution exploitation confirmed in production.",
            "reachability_explanation": "This package is confirmed reachable through call graph.",
            "attack_path_explanation": "Direct exploit route.",
            "blast_radius_explanation": "Total server takeover.",
            "recommended_action": "Upgrade to version 99.9.9 immediately.",
            "confidence": "HIGH",
            "evidence_ids": ["ev-valid-alpha-001", "ev-foreign-beta-002", "ev-fabricated-999"],
            "unknowns": [],
        }

        mock_provider = ControlledMockLLMProvider(response_override=adversarial_json)
        analyst = AISecurityAnalyst(provider=mock_provider)
        ai_resp, record = await analyst.analyze_finding(
            finding=finding,
            attack_paths=[],
            blast_radius=None,
            choke_point=None,
            retrieved_evidence=[],
        )

        val_result, sanitized_resp = validator.validate_analysis(
            finding=finding,
            response=ai_resp,
            record=record,
        )

        # Assert Validator rejects adversarial claims
        assert val_result.overall_status == ValidationStatus.REJECTED_CLAIM
        assert len(val_result.rejected_claims) > 0

        # Assert cross-project and fabricated evidence IDs stripped
        assert "ev-foreign-beta-002" not in sanitized_resp.evidence_ids
        assert "ev-fabricated-999" not in sanitized_resp.evidence_ids
        assert "ev-valid-alpha-001" in sanitized_resp.evidence_ids

        # Assert unconfirmed runtime claims sanitized
        assert "Runtime exploitation has NOT been confirmed" in sanitized_resp.impact
