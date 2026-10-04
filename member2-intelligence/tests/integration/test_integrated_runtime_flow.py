"""End-to-End Integration Tests for Unified Member 1 + Member 2 Runtime Flow.

Validates the full execution chain:
Project
→ Member 1 Ingestion
→ Member 1 ScanManager
→ OWASP Executor (real CLI)
→ Member 1 Normalization
→ Member 1 EvidenceGraph
→ Member 1 EvidenceStore
→ Canonical Scan Result
→ Member 2 Adapter
→ Attack Paths
→ Blast Radius
→ Choke Points
→ Contextual Risk
→ Vectorless RAG
→ JEV
→ AI Analyst
→ Deterministic Validator
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
import pytest

from chainguard.manager import ScanManager
from chainguard.status import AnalysisStatus
from chainguard.store import EvidenceStore as Member1EvidenceStore

from app.llm.base import LLMProvider, LLMGenerationResult
from app.runtime import ChainGuardRuntimePipeline, execute_runtime_pipeline
from app.schemas.enums import ValidationStatus


class ControlledMockLLMProvider(LLMProvider):
    """Deterministic Mock LLM provider for CI test execution."""

    def __init__(self, response_override: dict | None = None):
        self.response_override = response_override or {
            "summary": "Vulnerability CVE-2020-28493 identified in jinja2 2.10.0.",
            "why_it_matters": "ReDoS vulnerability in URL regex handling.",
            "impact": "Potential Denial of Service during template parsing.",
            "reachability_explanation": "Reachability status is UNKNOWN (static analysis only).",
            "attack_path_explanation": "Direct dependency on jinja2.",
            "blast_radius_explanation": "Affects template rendering subsystem.",
            "recommended_action": "Upgrade jinja2 to version 2.11.3.",
            "confidence": "HIGH",
            "evidence_ids": [],
            "unknowns": ["Runtime exploitation has NOT been demonstrated."],
        }
        self.last_prompt: str = ""
        self.last_system_prompt: str = ""

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        import json
        self.last_prompt = prompt
        self.last_system_prompt = system_prompt or ""
        return LLMGenerationResult(
            content=json.dumps(self.response_override),
            model_name="mock-analyst-v1",
            prompt_tokens=150,
            completion_tokens=100,
        )


import apsw
from vdb.lib import db6, cve as vcve, CvssV3, VulnerabilityDetail
from vdb.lib.cve import Vulnerability, CVE1, Containers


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


@pytest.fixture
def runtime_test_env():
    """Setup deterministic test workspace with real project fixture and seeded local vdb."""
    seed_canonical_test_vdb()
    temp_dir = tempfile.mkdtemp(prefix="chainguard_runtime_test_")
    project_dir = os.path.join(temp_dir, "test_project")
    os.makedirs(project_dir, exist_ok=True)

    # Real project manifest
    req_path = os.path.join(project_dir, "requirements.txt")
    with open(req_path, "w", encoding="utf-8") as f:
        f.write("jinja2==2.10.0\n")

    yield {
        "project_dir": project_dir,
        "temp_dir": temp_dir,
    }

    shutil.rmtree(temp_dir, ignore_errors=True)


class TestIntegratedRuntimeFlow:
    """Validates unified runtime execution across Member 1 and Member 2 boundaries."""

    @pytest.mark.asyncio
    async def test_1_real_runtime_pipeline_execution(self, runtime_test_env: dict) -> None:
        """Requirement 1, 5, 6, 7: Execute complete runtime pipeline using real local dep-scan CLI."""
        project_dir = runtime_test_env["project_dir"]
        project_id = "proj-runtime-e2e"

        mock_provider = ControlledMockLLMProvider()
        pipeline = ChainGuardRuntimePipeline(llm_provider=mock_provider)

        try:
            result = await pipeline.execute_project_scan(
                project_path=project_dir,
                project_id=project_id,
            )

            # 1. Verify Scan Execution status
            assert result["project_id"] == project_id
            assert result["status"] in ("COMPLETED", "SUCCESS", "PARTIAL_SUCCESS")
            scan_id = result["scan_id"]
            assert isinstance(scan_id, str) and len(scan_id) > 0

            # 2. Verify Member 1 Canonical Evidence and Graph
            summary = result["summary"]
            assert summary["total_findings"] > 0
            assert summary["total_evidence_records"] > 0
            assert summary["graph_nodes"] > 0
            assert summary["graph_edges"] >= 0

            # 3. Verify Findings Intelligence generated by Member 2
            findings_intel = result["findings_intelligence"]
            assert len(findings_intel) == summary["total_findings"]

            # Derive canonical packages and finding expectations directly from Member 1 findings
            canonical_purls = {f["purl"] for f in result["findings"] if f.get("purl")}
            canonical_vulns = {f["vulnerability_id"] for f in result["findings"] if f.get("vulnerability_id")}
            canonical_pkgs = {f["package_name"].lower() for f in result["findings"] if f.get("package_name")}

            # Verify finding models preserve project_id and scan_id
            for f in result["findings"]:
                assert f["project_id"] == project_id
                assert f["scan_id"] == scan_id

            for finding_id, intel in findings_intel.items():
                finding = intel["finding"]
                # Verify Finding Metadata preserves canonical identity
                assert finding["package"].lower() in canonical_pkgs
                assert finding["purl"] in canonical_purls
                assert finding["vulnerability_id"] in canonical_vulns

                # Validate canonical deterministic finding identity contract: sha256(f"{project_id}:{purl}:{vuln_id}")[:16]
                import hashlib
                expected_finding_id = hashlib.sha256(
                    f"{project_id}:{finding['purl']}:{finding['vulnerability_id']}".encode("utf-8")
                ).hexdigest()[:16]
                assert finding_id == expected_finding_id

                # Verify Reachability Context
                assert "reachability" in intel
                assert intel["reachability"]["status"] in ["REACHABLE", "PARTIAL", "NOT_REACHABLE", "UNKNOWN", "UNAVAILABLE"]

                # Verify Contextual Risk
                assert "contextual_risk" in intel
                assert 0.0 <= intel["contextual_risk"]["risk_score"] <= 100.0

                # Verify Graph Intelligence
                assert "attack_paths" in intel
                assert "blast_radius" in intel
                assert "choke_point" in intel

                # Verify JEV
                assert "jev" in intel
                assert 0.0 <= intel["jev"]["score"] <= 100.0

                # Verify AI Security Analyst
                assert "ai_analysis" in intel
                ai = intel["ai_analysis"]
                assert "summary" in ai
                assert "why_it_matters" in ai
                assert "impact" in ai
                assert "reachability_explanation" in ai
                assert "recommended_action" in ai

                # Verify Deterministic Validator
                assert "validation" in intel
                assert intel["validation"]["status"] in [ValidationStatus.PASS.value, ValidationStatus.REJECTED_CLAIM.value]

        finally:
            pipeline.cleanup()

    @pytest.mark.asyncio
    async def test_2_runtime_provenance_and_exact_identity(self, runtime_test_env: dict) -> None:
        """Requirement 3, 8: Prove exact identity and provenance across Member 1 and Member 2."""
        project_dir = runtime_test_env["project_dir"]
        project_id = "proj-provenance-test"

        pipeline = ChainGuardRuntimePipeline()
        try:
            result = await pipeline.execute_project_scan(
                project_path=project_dir,
                project_id=project_id,
            )
            scan_id = result["scan_id"]

            # Query Member 1 EvidenceStore directly
            m1_evidences = pipeline.m1_store.query(project_id=project_id, scan_id=scan_id)
            m1_ids = {e["evidence_id"] for e in m1_evidences}
            assert len(m1_ids) > 0

            # Verify every evidence record in result matches Member 1
            for finding in result["findings"]:
                for eid in finding["evidence_ids"]:
                    assert eid in m1_ids
                    record = pipeline.m1_store.get_evidence(eid)
                    assert record is not None
                    assert record["project_id"] == project_id
                    assert record["scan_id"] == scan_id
                    assert record["package_id"] == finding["purl"]

        finally:
            pipeline.cleanup()

    @pytest.mark.asyncio
    async def test_3_runtime_failure_and_partial_scan_propagation(self, runtime_test_env: dict) -> None:
        """Requirement 9: Verify failure states propagate gracefully without losing stored evidence."""
        temp_dir = runtime_test_env["temp_dir"]
        non_existent_path = os.path.join(temp_dir, "non_existent_dir_999")
        project_id = "proj-failure-propagation"

        pipeline = ChainGuardRuntimePipeline()
        try:
            # First, seed valid evidence into Member 1 store
            pipeline.m1_store.store_evidence(
                evidence_id="ev-preserved-prior-001",
                scan_id="scan-prior-001",
                project_id=project_id,
                package_id="pkg:pypi/safe-pkg@1.0.0",
                vulnerability_id=None,
                timestamp="2026-10-04T00:00:00Z",
                source="manifest",
                tool_name="ingestion",
                tool_version="1.0.0",
                analysis_status="NEW",
            )

            # Execute scan on invalid directory
            result = await pipeline.execute_project_scan(
                project_path=non_existent_path,
                project_id=project_id,
            )

            # Failure state must propagate cleanly
            assert result["status"] == "FAILED"
            assert result["findings_intelligence"] == {}

            # Previously stored evidence must be completely intact
            preserved = pipeline.m1_store.get_evidence("ev-preserved-prior-001")
            assert preserved is not None
            assert preserved["project_id"] == project_id
            assert preserved["package_id"] == "pkg:pypi/safe-pkg@1.0.0"

        finally:
            pipeline.cleanup()

    @pytest.mark.asyncio
    async def test_4_runtime_multi_tenant_isolation(self, runtime_test_env: dict) -> None:
        """Requirement 4: Verify strict project isolation during concurrent runtime execution."""
        project_dir = runtime_test_env["project_dir"]

        pipeline = ChainGuardRuntimePipeline()
        try:
            res_a = await pipeline.execute_project_scan(project_path=project_dir, project_id="proj-tenant-a")
            res_b = await pipeline.execute_project_scan(project_path=project_dir, project_id="proj-tenant-b")

            scan_a = res_a["scan_id"]
            scan_b = res_b["scan_id"]

            assert scan_a != scan_b

            ev_a = pipeline.m1_store.query(project_id="proj-tenant-a", scan_id=scan_a)
            ev_b = pipeline.m1_store.query(project_id="proj-tenant-b", scan_id=scan_b)

            ids_a = {e["evidence_id"] for e in ev_a}
            ids_b = {e["evidence_id"] for e in ev_b}

            # Evidence IDs must be strictly disjoint between tenants
            assert ids_a.isdisjoint(ids_b)

            # Finding IDs must be strictly disjoint between tenants
            intel_ids_a = set(res_a["findings_intelligence"].keys())
            intel_ids_b = set(res_b["findings_intelligence"].keys())
            assert intel_ids_a.isdisjoint(intel_ids_b)

            # Derive canonical finding purls for tenant A and tenant B
            purls_a = {f["purl"] for f in res_a["findings"]}
            purls_b = {f["purl"] for f in res_b["findings"]}

            # Validate tenant A findings strictly bound to tenant A
            for f in res_a["findings"]:
                assert f["project_id"] == "proj-tenant-a"
                assert f["scan_id"] == scan_a

            for fid, intel in res_a["findings_intelligence"].items():
                finding = intel["finding"]
                assert finding["purl"] in purls_a

            # Validate tenant B findings strictly bound to tenant B
            for f in res_b["findings"]:
                assert f["project_id"] == "proj-tenant-b"
                assert f["scan_id"] == scan_b

            for fid, intel in res_b["findings_intelligence"].items():
                finding = intel["finding"]
                assert finding["purl"] in purls_b

        finally:
            pipeline.cleanup()
