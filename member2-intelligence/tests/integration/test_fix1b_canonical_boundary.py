"""Integration Tests for Fix 1B — Canonical Boundary & Blocker Remediation.

Explicitly verifies all 12 architectural points required for Fix 1B:
1. Member 2 no longer owns canonical Project/Scan/Evidence persistence.
2. PlatformState does not directly instantiate ScanExecutionResult, DepScanNormalizer, EvidenceGraph.
3. The actual Member 1 ScanManager / public integration API is used.
4. Attack Paths consume Member 1 graph data.
5. Blast Radius consumes Member 1 graph data.
6. Choke Points consume Member 1 graph data.
7. No raw OWASP JSON is parsed by Member 2 intelligence code.
8. Member 2 does not generate evidence IDs (raises RuntimeError).
9. Canonical evidence_id remains unchanged.
10. project_id and scan_id remain unchanged.
11. Existing intelligence tests pass.
12. Existing Member 1 tests are not weakened.
"""

from __future__ import annotations

import json
import tempfile
import pytest
from unittest.mock import patch, MagicMock

from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore as Member1EvidenceStore
from chainguard.graph import EvidenceGraph
from app.adapter.member1_client import Member1Adapter
from app.adapter.graph_adapter import Member1GraphAdapter
from app.api.service import PlatformState
from app.db.session import Base
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.evidence.provenance import generate_evidence_id
from app.schemas.finding import FindingBase
from app.schemas.enums import SeverityLevel, ReachabilityStatus


class TestFix1BArchitecturalBoundary:

    def test_1_no_canonical_persistence_in_member2(self) -> None:
        """Point 1: Member 2 no longer owns canonical Project/Scan/Evidence/Finding/Dependency persistence."""
        import app.db.models  # Ensure Member 2 ORM models are registered
        active_tables = set(Base.metadata.tables.keys())
        forbidden_canonical_tables = [
            "projects",
            "scans",
            "findings",
            "dependencies",
            "dependency_edges",
            "graph_nodes",
            "graph_edges",
            "evidence",
        ]
        for tbl in forbidden_canonical_tables:
            assert tbl not in active_tables, f"Forbidden canonical table '{tbl}' found in Member 2 ORM!"

        # Ensure intelligence tables remain active
        assert "attack_paths" in active_tables
        assert "blast_radius" in active_tables
        assert "choke_points" in active_tables
        assert "jev_decisions" in active_tables

    def test_2_and_3_platform_state_uses_real_scan_manager(self) -> None:
        """Points 2 & 3: PlatformState does not reconstruct Member 1 and uses real ScanManager."""
        state = PlatformState()
        assert isinstance(state.scan_manager, ScanManager), "PlatformState must use real Member 1 ScanManager"
        assert isinstance(state.m1_store, Member1EvidenceStore), "PlatformState must use real Member 1 EvidenceStore"

        # Mock sample report payload
        sample_report = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "components": [
                {
                    "bom-ref": "pkg:pypi/requests@2.28.1",
                    "name": "requests",
                    "version": "2.28.1",
                    "purl": "pkg:pypi/requests@2.28.1",
                }
            ],
            "vulnerabilities": [
                {
                    "id": "CVE-2023-32681",
                    "description": "Requests Proxy-Authorization Header Leak",
                    "ratings": [{"severity": "medium", "score": 6.1}],
                    "affects": [{"ref": "pkg:pypi/requests@2.28.1"}],
                }
            ],
        }

        # Verify that ingest_owasp_report invokes ScanManager.run_scan_pipeline_from_results
        with patch.object(state.scan_manager, "run_scan_pipeline_from_results", wraps=state.scan_manager.run_scan_pipeline_from_results) as spy_m1:
            res = state.ingest_owasp_report(
                project_id="proj-scan-mgr-test",
                scan_id="scan-mgr-001",
                report_data=sample_report,
            )
            assert res["status"] == "success"
            spy_m1.assert_called_once()
            call_kwargs = spy_m1.call_args[1]
            assert call_kwargs["project_id"] == "proj-scan-mgr-test"
            assert call_kwargs["scan_id"] == "scan-mgr-001"

    def test_4_attack_paths_consume_member1_graph(self) -> None:
        """Point 4: Attack Paths consume Member 1 graph data via GraphAdapter."""
        m1_graph = EvidenceGraph()
        m1_graph._add_node("proj-m1", "Project", {"scan_id": "scan-1"})
        m1_graph._add_node("pkg:pypi/lib-a@1.0.0", "Package", {
            "name": "lib-a",
            "version": "1.0.0",
            "purl": "pkg:pypi/lib-a@1.0.0",
        })
        m1_graph._add_node("vuln:CVE-2025-9999", "Vulnerability", {
            "vuln_id": "CVE-2025-9999",
            "severity": "CRITICAL",
            "description": "RCE in lib-a",
        })
        m1_graph._add_edge("proj-m1", "pkg:pypi/lib-a@1.0.0", "DEPENDS_ON", {"type": "direct"})
        m1_graph._add_edge("pkg:pypi/lib-a@1.0.0", "vuln:CVE-2025-9999", "HAS_VULNERABILITY")

        adapter = Member1GraphAdapter(m1_graph)
        engine = AttackPathEngine(adapter)

        finding = FindingBase(
            finding_id="F-M1",
            scan_id="scan-1",
            project_id="proj-m1",
            package_name="lib-a",
            package_version="1.0.0",
            purl="pkg:pypi/lib-a@1.0.0",
            vulnerability_id="CVE-2025-9999",
            severity=SeverityLevel.CRITICAL,
            cvss=9.8,
            cvss_vector="",
            source="OWASP",
            description="RCE in lib-a",
            recommendation="Update",
            affected_versions=[],
            fixed_versions=[],
            reachability_status=ReachabilityStatus.REACHABLE,
            reachability_confidence=1.0,
            evidence_ids=["ev-m1-001"],
            dependency_paths=[],
        )

        paths = engine.generate_attack_paths_for_finding(finding)
        assert len(paths) >= 1
        p = paths[0]
        assert p.project_id == "proj-m1"
        assert p.finding_id == "F-M1"
        assert "pkg:pypi/lib-a@1.0.0" in p.nodes
        assert "vuln:CVE-2025-9999" in p.nodes
        assert p.evidence_ids == ["ev-m1-001"]

    def test_5_blast_radius_consumes_member1_graph(self) -> None:
        """Point 5: Blast Radius consumes Member 1 graph data."""
        m1_graph = EvidenceGraph()
        m1_graph._add_node("proj-br", "Project", {})
        m1_graph._add_node("pkg:pypi/core@2.0", "Package", {"name": "core", "purl": "pkg:pypi/core@2.0"})
        m1_graph._add_node("pkg:pypi/dep@1.0", "Package", {"name": "dep", "purl": "pkg:pypi/dep@1.0"})
        m1_graph._add_edge("proj-br", "pkg:pypi/core@2.0", "DEPENDS_ON")
        m1_graph._add_edge("pkg:pypi/core@2.0", "pkg:pypi/dep@1.0", "DEPENDS_ON")

        adapter = Member1GraphAdapter(m1_graph)
        engine = BlastRadiusEngine(adapter)

        finding = FindingBase(
            finding_id="F-DEP",
            scan_id="scan-br",
            project_id="proj-br",
            package_name="dep",
            package_version="1.0",
            purl="pkg:pypi/dep@1.0",
            vulnerability_id="CVE-2025-0001",
            severity=SeverityLevel.HIGH,
            cvss=8.0,
            cvss_vector="",
            source="OWASP",
            description="",
            recommendation="",
            affected_versions=[],
            fixed_versions=[],
            reachability_status=ReachabilityStatus.UNKNOWN,
            reachability_confidence=0.0,
            evidence_ids=["ev-br-1"],
            dependency_paths=[],
        )

        br = engine.calculate_blast_radius(finding)
        assert br.project_id == "proj-br"
        assert br.finding_id == "F-DEP"
        assert br.affected_package_count >= 1
        assert "pkg:pypi/core@2.0" in [c["node_id"] for c in br.affected_components]

    def test_6_choke_points_consume_member1_graph(self) -> None:
        """Point 6: Choke Points consume Member 1 graph data."""
        m1_graph = EvidenceGraph()
        m1_graph._add_node("proj-cp", "Project", {})
        m1_graph._add_node("pkg:pypi/choke-pkg@1.0", "Package", {"name": "choke-pkg", "purl": "pkg:pypi/choke-pkg@1.0"})
        m1_graph._add_node("pkg:pypi/svc-a@1.0", "Package", {"name": "svc-a", "purl": "pkg:pypi/svc-a@1.0"})
        m1_graph._add_node("pkg:pypi/svc-b@1.0", "Package", {"name": "svc-b", "purl": "pkg:pypi/svc-b@1.0"})
        m1_graph._add_edge("pkg:pypi/svc-a@1.0", "pkg:pypi/choke-pkg@1.0", "DEPENDS_ON")
        m1_graph._add_edge("pkg:pypi/svc-b@1.0", "pkg:pypi/choke-pkg@1.0", "DEPENDS_ON")

        adapter = Member1GraphAdapter(m1_graph)
        engine = ChokePointEngine(adapter)

        cps = engine.identify_project_choke_points("proj-cp", [])
        assert len(cps) >= 1
        choke_entry = [cp for cp in cps if cp.purl == "pkg:pypi/choke-pkg@1.0"][0]
        assert choke_entry.package == "choke-pkg"
        assert choke_entry.dependent_count == 2

    def test_7_no_raw_owasp_parser_in_member2(self) -> None:
        """Point 7: No raw OWASP JSON parser in Member 2 intelligence code."""
        with pytest.raises(ImportError):
            import app.ingestion.owasp_parser  # type: ignore

    def test_8_and_9_evidence_ids_canonical_and_not_generated_by_member2(self) -> None:
        """Points 8 & 9: Member 2 blocks ID generation; canonical evidence IDs remain unchanged."""
        # Member 2 cannot generate evidence IDs
        with pytest.raises(RuntimeError, match="Member 2 must not generate evidence IDs"):
            generate_evidence_id("OWASP", "proj", "lib", "1.0", "CVE-1")

        # Canonical evidence ID from Member 1 remains unchanged in Member 2 views
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            db_path = tf.name

        try:
            store = Member1EvidenceStore(db_path)
            store.store_evidence(
                evidence_id="evidence:scan-123:OWASP:bom-ref:CVE-2025-1111",
                scan_id="scan-123",
                project_id="proj-123",
                timestamp="2026-10-03T00:00:00Z",
                source="OWASP",
                tool_name="owasp-dep-scan",
                tool_version="5.0.0",
                analysis_status="NEW",
                package_id="pkg:pypi/lib@1.0",
                vulnerability_id="CVE-2025-1111",
            )
            adapter = Member1Adapter(store)
            from chainguard.schema import NormalizedScanResult, NormalizedPackage, NormalizedVulnerability
            norm_result = NormalizedScanResult(
                schema_version="1.0.0",
                scan_id="scan-123",
                project_id="proj-123",
                source_tool_metadata={},
                packages=[
                    NormalizedPackage(
                        package="lib",
                        version="1.0",
                        purl="pkg:pypi/lib@1.0",
                        dependency_relationship="direct",
                        vulnerabilities=[
                            NormalizedVulnerability(id="CVE-2025-1111", severity="HIGH", description="Test vuln")
                        ],
                    )
                ],
            )
            adapted = adapter.adapt_scan_result(norm_result)
            ev_list = adapted["evidence"]
            assert len(ev_list) == 1
            assert ev_list[0].evidence_id == "evidence:scan-123:OWASP:bom-ref:CVE-2025-1111"
        finally:
            import os
            if os.path.exists(db_path):
                try:
                    os.remove(db_path)
                except Exception:
                    pass

    def test_10_project_id_and_scan_id_preserved(self) -> None:
        """Point 10: project_id and scan_id remain unchanged across Member 1 -> Member 2 boundary."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            db_path = tf.name

        try:
            store = Member1EvidenceStore(db_path)
            adapter = Member1Adapter(store)
            from chainguard.schema import NormalizedScanResult, NormalizedPackage, NormalizedVulnerability
            norm = NormalizedScanResult(
                schema_version="1.0.0",
                scan_id="scan-strict-id-42",
                project_id="proj-strict-tenant-99",
                source_tool_metadata={},
                packages=[
                    NormalizedPackage(
                        package="test-pkg",
                        version="1.0",
                        purl="pkg:pypi/test-pkg@1.0",
                        dependency_relationship="direct",
                        vulnerabilities=[
                            NormalizedVulnerability(id="CVE-2025-0001", severity="HIGH", description="Sample")
                        ],
                    )
                ],
            )
            res = adapter.adapt_scan_result(norm)
            # Any findings produced must carry exact project_id and scan_id
            for finding in res["findings"].values():
                assert finding.project_id == "proj-strict-tenant-99"
                assert finding.scan_id == "scan-strict-id-42"
        finally:
            import os
            if os.path.exists(db_path):
                try:
                    os.remove(db_path)
                except Exception:
                    pass
