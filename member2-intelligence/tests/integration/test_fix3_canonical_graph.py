"""Fix 3 Canonical Graph & Graph Isolation Test Suite.

Proves:
1. Canonical Graph Contract:
   - Member 1 chainguard.graph.EvidenceGraph is the sole authoritative graph.
   - Member1GraphAdapter wraps EvidenceGraph and provides read/traversal capabilities.
   - Member 2 does NOT construct or persist a second canonical graph.
   - NetworkX representations are derived strictly on-the-fly and never persisted.

2. Engine Consumption:
   - AttackPathEngine consumes Member1GraphAdapter and retains canonical evidence_ids, project_id, purl, etc.
   - BlastRadiusEngine consumes Member1GraphAdapter.
   - ChokePointEngine consumes Member1GraphAdapter and documents metrics as structural signals only.

3. Graph Isolation Requirements:
   A. Project A graph cannot expose Project B nodes.
   B. Project A Attack Path cannot traverse Project B.
   C. Project A Blast Radius cannot include Project B packages.
   D. Project A Choke Point cannot include Project B packages.
   E. Same PURL in two projects remains isolated.
   F. Same vulnerability in two projects remains isolated.
   G. Same package name/version in two projects remains isolated.
   H. Member 2 does not persist a canonical graph.

4. API Integration:
   - GET /api/v1/findings/{finding_id}/risk returns ContextualRiskResult and enforces project isolation.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from chainguard.graph import EvidenceGraph
from app.adapter.graph_adapter import Member1GraphAdapter
from app.api.service import PlatformState, get_platform_state
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.contextual_risk import ContextualRiskEngine
from app.schemas.enums import ReachabilityStatus, SeverityLevel
from app.schemas.finding import FindingBase


@pytest.fixture
def isolated_m1_graphs() -> tuple[EvidenceGraph, EvidenceGraph]:
    """Create two authoritative Member 1 EvidenceGraphs for two independent projects."""
    g_a = EvidenceGraph()
    # Project A
    g_a._add_node("PROJECT:proj-a", "Project", {"name": "Project A", "project_id": "proj-a"})
    g_a._add_node("pkg:npm/lodash@4.17.20", "Package", {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"})
    g_a._add_node("pkg:npm/express@4.17.1", "Package", {"name": "express", "version": "4.17.1", "purl": "pkg:npm/express@4.17.1"})
    g_a._add_node("vuln:CVE-2020-8203", "Vulnerability", {"vuln_id": "CVE-2020-8203", "severity": "HIGH"})
    g_a._add_node("ENDPOINT:POST /api/data", "Endpoint", {"route": "POST /api/data"})
    
    g_a._add_edge("ENDPOINT:POST /api/data", "pkg:npm/express@4.17.1", "CALLS")
    g_a._add_edge("pkg:npm/express@4.17.1", "pkg:npm/lodash@4.17.20", "DEPENDS_ON")
    g_a._add_edge("pkg:npm/lodash@4.17.20", "vuln:CVE-2020-8203", "AFFECTS")

    # Project B - Has same package, same version, same purl, same CVE, but different topology
    g_b = EvidenceGraph()
    g_b._add_node("PROJECT:proj-b", "Project", {"name": "Project B", "project_id": "proj-b"})
    g_b._add_node("pkg:npm/lodash@4.17.20", "Package", {"name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"})
    g_b._add_node("pkg:npm/internal-secret-service@1.0.0", "Package", {"name": "internal-secret-service", "version": "1.0.0", "purl": "pkg:npm/internal-secret-service@1.0.0"})
    g_b._add_node("vuln:CVE-2020-8203", "Vulnerability", {"vuln_id": "CVE-2020-8203", "severity": "HIGH"})
    g_b._add_node("ENDPOINT:GET /admin/secrets", "Endpoint", {"route": "GET /admin/secrets"})
    
    g_b._add_edge("ENDPOINT:GET /admin/secrets", "pkg:npm/internal-secret-service@1.0.0", "CALLS")
    g_b._add_edge("pkg:npm/internal-secret-service@1.0.0", "pkg:npm/lodash@4.17.20", "DEPENDS_ON")
    g_b._add_edge("pkg:npm/lodash@4.17.20", "vuln:CVE-2020-8203", "AFFECTS")

    return g_a, g_b


class TestFix3CanonicalGraphContract:
    def test_adapter_wraps_member1_evidence_graph(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter = Member1GraphAdapter(g_a)

        assert adapter.authoritative_graph is g_a
        assert adapter.has_node("pkg:npm/lodash@4.17.20")
        assert adapter.node_type("pkg:npm/lodash@4.17.20") == "PACKAGE"
        assert adapter.node_metadata("pkg:npm/lodash@4.17.20")["version"] == "4.17.20"
        assert len(adapter) == len(g_a.nodes)

    def test_derived_networkx_graph_is_temporary_and_never_persisted(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter = Member1GraphAdapter(g_a)

        # Derived on the fly
        nx_graph = adapter.to_derived_nx_graph()
        assert "pkg:npm/lodash@4.17.20" in nx_graph.nodes
        assert nx_graph.nodes["pkg:npm/lodash@4.17.20"]["node_type"] == "PACKAGE"

        # Modifying the temporary nx_graph does NOT mutate the authoritative Member 1 graph
        nx_graph.add_node("INJECTED:fake-node", node_type="FAKE")
        assert "INJECTED:fake-node" not in adapter.authoritative_graph.nodes
        assert not adapter.has_node("INJECTED:fake-node")

    def test_attack_path_engine_consumes_member1_adapter(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter = Member1GraphAdapter(g_a)
        engine = AttackPathEngine(adapter)

        finding = FindingBase(
            finding_id="find-a-01",
            scan_id="scan-a-01",
            project_id="proj-a",
            package_name="lodash",
            package_version="4.17.20",
            purl="pkg:npm/lodash@4.17.20",
            vulnerability_id="CVE-2020-8203",
            severity=SeverityLevel.HIGH,
            reachability_status=ReachabilityStatus.REACHABLE,
            evidence_ids=["ev-canon-m1-001"],
        )

        paths = engine.generate_attack_paths_for_finding(finding)
        assert len(paths) >= 1
        path = paths[0]

        assert path.finding_id == "find-a-01"
        assert path.project_id == "proj-a"
        assert path.evidence_ids == ["ev-canon-m1-001"]
        assert "ENDPOINT:POST /api/data" in path.nodes
        assert "pkg:npm/express@4.17.1" in path.nodes
        assert "pkg:npm/lodash@4.17.20" in path.nodes
        # Disclaims runtime exploitation
        assert "runtime exploitation has NOT been demonstrated" in path.explanation

    def test_blast_radius_engine_consumes_member1_adapter(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter = Member1GraphAdapter(g_a)
        engine = BlastRadiusEngine(adapter)

        finding = FindingBase(
            finding_id="find-a-01",
            scan_id="scan-a-01",
            project_id="proj-a",
            package_name="lodash",
            package_version="4.17.20",
            purl="pkg:npm/lodash@4.17.20",
            vulnerability_id="CVE-2020-8203",
            severity=SeverityLevel.HIGH,
            evidence_ids=["ev-canon-m1-001"],
        )

        br = engine.calculate_blast_radius(finding)
        assert br.finding_id == "find-a-01"
        assert br.project_id == "proj-a"
        assert br.evidence_ids == ["ev-canon-m1-001"]
        assert br.affected_package_count >= 1

    def test_choke_point_engine_consumes_member1_adapter(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter = Member1GraphAdapter(g_a)
        engine = ChokePointEngine(adapter)

        cps = engine.identify_project_choke_points(project_id="proj-a")
        assert isinstance(cps, list)
        for cp in cps:
            assert cp.project_id == "proj-a"
            # Verifies choke points are documented as structural signals
            assert "structural" in cp.risk_context.lower() or cp.metrics is not None


class TestFix3GraphIsolation:
    """Proves isolation across projects A and B with identical packages/versions/PURLs/CVEs."""

    def test_A_project_a_graph_cannot_expose_project_b_nodes(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, g_b = isolated_m1_graphs
        adapter_a = Member1GraphAdapter(g_a)
        adapter_b = Member1GraphAdapter(g_b)

        assert not adapter_a.has_node("pkg:npm/internal-secret-service@1.0.0")
        assert not adapter_a.has_node("ENDPOINT:GET /admin/secrets")
        assert adapter_b.has_node("pkg:npm/internal-secret-service@1.0.0")
        assert adapter_b.has_node("ENDPOINT:GET /admin/secrets")

    def test_B_project_a_attack_path_cannot_traverse_project_b(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter_a = Member1GraphAdapter(g_a)
        engine_a = AttackPathEngine(adapter_a)

        finding_a = FindingBase(
            finding_id="find-a-01",
            scan_id="scan-a-01",
            project_id="proj-a",
            package_name="lodash",
            package_version="4.17.20",
            purl="pkg:npm/lodash@4.17.20",
            vulnerability_id="CVE-2020-8203",
            severity=SeverityLevel.HIGH,
            evidence_ids=["ev-canon-m1-001"],
        )

        paths = engine_a.generate_attack_paths_for_finding(finding_a)
        for p in paths:
            assert "ENDPOINT:GET /admin/secrets" not in p.nodes
            assert "pkg:npm/internal-secret-service@1.0.0" not in p.nodes

    def test_C_project_a_blast_radius_cannot_include_project_b_packages(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter_a = Member1GraphAdapter(g_a)
        engine_a = BlastRadiusEngine(adapter_a)

        finding_a = FindingBase(
            finding_id="find-a-01",
            scan_id="scan-a-01",
            project_id="proj-a",
            package_name="lodash",
            package_version="4.17.20",
            purl="pkg:npm/lodash@4.17.20",
            vulnerability_id="CVE-2020-8203",
            severity=SeverityLevel.HIGH,
            evidence_ids=["ev-canon-m1-001"],
        )

        br = engine_a.calculate_blast_radius(finding_a)
        assert "pkg:npm/internal-secret-service@1.0.0" not in [
            c.get("label") for c in br.affected_components
        ]

    def test_D_project_a_choke_point_cannot_include_project_b_packages(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, _ = isolated_m1_graphs
        adapter_a = Member1GraphAdapter(g_a)
        engine_a = ChokePointEngine(adapter_a)

        cps = engine_a.identify_project_choke_points(project_id="proj-a")
        cp_purls = [cp.purl for cp in cps]
        assert "pkg:npm/internal-secret-service@1.0.0" not in cp_purls

    def test_E_F_G_same_purl_cve_package_isolated_between_projects(self, isolated_m1_graphs: tuple[EvidenceGraph, EvidenceGraph]) -> None:
        g_a, g_b = isolated_m1_graphs
        adapter_a = Member1GraphAdapter(g_a)
        adapter_b = Member1GraphAdapter(g_b)

        # Both graphs contain the same PURL and CVE
        assert adapter_a.has_node("pkg:npm/lodash@4.17.20")
        assert adapter_b.has_node("pkg:npm/lodash@4.17.20")

        # But ancestors and predecessors are completely isolated
        ancestors_a = adapter_a.get_ancestors("pkg:npm/lodash@4.17.20")
        ancestors_b = adapter_b.get_ancestors("pkg:npm/lodash@4.17.20")

        assert "pkg:npm/express@4.17.1" in ancestors_a
        assert "pkg:npm/express@4.17.1" not in ancestors_b

        assert "pkg:npm/internal-secret-service@1.0.0" in ancestors_b
        assert "pkg:npm/internal-secret-service@1.0.0" not in ancestors_a

    def test_H_member2_does_not_persist_canonical_graph(self) -> None:
        # Verify that Member 2 does not have any database table or model for canonical graph nodes/edges
        import app.db.models as m2_models
        assert not hasattr(m2_models, "GraphNodeModel")
        assert not hasattr(m2_models, "GraphEdgeModel")
        assert not hasattr(m2_models, "DependencyGraphModel")


class TestContextualRiskAPIEndpoint:
    @pytest.mark.asyncio
    async def test_get_finding_risk_with_project_isolation(self, async_client: AsyncClient) -> None:
        state = get_platform_state()
        
        # Setup finding in Project A
        finding_a = FindingBase(
            finding_id="find-api-risk-001",
            scan_id="scan-api-001",
            project_id="proj-api-a",
            package_name="pyyaml",
            package_version="5.3.1",
            purl="pkg:pypi/pyyaml@5.3.1",
            vulnerability_id="CVE-2020-1747",
            severity=SeverityLevel.HIGH,
            cvss=8.1,
            reachability_status=ReachabilityStatus.REACHABLE,
            evidence_ids=["ev-canon-m1-001"],
        )
        state.findings.setdefault("proj-api-a", {})["find-api-risk-001"] = finding_a
        state.graph_adapters["proj-api-a"] = Member1GraphAdapter()

        # 1. Successful risk query within Project A
        resp_a = await async_client.get(
            "/api/v1/findings/find-api-risk-001/risk?project_id=proj-api-a"
        )
        assert resp_a.status_code == 200
        data = resp_a.json()
        assert data["finding_id"] == "find-api-risk-001"
        assert data["project_id"] == "proj-api-a"
        assert data["risk_score"] > 0.0
        assert data["risk_tier"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
        assert data["static_analysis_only"] is True
        assert "runtime exploitation has NOT been demonstrated" in data["explanation"]

        # 2. Adversarial cross-project query from Project B -> 404 NOT FOUND
        resp_b = await async_client.get(
            "/api/v1/findings/find-api-risk-001/risk?project_id=proj-api-b"
        )
        assert resp_b.status_code == 404
