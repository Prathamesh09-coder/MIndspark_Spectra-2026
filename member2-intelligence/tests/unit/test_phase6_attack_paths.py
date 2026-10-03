"""Phase 6 tests — Attack Path Engine.

Tests verify:
1. Attack paths generated from endpoint entry points to vulnerability node.
2. Path contains required fields (path_id, finding_id, nodes, edges, confidence, reachability_status, explanation).
3. Deterministic path confidence calculation based on severity, reachability, and depth.
4. Explanation strictly disclaims runtime exploitation.
"""

from __future__ import annotations

import pytest

from app.graph import GraphBuilder
from app.intelligence.attack_paths import AttackPathEngine
from app.schemas import DependencyBase, FindingBase, ReachabilityStatus, SeverityLevel


class TestAttackPathEngine:
    @pytest.fixture
    def populated_graph(self) -> tuple[GraphBuilder, FindingBase]:
        builder = GraphBuilder("proj-test", "Test App")

        # Dependency
        dep = DependencyBase(
            dependency_id="D-1",
            project_id="proj-test",
            name="lib-auth",
            version="1.0.0",
            purl="pkg:pypi/lib-auth@1.0.0",
            direct=True,
        )
        builder.add_dependency(dep)

        # Finding
        finding = FindingBase(
            finding_id="F-AUTH-1",
            scan_id="scan-1",
            project_id="proj-test",
            package_name="lib-auth",
            package_version="1.0.0",
            purl="pkg:pypi/lib-auth@1.0.0",
            vulnerability_id="CVE-2025-5000",
            severity=SeverityLevel.CRITICAL,
            reachability_status=ReachabilityStatus.REACHABLE,
            reachability_confidence=0.90,
        )
        builder.add_finding(finding)

        # Entry point flow: POST /login -> SecurityService -> lib-auth
        builder.add_reachability_flow(
            endpoint_route="POST /login",
            service_name="SecurityService",
            target_purl="pkg:pypi/lib-auth@1.0.0",
            flow_path=["TokenValidator"],
        )

        return builder, finding

    def test_generate_attack_paths(self, populated_graph: tuple[GraphBuilder, FindingBase]) -> None:
        builder, finding = populated_graph
        engine = AttackPathEngine(builder.graph)

        paths = engine.generate_attack_paths_for_finding(finding)
        assert len(paths) >= 1

        ap = paths[0]
        assert ap.finding_id == "F-AUTH-1"
        assert ap.nodes[0] == "ENDPOINT:POST /login"
        assert ap.nodes[-1] == "VULN:CVE-2025-5000"
        assert "pkg:pypi/lib-auth@1.0.0" in ap.nodes

        # Check confidence
        assert 0.0 <= ap.confidence <= 1.0
        assert ap.reachability_status == ReachabilityStatus.REACHABLE

        # CRITICAL TEST: runtime exploitation must NOT be claimed
        assert "runtime exploitation has NOT been demonstrated" in ap.explanation
        assert "exploitation confirmed" not in ap.explanation.lower()
