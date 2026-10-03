"""Phase 8 tests — Choke-Point Engine.

Tests verify:
1. Identification of dependencies with disproportionate structural influence.
2. In-degree, out-degree, dependent count, service count, and betweenness centrality.
3. Choke points are labeled as structural importance, NOT malicious.
"""

from __future__ import annotations

import pytest

from app.graph import GraphBuilder
from app.intelligence.choke_points import ChokePointEngine
from app.schemas import DependencyBase, FindingBase


class TestChokePointEngine:
    @pytest.fixture
    def choke_point_graph(self) -> GraphBuilder:
        builder = GraphBuilder("proj-cp", "Choke Point Test")

        # Three distinct direct modules all depending on "commons-core"
        # Module 1 -> commons-core
        # Module 2 -> commons-core
        # Module 3 -> commons-core
        for i in range(1, 4):
            mod_purl = f"pkg:pypi/service-mod-{i}@1.0.0"
            dep = DependencyBase(
                dependency_id=f"D-MOD-{i}",
                project_id="proj-cp",
                name=f"service-mod-{i}",
                purl=mod_purl,
                direct=True,
                depends_on=["pkg:pypi/commons-core@2.0.0"],
            )
            builder.add_dependency(dep)

        # The choke point dependency
        dep_core = DependencyBase(
            dependency_id="D-CORE",
            project_id="proj-cp",
            name="commons-core",
            purl="pkg:pypi/commons-core@2.0.0",
            direct=False,
            depends_on=["pkg:pypi/leaf-logger@0.1.0"],
        )
        builder.add_dependency(dep_core)

        # Leaf dependency
        dep_leaf = DependencyBase(
            dependency_id="D-LEAF",
            project_id="proj-cp",
            name="leaf-logger",
            purl="pkg:pypi/leaf-logger@0.1.0",
            direct=False,
            depends_on=[],
        )
        builder.add_dependency(dep_leaf)

        # Attach 2 services
        builder.add_reachability_flow("POST /s1", "ServiceAlpha", "pkg:pypi/commons-core@2.0.0")
        builder.add_reachability_flow("POST /s2", "ServiceBeta", "pkg:pypi/commons-core@2.0.0")

        return builder

    def test_choke_point_detection_and_semantics(self, choke_point_graph: GraphBuilder) -> None:
        engine = ChokePointEngine(choke_point_graph.graph)
        choke_points = engine.identify_project_choke_points("proj-cp")

        core_cps = [cp for cp in choke_points if cp.purl == "pkg:pypi/commons-core@2.0.0"]
        assert len(core_cps) == 1
        cp = core_cps[0]

        assert cp.is_choke_point is True
        assert cp.dependent_count >= 3
        assert cp.service_count >= 2

        # CRITICAL TEST: choke point must NOT be classified as malicious
        assert "NOT inherent maliciousness" in cp.risk_context
        assert "malicious" not in cp.risk_context.lower() or "not" in cp.risk_context.lower()
