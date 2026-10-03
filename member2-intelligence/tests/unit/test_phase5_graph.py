"""Phase 5 tests — Dependency Graph and NetworkX algorithms.

Tests verify:
1. GraphBuilder builds connected graph from dependencies and findings.
2. PURLs are primary node identifiers.
3. GraphTraversal finds ancestors, descendants, and depth correctly.
4. Traversal finds attack paths from entry points (endpoints) to vulnerable libraries.
5. GraphAlgorithms calculates deterministic centrality and degrees.
"""

from __future__ import annotations

import pytest

from app.graph import GraphAlgorithms, GraphBuilder, GraphTraversal
from app.schemas import DependencyBase, FindingBase, ReachabilityStatus, SeverityLevel


class TestDependencyGraph:
    @pytest.fixture
    def sample_graph_builder(self) -> GraphBuilder:
        builder = GraphBuilder(project_id="proj-test", project_name="TestProject")

        # Direct dependency A
        dep_a = DependencyBase(
            dependency_id="D-A",
            project_id="proj-test",
            name="web-framework",
            version="1.0.0",
            purl="pkg:pypi/web-framework@1.0.0",
            direct=True,
            depends_on=["pkg:pypi/core-lib@2.0.0"],
        )
        # Transitive dependency B
        dep_b = DependencyBase(
            dependency_id="D-B",
            project_id="proj-test",
            name="core-lib",
            version="2.0.0",
            purl="pkg:pypi/core-lib@2.0.0",
            direct=False,
            depends_on=["pkg:pypi/vuln-parser@0.1.0"],
        )
        # Vulnerable leaf C
        dep_c = DependencyBase(
            dependency_id="D-C",
            project_id="proj-test",
            name="vuln-parser",
            version="0.1.0",
            purl="pkg:pypi/vuln-parser@0.1.0",
            direct=False,
            depends_on=[],
        )

        builder.add_dependency(dep_a)
        builder.add_dependency(dep_b)
        builder.add_dependency(dep_c)

        # Finding on vuln-parser
        finding = FindingBase(
            finding_id="F-1",
            scan_id="scan-1",
            project_id="proj-test",
            package_name="vuln-parser",
            package_version="0.1.0",
            purl="pkg:pypi/vuln-parser@0.1.0",
            vulnerability_id="CVE-2025-7777",
            severity=SeverityLevel.HIGH,
            reachability_status=ReachabilityStatus.REACHABLE,
        )
        builder.add_finding(finding)

        # Add application entry point flow
        builder.add_reachability_flow(
            endpoint_route="POST /upload",
            service_name="UploadService",
            target_purl="pkg:pypi/vuln-parser@0.1.0",
            flow_path=["FileHandler", "ParserAdapter"],
        )

        return builder

    def test_graph_nodes_and_edges_built(self, sample_graph_builder: GraphBuilder) -> None:
        g = sample_graph_builder.graph
        assert "PROJECT:proj-test" in g.nodes
        assert "pkg:pypi/web-framework@1.0.0" in g.nodes
        assert "pkg:pypi/vuln-parser@0.1.0" in g.nodes
        assert "VULN:CVE-2025-7777" in g.nodes
        assert "ENDPOINT:POST /upload" in g.nodes

    def test_dependency_depth(self, sample_graph_builder: GraphBuilder) -> None:
        traversal = GraphTraversal(sample_graph_builder.graph)
        root = sample_graph_builder.root_node_id

        depth_a = traversal.get_dependency_depth(root, "pkg:pypi/web-framework@1.0.0")
        assert depth_a == 1

        depth_b = traversal.get_dependency_depth(root, "pkg:pypi/core-lib@2.0.0")
        assert depth_b == 2

        depth_c = traversal.get_dependency_depth(root, "pkg:pypi/vuln-parser@0.1.0")
        assert depth_c == 3

    def test_ancestors_and_descendants(self, sample_graph_builder: GraphBuilder) -> None:
        traversal = GraphTraversal(sample_graph_builder.graph)
        descendants_of_a = traversal.get_descendants("pkg:pypi/web-framework@1.0.0")
        assert "pkg:pypi/core-lib@2.0.0" in descendants_of_a
        assert "pkg:pypi/vuln-parser@0.1.0" in descendants_of_a

        ancestors_of_c = traversal.get_ancestors("pkg:pypi/vuln-parser@0.1.0")
        assert "pkg:pypi/web-framework@1.0.0" in ancestors_of_c
        assert "ENDPOINT:POST /upload" in ancestors_of_c

    def test_entry_point_attack_paths(self, sample_graph_builder: GraphBuilder) -> None:
        traversal = GraphTraversal(sample_graph_builder.graph)
        paths = traversal.find_entry_point_paths_to("pkg:pypi/vuln-parser@0.1.0")
        assert len(paths) >= 1
        first_path = paths[0]
        assert "ENDPOINT:POST /upload" in first_path
        assert first_path[-1] == "pkg:pypi/vuln-parser@0.1.0"

    def test_graph_algorithms_centrality(self, sample_graph_builder: GraphBuilder) -> None:
        algo = GraphAlgorithms(sample_graph_builder.graph)
        pkg_cent = algo.calculate_package_centralities()
        assert "pkg:pypi/core-lib@2.0.0" in pkg_cent
        assert isinstance(pkg_cent["pkg:pypi/core-lib@2.0.0"], float)

        degrees = algo.calculate_in_out_degrees()
        assert degrees["pkg:pypi/vuln-parser@0.1.0"]["in_degree"] >= 1
