"""GraphTraversal — Traversal routines for supply-chain dependency and call graphs.

Supports both Member1GraphAdapter (authoritative Member 1 graph) and NetworkX DiGraph.
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.schemas.enums import NodeType


class GraphTraversal:
    """Provides deterministic graph traversal algorithms over Member 1 Graph Adapter or NetworkX DiGraph."""

    def __init__(self, graph: Any):
        self.graph = graph

    def get_ancestors(self, node_id: str) -> set[str]:
        """Return all nodes that can reach node_id (upstream callers / dependents)."""
        if hasattr(self.graph, "get_ancestors") and callable(self.graph.get_ancestors):
            return self.graph.get_ancestors(node_id)
        if not self.graph.has_node(node_id):
            return set()
        return nx.ancestors(self.graph, node_id)

    def get_descendants(self, node_id: str) -> set[str]:
        """Return all nodes reachable from node_id (downstream dependencies)."""
        if hasattr(self.graph, "get_descendants") and callable(self.graph.get_descendants):
            return self.graph.get_descendants(node_id)
        if not self.graph.has_node(node_id):
            return set()
        return nx.descendants(self.graph, node_id)

    def get_dependency_depth(self, root_id: str, target_id: str) -> int:
        """Calculate shortest distance (depth) from root to target package. Returns -1 if unreachable."""
        if hasattr(self.graph, "get_dependency_depth") and callable(self.graph.get_dependency_depth):
            return self.graph.get_dependency_depth(root_id, target_id)
        if not self.graph.has_node(root_id) or not self.graph.has_node(target_id):
            return -1
        try:
            return nx.shortest_path_length(self.graph, source=root_id, target=target_id)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return -1

    def find_all_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 10,
    ) -> list[list[str]]:
        """Find simple paths from source to target within max_depth."""
        if hasattr(self.graph, "find_all_paths") and callable(self.graph.find_all_paths):
            return self.graph.find_all_paths(source_id, target_id, max_depth=max_depth)
        if not self.graph.has_node(source_id) or not self.graph.has_node(target_id):
            return []
        try:
            paths = []
            for p in nx.all_simple_paths(self.graph, source=source_id, target=target_id, cutoff=max_depth):
                paths.append(p)
                if len(paths) >= 25:  # Cap at 25 paths to prevent combinatorial explosions
                    break
            return paths
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def find_entry_point_paths_to(
        self,
        target_id: str,
        max_depth: int = 10,
    ) -> list[list[str]]:
        """Find paths leading from any ENDPOINT or SERVICE node to the target node."""
        entry_points = [
            n for n, data in (self.graph.nodes(data=True) if callable(getattr(self.graph, "nodes", None)) else self.graph.nodes.items())
            if data.get("node_type") in (NodeType.ENDPOINT.value, NodeType.SERVICE.value, "ENDPOINT", "SERVICE")
        ]
        all_paths = []
        for ep in entry_points:
            paths = self.find_all_paths(ep, target_id, max_depth=max_depth)
            all_paths.extend(paths)
        return all_paths

    def get_subgraph_for_finding(self, finding_purl: str, depth: int = 2) -> nx.DiGraph:
        """Extract relevant local neighborhood around a finding's package as derived graph."""
        if hasattr(self.graph, "to_derived_nx_graph"):
            nx_g = self.graph.to_derived_nx_graph()
        else:
            nx_g = self.graph

        if not nx_g.has_node(finding_purl):
            return nx.DiGraph()

        undirected = nx_g.to_undirected()
        sub_nodes = nx.single_source_shortest_path_length(undirected, finding_purl, cutoff=depth).keys()
        return nx_g.subgraph(sub_nodes).copy()
