"""GraphAlgorithms — Deterministic graph algorithms for security intelligence.

Supports both Member1GraphAdapter (authoritative Member 1 graph) and NetworkX DiGraph.
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.schemas.enums import NodeType


class GraphAlgorithms:
    """Calculates deterministic structural metrics on supply chain graphs."""

    def __init__(self, graph: Any):
        self.graph = graph

    def _get_nx_graph(self) -> nx.DiGraph:
        if hasattr(self.graph, "to_derived_nx_graph"):
            return self.graph.to_derived_nx_graph()
        return self.graph

    def calculate_betweenness_centrality(self) -> dict[str, float]:
        """Deterministic betweenness centrality for all nodes."""
        dg = self._get_nx_graph()
        if len(dg) == 0:
            return {}
        return nx.betweenness_centrality(dg, normalized=True)

    def calculate_in_out_degrees(self) -> dict[str, dict[str, int]]:
        """Calculate in-degree and out-degree for each node."""
        if hasattr(self.graph, "calculate_in_out_degrees") and callable(self.graph.calculate_in_out_degrees):
            return self.graph.calculate_in_out_degrees()
        dg = self._get_nx_graph()
        res: dict[str, dict[str, int]] = {}
        for n in dg.nodes():
            res[n] = {
                "in_degree": int(dg.in_degree(n)),
                "out_degree": int(dg.out_degree(n)),
            }
        return res

    def calculate_package_centralities(self) -> dict[str, float]:
        """Compute betweenness centrality focused specifically on PACKAGE nodes."""
        if hasattr(self.graph, "calculate_package_centralities") and callable(self.graph.calculate_package_centralities):
            return self.graph.calculate_package_centralities()
        dg = self._get_nx_graph()
        if len(dg) == 0:
            return {}
        full_bc = self.calculate_betweenness_centrality()
        pkg_bc: dict[str, float] = {}
        for n, data in dg.nodes(data=True):
            if data.get("node_type") in (NodeType.PACKAGE.value, "PACKAGE"):
                pkg_bc[n] = round(full_bc.get(n, 0.0), 5)
        return pkg_bc

    def detect_dependency_cycles(self) -> list[list[str]]:
        """Detect circular dependencies in the graph."""
        dg = self._get_nx_graph()
        try:
            return list(nx.simple_cycles(dg))
        except Exception:
            return []
