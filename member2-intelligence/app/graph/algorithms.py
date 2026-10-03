"""GraphAlgorithms — Deterministic graph algorithms for security intelligence."""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.schemas.enums import NodeType


class GraphAlgorithms:
    """Calculates deterministic structural metrics on supply chain graphs."""

    def __init__(self, graph: nx.DiGraph):
        self.graph = graph

    def calculate_betweenness_centrality(self) -> dict[str, float]:
        """Deterministic betweenness centrality for all nodes."""
        if len(self.graph) == 0:
            return {}
        # NetworkX betweenness_centrality is deterministic
        return nx.betweenness_centrality(self.graph, normalized=True)

    def calculate_in_out_degrees(self) -> dict[str, dict[str, int]]:
        """Calculate in-degree and out-degree for each node."""
        res: dict[str, dict[str, int]] = {}
        for n in self.graph.nodes():
            res[n] = {
                "in_degree": int(self.graph.in_degree(n)),
                "out_degree": int(self.graph.out_degree(n)),
            }
        return res

    def calculate_package_centralities(self) -> dict[str, float]:
        """Compute betweenness centrality focused specifically on PACKAGE nodes."""
        if len(self.graph) == 0:
            return {}
        full_bc = self.calculate_betweenness_centrality()
        pkg_bc: dict[str, float] = {}
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") == NodeType.PACKAGE.value:
                pkg_bc[n] = round(full_bc.get(n, 0.0), 5)
        return pkg_bc

    def detect_dependency_cycles(self) -> list[list[str]]:
        """Detect circular dependencies in the graph."""
        try:
            return list(nx.simple_cycles(self.graph))
        except Exception:
            return []
