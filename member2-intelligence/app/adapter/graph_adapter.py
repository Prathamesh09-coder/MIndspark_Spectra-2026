"""Member 1 Security Evidence Graph Adapter / Read-Only Intelligence View.

ARCHITECTURAL PRINCIPLE:
Member 1 (chainguard.graph.EvidenceGraph) is the sole AUTHORITATIVE source of truth
for the Security Evidence Graph.

Member 2 does NOT construct, store, or persist a second canonical graph.

This adapter provides:
1. AUTHORITATIVE graph queries directly over Member 1's EvidenceGraph.
2. Direct methods for predecessors, successors, ancestors, descendants, depths, paths, and node metadata.
3. DERIVED temporary analytical representations (NetworkX DiGraph) created strictly on the fly
   at the point of analysis and NEVER persisted.
"""

from __future__ import annotations

from typing import Any, Iterator, Optional
import networkx as nx
from chainguard.graph import EvidenceGraph


class _NodeView:
    def __init__(self, adapter: Member1GraphAdapter):
        self._adapter = adapter

    def __call__(self, data: bool = False) -> Iterator[Any]:
        return self._adapter.iter_nodes(data=data)

    def __iter__(self) -> Iterator[str]:
        return self._adapter.iter_nodes(data=False)

    def __contains__(self, item: str) -> bool:
        return self._adapter.has_node(item)

    def __len__(self) -> int:
        return len(self._adapter)

    def get(self, key: str, default: Any = None) -> Any:
        node = self._adapter.get_node(key)
        if not node:
            return default
        props = node.get("properties", {})
        return {
            "node_id": key,
            "node_type": node.get("label", "UNKNOWN").upper(),
            "label": props.get("name") or props.get("vuln_id") or key,
            **props,
        }

    def __getitem__(self, key: str) -> dict[str, Any]:
        res = self.get(key)
        if res is None:
            raise KeyError(key)
        return res


class _EdgeView:
    def __init__(self, adapter: Member1GraphAdapter):
        self._adapter = adapter

    def __call__(self, data: bool = False) -> Iterator[Any]:
        return self._adapter.iter_edges(data=data)

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return self._adapter.iter_edges(data=False)

    def __len__(self) -> int:
        return len(self._adapter.authoritative_graph.edges)


class Member1GraphAdapter:
    """Read-only adapter and analytical view over Member 1's authoritative EvidenceGraph."""

    def __init__(self, m1_graph: EvidenceGraph | None = None, graph_data: dict[str, Any] | None = None):
        if m1_graph is not None:
            self._m1_graph = m1_graph
        elif graph_data is not None:
            self._m1_graph = EvidenceGraph()
            self._m1_graph.load_from_dict(graph_data)
        else:
            self._m1_graph = EvidenceGraph()

        # Build quick adjacency indices for fast deterministic queries over Member 1 graph
        self._succ: dict[str, dict[str, dict[str, Any]]] = {}
        self._pred: dict[str, dict[str, dict[str, Any]]] = {}
        self._reindex()

    def _reindex(self) -> None:
        self._succ.clear()
        self._pred.clear()
        for nid in self._m1_graph.nodes:
            self._succ[nid] = {}
            self._pred[nid] = {}

        for edge in self._m1_graph.edges:
            src = edge["source"]
            tgt = edge["target"]
            props = edge.get("properties") or {}
            edge_data = {"relationship": edge.get("relationship", "DEPENDS_ON"), "edge_type": edge.get("relationship", "DEPENDS_ON"), **props}
            
            if src not in self._succ:
                self._succ[src] = {}
            if tgt not in self._pred:
                self._pred[tgt] = {}
                
            self._succ[src][tgt] = edge_data
            self._pred[tgt][src] = edge_data

    @property
    def authoritative_graph(self) -> EvidenceGraph:
        """Returns the underlying authoritative Member 1 EvidenceGraph."""
        return self._m1_graph

    @property
    def nodes(self) -> _NodeView:
        """Provides a dictionary/callable view over graph nodes."""
        return _NodeView(self)

    @property
    def edges(self) -> _EdgeView:
        """Provides a list/callable view over graph edges."""
        return _EdgeView(self)

    # ── Authoritative Query & Metadata Methods ────────────────────────────

    def has_node(self, node_id: str) -> bool:
        """Check if node exists in Member 1 graph."""
        return node_id in self._m1_graph.nodes

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        """Fetch raw node dict from Member 1 graph."""
        return self._m1_graph.nodes.get(node_id)

    def node_metadata(self, node_id: str) -> dict[str, Any]:
        """Fetch node properties from Member 1 graph."""
        node = self.get_node(node_id)
        return node.get("properties", {}) if node else {}

    def node_type(self, node_id: str) -> str:
        """Fetch canonical node label / type from Member 1."""
        node = self.get_node(node_id)
        if not node:
            return "UNKNOWN"
        lbl = node.get("label", "UNKNOWN").upper()
        return lbl

    def iter_nodes(self, data: bool = False) -> Iterator[Any]:
        """Iterate over nodes, providing unified view mapping Member 1 label to node_type."""
        for nid, ndata in self._m1_graph.nodes.items():
            if data:
                props = ndata.get("properties", {})
                yield nid, {
                    "node_id": nid,
                    "node_type": ndata.get("label", "UNKNOWN").upper(),
                    "label": props.get("name") or props.get("vuln_id") or nid,
                    **props,
                }
            else:
                yield nid

    def iter_edges(self, data: bool = False) -> Iterator[Any]:
        """Iterate over edges in Member 1 graph."""
        for edge in self._m1_graph.edges:
            src = edge["source"]
            tgt = edge["target"]
            if data:
                props = edge.get("properties") or {}
                yield src, tgt, {"relationship": edge.get("relationship"), "edge_type": edge.get("relationship"), **props}
            else:
                yield src, tgt

    def get_edge_data(self, src: str, dst: str) -> dict[str, Any] | None:
        """Get edge data connecting src to dst."""
        return self._succ.get(src, {}).get(dst)

    def neighbors(self, node_id: str) -> list[str]:
        """Return immediate outgoing neighbors."""
        return list(self._succ.get(node_id, {}).keys())

    def successors(self, node_id: str) -> list[str]:
        """Return successor node IDs."""
        return list(self._succ.get(node_id, {}).keys())

    def predecessors(self, node_id: str) -> list[str]:
        """Return predecessor node IDs."""
        return list(self._pred.get(node_id, {}).keys())

    def get_ancestors(self, node_id: str) -> set[str]:
        """Traverse upstream in Member 1 graph to find all ancestors (callers/dependents)."""
        if not self.has_node(node_id):
            return set()
        visited: set[str] = set()
        queue = list(self.predecessors(node_id))
        while queue:
            curr = queue.pop(0)
            if curr not in visited:
                visited.add(curr)
                queue.extend(p for p in self.predecessors(curr) if p not in visited)
        return visited

    def get_descendants(self, node_id: str) -> set[str]:
        """Traverse downstream in Member 1 graph to find all descendants (dependencies)."""
        if not self.has_node(node_id):
            return set()
        visited: set[str] = set()
        queue = list(self.successors(node_id))
        while queue:
            curr = queue.pop(0)
            if curr not in visited:
                visited.add(curr)
                queue.extend(s for s in self.successors(curr) if s not in visited)
        return visited

    def get_dependency_depth(self, root_id: str, target_id: str) -> int:
        """Deterministic BFS shortest path depth from root to target in Member 1 graph."""
        if not self.has_node(root_id) or not self.has_node(target_id):
            return -1
        if root_id == target_id:
            return 0
        queue = [(root_id, 0)]
        visited = {root_id}
        while queue:
            curr, depth = queue.pop(0)
            for nxt in self.successors(curr):
                if nxt == target_id:
                    return depth + 1
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, depth + 1))
        return -1

    def find_all_paths(
        self,
        source_id: str,
        target_id: str,
        max_depth: int = 10,
        max_paths: int = 25,
    ) -> list[list[str]]:
        """Deterministic path finding from source to target within Member 1 graph."""
        if not self.has_node(source_id) or not self.has_node(target_id):
            return []
        paths: list[list[str]] = []

        def dfs(curr: str, current_path: list[str]) -> None:
            if len(paths) >= max_paths or len(current_path) > max_depth:
                return
            if curr == target_id:
                paths.append(list(current_path))
                return
            for nxt in sorted(self.successors(curr)):
                if nxt not in current_path:
                    current_path.append(nxt)
                    dfs(nxt, current_path)
                    current_path.pop()

        dfs(source_id, [source_id])
        return paths

    # ── Derived Temporary Analytical Representation ───────────────────────

    def to_derived_nx_graph(self) -> nx.DiGraph:
        """DERIVED: Temporary analytical NetworkX DiGraph representation created on the fly
        at the point of analysis from authoritative Member 1 graph data.
        NEVER persisted as canonical state.
        """
        dg = nx.DiGraph()
        for nid, ndata in self._m1_graph.nodes.items():
            props = ndata.get("properties", {})
            label = ndata.get("label", "UNKNOWN").upper()
            dg.add_node(
                nid,
                node_id=nid,
                node_type=label,
                label=props.get("name") or props.get("vuln_id") or nid,
                **props,
            )
        for edge in self._m1_graph.edges:
            src = edge["source"]
            tgt = edge["target"]
            props = edge.get("properties") or {}
            rel = edge.get("relationship", "DEPENDS_ON")
            dg.add_edge(src, tgt, edge_type=rel, relationship=rel, **props)
        return dg

    def calculate_package_centralities(self) -> dict[str, float]:
        """Compute betweenness centrality for package nodes using derived temporary representation."""
        dg = self.to_derived_nx_graph()
        if len(dg) == 0:
            return {}
        full_bc = nx.betweenness_centrality(dg, normalized=True)
        pkg_bc: dict[str, float] = {}
        for n, data in dg.nodes(data=True):
            if data.get("node_type") == "PACKAGE":
                pkg_bc[n] = round(full_bc.get(n, 0.0), 5)
        return pkg_bc

    def calculate_in_out_degrees(self) -> dict[str, dict[str, int]]:
        """Calculate in/out degrees using Member 1 graph."""
        res: dict[str, dict[str, int]] = {}
        for nid in self._m1_graph.nodes:
            res[nid] = {
                "in_degree": len(self._pred.get(nid, {})),
                "out_degree": len(self._succ.get(nid, {})),
            }
        return res

    # ── Compatibility protocols ───────────────────────────────────────────

    def __len__(self) -> int:
        return len(self._m1_graph.nodes)

    def __contains__(self, node_id: str) -> bool:
        return self.has_node(node_id)

    def __getitem__(self, node_id: str) -> dict[str, Any]:
        n = self.get_node(node_id)
        if not n:
            raise KeyError(node_id)
        props = n.get("properties", {})
        return {
            "node_id": node_id,
            "node_type": n.get("label", "UNKNOWN").upper(),
            "label": props.get("name") or props.get("vuln_id") or node_id,
            **props,
        }
