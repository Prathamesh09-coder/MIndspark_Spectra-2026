"""GraphBuilder — Assembles deterministic NetworkX DiGraph from components.

Node identity is anchored around PURL for dependencies.
"""

from __future__ import annotations

import hashlib
from typing import Any
import networkx as nx

from app.core.logging import get_logger
from app.graph.models import DomainEdge, DomainNode
from app.schemas.enums import EdgeType, NodeType
from app.schemas.finding import FindingBase
from app.schemas.dependency import DependencyBase

logger = get_logger("graph.builder")


class GraphBuilder:
    """Constructs and enriches an in-memory NetworkX directed graph."""

    def __init__(self, project_id: str, project_name: str = ""):
        self.project_id = project_id
        self.project_name = project_name or project_id
        self.graph = nx.DiGraph()
        self._init_project_root()

    def _init_project_root(self) -> None:
        """Add the root project node."""
        root_id = f"PROJECT:{self.project_id}"
        self.graph.add_node(
            root_id,
            node_id=root_id,
            project_id=self.project_id,
            node_type=NodeType.PROJECT.value,
            label=self.project_name,
            properties={"root": True},
        )

    @property
    def root_node_id(self) -> str:
        return f"PROJECT:{self.project_id}"

    def add_dependency(self, dep: DependencyBase) -> str:
        """Add a dependency node and attach to root if direct."""
        node_id = dep.purl
        self.graph.add_node(
            node_id,
            node_id=node_id,
            project_id=self.project_id,
            node_type=NodeType.PACKAGE.value,
            label=f"{dep.name}@{dep.version}" if dep.version else dep.name,
            properties={
                "name": dep.name,
                "version": dep.version,
                "purl": dep.purl,
                "ecosystem": dep.ecosystem,
                "direct": dep.direct,
                "license": dep.license_info,
            },
        )

        # If direct or default direct, connect from project root
        if dep.direct is not False:
            edge_id = self._make_edge_id(self.root_node_id, node_id, EdgeType.INTRODUCES.value)
            self.graph.add_edge(
                self.root_node_id,
                node_id,
                edge_id=edge_id,
                project_id=self.project_id,
                edge_type=EdgeType.INTRODUCES.value,
                properties={},
            )

        # Attach dependencies to dependents
        for child_purl in dep.depends_on:
            child_id = child_purl
            if not self.graph.has_node(child_id):
                # Add placeholder child node
                self.graph.add_node(
                    child_id,
                    node_id=child_id,
                    project_id=self.project_id,
                    node_type=NodeType.PACKAGE.value,
                    label=child_purl,
                    properties={"purl": child_purl},
                )
            edge_id = self._make_edge_id(node_id, child_id, EdgeType.DEPENDS_ON.value)
            self.graph.add_edge(
                node_id,
                child_id,
                edge_id=edge_id,
                project_id=self.project_id,
                edge_type=EdgeType.DEPENDS_ON.value,
                properties={},
            )

        return node_id

    def add_finding(self, finding: FindingBase) -> tuple[str, str]:
        """Add finding and vulnerability node, connecting to affected package."""
        vuln_node_id = f"VULN:{finding.vulnerability_id}"
        finding_node_id = f"FINDING:{finding.finding_id}"

        # Vulnerability node
        self.graph.add_node(
            vuln_node_id,
            node_id=vuln_node_id,
            project_id=self.project_id,
            node_type=NodeType.VULNERABILITY.value,
            label=finding.vulnerability_id,
            properties={
                "severity": finding.severity.value,
                "cvss": finding.cvss,
                "description": finding.description,
            },
        )

        # Finding node
        self.graph.add_node(
            finding_node_id,
            node_id=finding_node_id,
            project_id=self.project_id,
            node_type=NodeType.FINDING.value,
            label=finding.finding_id,
            properties={
                "reachability_status": finding.reachability_status.value,
                "confidence": finding.reachability_confidence,
            },
        )

        # Connect finding -> vulnerability
        edge_f_v = self._make_edge_id(finding_node_id, vuln_node_id, EdgeType.RELATED_TO.value)
        self.graph.add_edge(
            finding_node_id,
            vuln_node_id,
            edge_id=edge_f_v,
            project_id=self.project_id,
            edge_type=EdgeType.RELATED_TO.value,
            properties={},
        )

        # Connect affected package -> vulnerability
        pkg_node_id = finding.purl
        if not self.graph.has_node(pkg_node_id):
            self.graph.add_node(
                pkg_node_id,
                node_id=pkg_node_id,
                project_id=self.project_id,
                node_type=NodeType.PACKAGE.value,
                label=finding.package_name,
                properties={"purl": finding.purl},
            )

        edge_pkg_vuln = self._make_edge_id(pkg_node_id, vuln_node_id, EdgeType.AFFECTED_BY.value)
        self.graph.add_edge(
            pkg_node_id,
            vuln_node_id,
            edge_id=edge_pkg_vuln,
            project_id=self.project_id,
            edge_type=EdgeType.AFFECTED_BY.value,
            properties={},
        )

        # Connect package -> finding
        edge_pkg_find = self._make_edge_id(pkg_node_id, finding_node_id, EdgeType.AFFECTED_BY.value)
        self.graph.add_edge(
            pkg_node_id,
            finding_node_id,
            edge_id=edge_pkg_find,
            project_id=self.project_id,
            edge_type=EdgeType.AFFECTED_BY.value,
            properties={},
        )

        return vuln_node_id, finding_node_id

    def add_reachability_flow(
        self,
        endpoint_route: str,
        service_name: str,
        target_purl: str,
        flow_path: list[str] | None = None,
    ) -> None:
        """Inject application entry point, service, and component nodes leading to dependency."""
        ep_id = f"ENDPOINT:{endpoint_route}"
        svc_id = f"SERVICE:{service_name}"

        # Root -> Service
        if not self.graph.has_node(svc_id):
            self.graph.add_node(
                svc_id,
                node_id=svc_id,
                project_id=self.project_id,
                node_type=NodeType.SERVICE.value,
                label=service_name,
                properties={"name": service_name},
            )
            edge_r_s = self._make_edge_id(self.root_node_id, svc_id, EdgeType.CONTAINS.value)
            self.graph.add_edge(self.root_node_id, svc_id, edge_id=edge_r_s, project_id=self.project_id, edge_type=EdgeType.CONTAINS.value, properties={})

        # Service -> Endpoint
        if not self.graph.has_node(ep_id):
            self.graph.add_node(
                ep_id,
                node_id=ep_id,
                project_id=self.project_id,
                node_type=NodeType.ENDPOINT.value,
                label=endpoint_route,
                properties={"route": endpoint_route},
            )
            edge_s_e = self._make_edge_id(svc_id, ep_id, EdgeType.EXPOSES.value)
            self.graph.add_edge(svc_id, ep_id, edge_id=edge_s_e, project_id=self.project_id, edge_type=EdgeType.EXPOSES.value, properties={})

        # Endpoint -> Flow intermediaries or direct to package
        prev_node = ep_id
        if flow_path:
            for hop in flow_path:
                hop_id = f"MODULE:{hop}"
                if not self.graph.has_node(hop_id):
                    self.graph.add_node(
                        hop_id,
                        node_id=hop_id,
                        project_id=self.project_id,
                        node_type=NodeType.MODULE.value,
                        label=hop,
                        properties={"module": hop},
                    )
                edge_hop = self._make_edge_id(prev_node, hop_id, EdgeType.CALLS.value)
                self.graph.add_edge(prev_node, hop_id, edge_id=edge_hop, project_id=self.project_id, edge_type=EdgeType.CALLS.value, properties={})
                prev_node = hop_id

        # Last hop -> target package
        edge_reach = self._make_edge_id(prev_node, target_purl, EdgeType.REACHES.value)
        self.graph.add_edge(prev_node, target_purl, edge_id=edge_reach, project_id=self.project_id, edge_type=EdgeType.REACHES.value, properties={})

    def export_domain_entities(self) -> tuple[list[DomainNode], list[DomainEdge]]:
        """Export nodes and edges as domain models for persistence."""
        nodes: list[DomainNode] = []
        for n, data in self.graph.nodes(data=True):
            node_type_val = data.get("node_type", NodeType.PACKAGE.value)
            try:
                node_type = NodeType(node_type_val)
            except ValueError:
                node_type = NodeType.PACKAGE

            nodes.append(
                DomainNode(
                    node_id=str(n),
                    project_id=self.project_id,
                    node_type=node_type,
                    label=data.get("label", str(n)),
                    properties=data.get("properties", {}),
                )
            )

        edges: list[DomainEdge] = []
        for u, v, data in self.graph.edges(data=True):
            edge_type_val = data.get("edge_type", EdgeType.DEPENDS_ON.value)
            try:
                edge_type = EdgeType(edge_type_val)
            except ValueError:
                edge_type = EdgeType.DEPENDS_ON

            edges.append(
                DomainEdge(
                    edge_id=data.get("edge_id", self._make_edge_id(str(u), str(v), edge_type.value)),
                    project_id=self.project_id,
                    source_id=str(u),
                    target_id=str(v),
                    edge_type=edge_type,
                    properties=data.get("properties", {}),
                )
            )

        return nodes, edges

    @staticmethod
    def _make_edge_id(src: str, dst: str, edge_type: str) -> str:
        raw = f"{src}->{dst}:{edge_type}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]
