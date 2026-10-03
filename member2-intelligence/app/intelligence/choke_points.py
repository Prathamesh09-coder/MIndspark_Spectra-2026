"""ChokePointEngine — Detects structurally pivotal dependencies in the supply chain graph.

IMPORTANT SECURITY SEMANTICS:
A choke point indicates a structurally critical component or single point of failure in the architecture.
It does NOT mean the dependency is malicious.
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.graph.algorithms import GraphAlgorithms
from app.graph.traversal import GraphTraversal
from app.schemas.choke_point import ChokePointBase
from app.schemas.enums import NodeType
from app.schemas.finding import FindingBase

logger = get_logger("intelligence.choke_points")


class ChokePointEngine:
    """Identifies dependencies that occupy structural bottleneck positions."""

    def __init__(self, graph: Any):
        self.graph = graph
        self.traversal = GraphTraversal(graph)
        self.algorithms = GraphAlgorithms(graph)
        self.settings = get_settings()

    def identify_project_choke_points(
        self,
        project_id: str,
        findings: list[FindingBase] | None = None,
    ) -> list[ChokePointBase]:
        """Scan all packages in the graph to find structural choke points."""
        findings = findings or []
        findings_by_purl: dict[str, list[FindingBase]] = {}
        for f in findings:
            findings_by_purl.setdefault(f.purl, []).append(f)

        centralities = self.algorithms.calculate_package_centralities()
        degrees = self.algorithms.calculate_in_out_degrees()

        results: list[ChokePointBase] = []

        for node_id, data in (self.graph.nodes(data=True) if callable(getattr(self.graph, "nodes", None)) else self.graph.nodes.items()):
            if data.get("node_type") not in (NodeType.PACKAGE.value, "PACKAGE"):
                continue

            purl = node_id
            pkg_name = data.get("label", purl).split("@")[0]

            # Structural metrics
            ancestors = self.traversal.get_ancestors(purl)

            # Dependents count (other packages that depend on this package)
            dependent_pkgs = [
                a for a in ancestors
                if self.graph.nodes.get(a, {}).get("node_type") in (NodeType.PACKAGE.value, "PACKAGE")
            ]
            dependent_count = len(dependent_pkgs)

            # Services that touch this package
            services = [
                a for a in ancestors
                if self.graph.nodes.get(a, {}).get("node_type") in (NodeType.SERVICE.value, "SERVICE")
            ]
            service_count = len(services)

            # Centrality & degrees
            centrality = centralities.get(purl, 0.0)
            in_deg = degrees.get(purl, {}).get("in_degree", 0)
            out_deg = degrees.get(purl, {}).get("out_degree", 0)

            # Vulnerability count
            vuln_count = len(findings_by_purl.get(purl, []))

            # Choke point heuristic: high dependents or high centrality or multiple services relying on it
            is_choke = (
                dependent_count >= self.settings.choke_point_dependent_threshold
                or centrality >= self.settings.choke_point_centrality_threshold
                or service_count >= 2
            )

            # Contextual explanation emphasizing structural importance rather than malice
            risk_context = (
                f"Package '{pkg_name}' acts as a structural choke point depended upon by "
                f"{dependent_count} package(s) across {service_count} service(s) "
                f"(betweenness centrality: {centrality:.3f}, known vulnerabilities: {vuln_count}). "
                "Architectural note: A choke point reflects structural importance and blast radius sensitivity, "
                "NOT inherent maliciousness."
            )

            results.append(
                ChokePointBase(
                    package=pkg_name,
                    purl=purl,
                    project_id=project_id,
                    dependent_count=dependent_count,
                    service_count=service_count,
                    attack_path_count=0,
                    centrality_score=centrality,
                    vulnerability_count=vuln_count,
                    risk_context=risk_context,
                    is_choke_point=is_choke,
                    metrics={
                        "in_degree": in_deg,
                        "out_degree": out_deg,
                        "ancestors_count": len(ancestors),
                    },
                )
            )

        # Sort by structural criticality
        results.sort(
            key=lambda cp: (cp.is_choke_point, cp.dependent_count, cp.centrality_score),
            reverse=True,
        )

        logger.info(
            "choke_points_evaluated",
            project_id=project_id,
            total_packages=len(results),
            choke_points_found=sum(1 for r in results if r.is_choke_point),
        )

        return results
