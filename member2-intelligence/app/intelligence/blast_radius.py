"""BlastRadiusEngine — Computes structural downstream blast radius for security findings.

Note:
The ChainGuard Blast Radius Score is a deterministic, ChainGuard-specific heuristic metric
based on graph structural reachability, NOT an industry standard score.
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.graph.algorithms import GraphAlgorithms
from app.graph.traversal import GraphTraversal
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.enums import NodeType
from app.schemas.finding import FindingBase

logger = get_logger("intelligence.blast_radius")


class BlastRadiusEngine:
    """Computes deterministic blast radius impact of a vulnerable dependency."""

    def __init__(self, graph: Any):
        self.graph = graph
        self.traversal = GraphTraversal(graph)
        self.algorithms = GraphAlgorithms(graph)
        self.settings = get_settings()

    def calculate_blast_radius(
        self,
        finding: FindingBase,
        attack_paths_count: int = 0,
    ) -> BlastRadiusBase:
        """Analyze upstream dependents, modules, services, and endpoints reaching the finding's package."""
        target_purl = finding.purl

        if not self.graph.has_node(target_purl):
            logger.debug("target_not_in_graph", purl=target_purl)
            return BlastRadiusBase(
                finding_id=finding.finding_id,
                project_id=finding.project_id,
                evidence_ids=finding.evidence_ids,
            )

        # In our directed graph:
        # PROJECT -> DEPENDENCY -> SUB_DEPENDENCY
        # ENDPOINT -> MODULE -> DEPENDENCY
        # Thus, ancestors(target_purl) contains all entities that depend on / call this package.
        ancestors = self.traversal.get_ancestors(target_purl)

        affected_packages: list[str] = []
        affected_modules: list[str] = []
        affected_services: list[str] = []
        affected_endpoints: list[str] = []
        affected_components: list[dict[str, Any]] = []

        for node_id in ancestors:
            node_data = self.graph.nodes.get(node_id, {})
            ntype = str(node_data.get("node_type", "")).upper()
            label = node_data.get("label", node_id)

            comp_entry = {
                "node_id": node_id,
                "node_type": ntype,
                "label": label,
            }
            affected_components.append(comp_entry)

            if ntype in (NodeType.PACKAGE.value, "PACKAGE"):
                affected_packages.append(node_id)
            elif ntype in (NodeType.MODULE.value, "MODULE"):
                affected_modules.append(node_id)
            elif ntype in (NodeType.SERVICE.value, "SERVICE"):
                affected_services.append(node_id)
            elif ntype in (NodeType.ENDPOINT.value, "ENDPOINT"):
                affected_endpoints.append(node_id)

        # Calculate centrality
        centralities = self.algorithms.calculate_package_centralities()
        target_centrality = centralities.get(target_purl, 0.0)

        # Normalize metrics (cap at sensible bounds for 0.0 - 1.0 normalization)
        norm_dependents = min(1.0, len(affected_packages) / 10.0)
        norm_services = min(1.0, len(affected_services) / 5.0)
        norm_endpoints = min(1.0, len(affected_endpoints) / 10.0)
        norm_attack_paths = min(1.0, attack_paths_count / 5.0)
        norm_centrality = min(1.0, target_centrality * 2.0)

        # Deterministic weighted formula
        score = (
            self.settings.blast_radius_dependents_weight * norm_dependents
            + self.settings.blast_radius_services_weight * norm_services
            + self.settings.blast_radius_endpoints_weight * norm_endpoints
            + self.settings.blast_radius_attack_paths_weight * norm_attack_paths
            + self.settings.blast_radius_centrality_weight * norm_centrality
        )
        score = round(min(1.0, max(0.0, score)), 3)

        result = BlastRadiusBase(
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            affected_package_count=len(affected_packages),
            affected_module_count=len(affected_modules),
            affected_service_count=len(affected_services),
            affected_endpoint_count=len(affected_endpoints),
            affected_attack_path_count=attack_paths_count,
            affected_components=affected_components,
            confidence=1.0,
            evidence_ids=finding.evidence_ids,
            score=score,
        )

        logger.info(
            "blast_radius_calculated",
            finding_id=finding.finding_id,
            score=score,
            affected_packages=len(affected_packages),
            affected_services=len(affected_services),
            affected_endpoints=len(affected_endpoints),
        )

        return result
