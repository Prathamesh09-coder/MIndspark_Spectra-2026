"""AttackPathEngine — Deterministic generation of attack paths from graph structure.

IMPORTANT SECURITY SEMANTICS:
Static reachability is NOT proof of runtime exploitation.
Never claim exploitation confirmed unless empirical runtime evidence is present.
"""

from __future__ import annotations

import hashlib
import networkx as nx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.graph.traversal import GraphTraversal
from app.schemas.attack_path import AttackPathBase, AttackPathNode
from app.schemas.enums import NodeType, ReachabilityStatus
from app.schemas.finding import FindingBase

logger = get_logger("intelligence.attack_paths")


class AttackPathEngine:
    """Computes deterministic attack paths connecting external entry points to vulnerabilities."""

    def __init__(self, graph: Any):
        self.graph = graph
        self.traversal = GraphTraversal(graph)
        self.settings = get_settings()

    def generate_attack_paths_for_finding(
        self,
        finding: FindingBase,
        max_paths: int = 10,
    ) -> list[AttackPathBase]:
        """Generate all distinct attack paths leading to the given finding's package and CVE."""
        target_purl = finding.purl
        vuln_node_id = f"VULN:{finding.vulnerability_id}"
        if not self.graph.has_node(vuln_node_id) and self.graph.has_node(f"vuln:{finding.vulnerability_id}"):
            vuln_node_id = f"vuln:{finding.vulnerability_id}"

        if not self.graph.has_node(target_purl):
            logger.debug("target_purl_not_in_graph", purl=target_purl)
            return []

        # Find entry point nodes (prioritize ENDPOINT as outermost perimeter)
        endpoint_nodes = [
            n for n, data in self.graph.nodes(data=True)
            if data.get("node_type") in (NodeType.ENDPOINT.value, "ENDPOINT")
        ]
        service_nodes = [
            n for n, data in self.graph.nodes(data=True)
            if data.get("node_type") in (NodeType.SERVICE.value, "SERVICE")
        ]

        if endpoint_nodes:
            entry_nodes = endpoint_nodes
        elif service_nodes:
            entry_nodes = service_nodes
        else:
            candidates = [f"PROJECT:{finding.project_id}", finding.project_id]
            entry_nodes = [c for c in candidates if self.graph.has_node(c)] or [finding.project_id]

        discovered_paths: list[AttackPathBase] = []

        for entry_id in entry_nodes:
            raw_paths = self.traversal.find_all_paths(
                source_id=entry_id,
                target_id=target_purl,
                max_depth=self.settings.attack_path_max_depth,
            )

            for p in raw_paths:
                # Append vulnerability node to finalize full attack chain
                full_chain = list(p)
                if self.graph.has_node(vuln_node_id):
                    full_chain.append(vuln_node_id)

                path_id = self._generate_path_id(finding.finding_id, full_chain)
                confidence = self._calculate_path_confidence(finding, full_chain)
                explanation = self._build_path_explanation(finding, full_chain)

                node_details = []
                for n_id in full_chain:
                    node_data = self.graph.nodes.get(n_id, {})
                    node_details.append(
                        AttackPathNode(
                            node_id=n_id,
                            node_type=node_data.get("node_type", "UNKNOWN"),
                            label=node_data.get("label", n_id),
                        )
                    )

                edges = []
                for i in range(len(full_chain) - 1):
                    src, dst = full_chain[i], full_chain[i + 1]
                    edge_data = self.graph.get_edge_data(src, dst) or {}
                    edges.append({
                        "source": src,
                        "target": dst,
                        "edge_type": edge_data.get("edge_type", "FLOWS_TO"),
                    })

                attack_path = AttackPathBase(
                    path_id=path_id,
                    project_id=finding.project_id,
                    finding_id=finding.finding_id,
                    nodes=full_chain,
                    node_details=node_details,
                    edges=edges,
                    evidence_ids=finding.evidence_ids,
                    confidence=confidence,
                    reachability_status=finding.reachability_status,
                    explanation=explanation,
                )
                discovered_paths.append(attack_path)

                if len(discovered_paths) >= max_paths:
                    break
            if len(discovered_paths) >= max_paths:
                break

        logger.info(
            "attack_paths_generated",
            finding_id=finding.finding_id,
            path_count=len(discovered_paths),
        )

        return discovered_paths

    def _calculate_path_confidence(self, finding: FindingBase, path: list[str]) -> float:
        """Deterministic calculation of path confidence.

        Formula:
          confidence =
            0.40 * severity_factor
          + 0.35 * reachability_confidence
          + 0.25 * depth_factor
        """
        # Severity factor
        sev_map = {
            "CRITICAL": 1.0,
            "HIGH": 0.8,
            "MEDIUM": 0.5,
            "LOW": 0.2,
            "INFO": 0.0,
            "NONE": 0.0,
            "UNKNOWN": 0.3,
        }
        sev_factor = sev_map.get(finding.severity.value, 0.3)

        # Reachability factor
        if finding.reachability_status == ReachabilityStatus.REACHABLE:
            reach_factor = finding.reachability_confidence if finding.reachability_confidence > 0 else 0.8
        elif finding.reachability_status == ReachabilityStatus.PARTIAL:
            reach_factor = 0.5
        elif finding.reachability_status == ReachabilityStatus.NOT_REACHABLE:
            reach_factor = 0.1
        else:  # UNKNOWN / UNAVAILABLE
            reach_factor = 0.3

        # Path depth factor (shorter paths are structurally higher probability of exposure)
        length = len(path)
        depth_factor = max(0.2, 1.0 - (length * 0.08))

        conf = (
            self.settings.attack_path_severity_weight * sev_factor
            + self.settings.attack_path_reachability_weight * reach_factor
            + self.settings.attack_path_depth_weight * depth_factor
        )
        return round(min(1.0, max(0.0, conf)), 3)

    def _build_path_explanation(self, finding: FindingBase, path: list[str]) -> str:
        """Construct objective, evidence-grounded structural explanation."""
        entry_node = path[0]
        hops_count = len(path) - 1

        status_text = (
            "statically reachable"
            if finding.reachability_status == ReachabilityStatus.REACHABLE
            else f"reachability status {finding.reachability_status.value}"
        )

        # Explicit non-exploitation disclaimer
        return (
            f"Structural attack path identified from entry node '{entry_node}' "
            f"reaching '{finding.package_name}@{finding.package_version}' ({finding.vulnerability_id}) "
            f"across {hops_count} hops. Reachability is {status_text}. "
            "Note: Static reachability indicates structural call exposure; runtime exploitation has NOT been demonstrated."
        )

    @staticmethod
    def _generate_path_id(finding_id: str, path: list[str]) -> str:
        raw = f"{finding_id}:" + "->".join(path)
        h = hashlib.sha256(raw.encode()).hexdigest()[:16]
        return f"AP-{h}"
