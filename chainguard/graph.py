import json
from typing import Dict, List, Set, Any, Optional
from chainguard.schema import NormalizedScanResult

class EvidenceGraph:
    def __init__(self):
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []

    def _add_node(self, node_id: str, label: str, properties: Dict[str, Any] = None):
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "label": label,
                "properties": properties or {}
            }
        else:
            # Merge properties without overwriting existing ones to preserve data
            if properties:
                for k, v in properties.items():
                    if k not in self.nodes[node_id]["properties"] or not self.nodes[node_id]["properties"][k]:
                        self.nodes[node_id]["properties"][k] = v

    def _add_edge(self, source_id: str, target_id: str, relationship: str, properties: Dict[str, Any] = None):
        edge = {
            "source": source_id,
            "target": target_id,
            "relationship": relationship,
            "properties": properties or {}
        }
        if edge not in self.edges:
            self.edges.append(edge)

    def build_from_normalized_result(self, result: NormalizedScanResult):
        project_id = result.project_id
        self._add_node(project_id, "Project", {"scan_id": result.scan_id})
        
        for pkg in result.packages:
            # Stable Package ID (PURL if available, else a synthetic ID)
            pkg_id = pkg.purl if pkg.purl != "UNKNOWN" else f"pkg:unknown/{pkg.package}@{pkg.version}"
            
            self._add_node(pkg_id, "Package", {
                "name": pkg.package,
                "version": pkg.version,
                "purl": pkg.purl,
                "risk_signals": pkg.risk_signals,
                "evidence": pkg.evidence
            })
            
            # Project -> Package (Dependency relationship edge)
            self._add_edge(project_id, pkg_id, "DEPENDS_ON", {"type": pkg.dependency_relationship})
            
            # Package -> Version
            if pkg.version != "UNKNOWN":
                version_id = f"version:{pkg_id}:{pkg.version}"
                self._add_node(version_id, "Version", {"version": pkg.version, "package": pkg_id})
                self._add_edge(pkg_id, version_id, "HAS_VERSION")
                
            # Package -> Vulnerability
            for vuln in pkg.vulnerabilities:
                vuln_id = f"vuln:{vuln.id}"
                self._add_node(vuln_id, "Vulnerability", {
                    "vuln_id": vuln.id,
                    "severity": vuln.severity,
                    "description": vuln.description,
                    "cwes": vuln.cwes
                })
                self._add_edge(pkg_id, vuln_id, "HAS_VULNERABILITY")
                
                # Vulnerability -> Evidence
                source = pkg.evidence.get("source", "unknown")
                bom_ref = pkg.evidence.get("bom_ref", "UNKNOWN")
                # Scope evidence uniquely across scans
                evidence_id = f"evidence:{result.scan_id}:{source}:{bom_ref}:{vuln.id}"
                self._add_node(evidence_id, "Evidence", {
                    "source": source,
                    "bom_ref": bom_ref,
                    "scan_id": result.scan_id,
                    "package_id": pkg_id,
                    "vuln_id": vuln.id
                })
                self._add_edge(vuln_id, evidence_id, "FOUND_IN")
            
            # Package -> License
            for lic in pkg.licenses:
                lic_id = f"license:{pkg_id}:{lic}"
                self._add_node(lic_id, "License", {"name": lic, "package": pkg_id})
                self._add_edge(pkg_id, lic_id, "HAS_LICENSE")
                
            # Package -> Reachability
            reach_id = f"reachability:{pkg_id}:{pkg.reachability}"
            self._add_node(reach_id, "Reachability", {"state": pkg.reachability, "package": pkg_id})
            self._add_edge(pkg_id, reach_id, "HAS_REACHABILITY")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": list(self.nodes.values()),
            "edges": self.edges
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)
        
    def load_from_dict(self, data: Dict[str, Any]):
        self.nodes = {n["id"]: n for n in data.get("nodes", [])}
        self.edges = data.get("edges", [])

    # Query Operations
    def get_project(self, project_id: str) -> Optional[Dict[str, Any]]:
        return self.nodes.get(project_id)

    def get_package(self, package_id: str) -> Optional[Dict[str, Any]]:
        node = self.nodes.get(package_id)
        if node and node["label"] == "Package":
            return node
        return None

    def get_packages_for_project(self, project_id: str, dep_type: str = None) -> List[Dict[str, Any]]:
        pkgs = []
        for edge in self.edges:
            if edge["source"] == project_id and edge["relationship"] == "DEPENDS_ON":
                if dep_type and edge["properties"].get("type") != dep_type:
                    continue
                pkg_node = self.nodes.get(edge["target"])
                if pkg_node:
                    pkgs.append(pkg_node)
        return pkgs

    def get_vulnerabilities_for_package(self, package_id: str) -> List[Dict[str, Any]]:
        vulns = []
        for edge in self.edges:
            if edge["source"] == package_id and edge["relationship"] == "HAS_VULNERABILITY":
                vuln_node = self.nodes.get(edge["target"])
                if vuln_node:
                    vulns.append(vuln_node)
        return vulns

    def get_evidence_for_vulnerability(self, vuln_id: str) -> List[Dict[str, Any]]:
        evidence = []
        for edge in self.edges:
            if edge["source"] == vuln_id and edge["relationship"] == "FOUND_IN":
                ev_node = self.nodes.get(edge["target"])
                if ev_node:
                    evidence.append(ev_node)
        return evidence
