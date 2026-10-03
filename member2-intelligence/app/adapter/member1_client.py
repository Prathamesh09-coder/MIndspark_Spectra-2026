"""Member 1 Boundary Adapter.

Consumes authoritative canonical data from Member 1 (ScanManager, Normalization, Evidence Store, Evidence Graph)
and transforms it into Read-Only intelligence models for Member 2 to consume.

This establishes the strict boundary:
Raw OWASP -> Member 1 ScanManager -> Member 1 Normalization -> Member 1 EvidenceStore / Graph -> Member 2 Adapter -> Intelligence
"""

from __future__ import annotations

import json
import os
import hashlib
from typing import Any, Optional

from chainguard.manager import ScanManager
from chainguard.schema import NormalizedScanResult
from chainguard.graph import EvidenceGraph
from chainguard.store import EvidenceStore as Member1EvidenceStore
from app.adapter.graph_adapter import Member1GraphAdapter
from app.schemas.evidence import EvidenceBase
from app.schemas.finding import FindingBase
from app.schemas.enums import SeverityLevel, ReachabilityStatus, EvidenceSourceType
from app.core.logging import get_logger

logger = get_logger("adapter.member1")


class Member1Adapter:
    """Adapts canonical Member 1 output to Member 2 read-only intelligence models."""

    def __init__(self, m1_store_or_path: Member1EvidenceStore | str = ":memory:"):
        if isinstance(m1_store_or_path, str):
            self.m1_store = Member1EvidenceStore(m1_store_or_path)
        else:
            self.m1_store = m1_store_or_path

    def adapt_from_scan(self, scan_id: str, scan_manager: ScanManager) -> dict[str, Any]:
        """Adapt a completed Member 1 scan execution into Member 2 intelligence views."""
        scan = scan_manager.get_scan(scan_id)
        if not scan:
            raise ValueError(f"Scan {scan_id} not found in Member 1 ScanManager.")

        project_id = scan["project_id"]
        result_refs = scan.get("result_refs", [])

        # 1. Load authoritative graph created by Member 1
        m1_graph = EvidenceGraph()
        for ref in result_refs:
            if ref.endswith(".json") and "graph_" in ref:
                try:
                    if os.path.exists(ref):
                        with open(ref, "r", encoding="utf-8") as f:
                            graph_data = json.load(f)
                            m1_graph.load_from_dict(graph_data)
                            break
                except Exception as exc:
                    logger.warning("failed_loading_m1_graph_ref", ref=ref, error=str(exc))

        # 2. Fetch canonical evidence from Member 1 EvidenceStore
        m1_evidences = self.m1_store.query(scan_id=scan_id)

        findings_map: dict[str, FindingBase] = {}
        evidence_list: list[EvidenceBase] = []

        # 3. Extract packages and vulnerabilities from Member 1 graph
        pkg_nodes = [n for n in m1_graph.nodes.values() if n.get("label") == "Package"]
        for pkg_node in pkg_nodes:
            pkg_id = pkg_node["id"]
            pkg_props = pkg_node.get("properties", {})
            pkg_name = pkg_props.get("name", "UNKNOWN")
            pkg_version = pkg_props.get("version", "UNKNOWN")
            pkg_purl = pkg_props.get("purl", pkg_id)

            # Find reachability from connected Reachability node or properties
            reach_state = "UNKNOWN"
            for edge in m1_graph.edges:
                if edge["source"] == pkg_id and edge["relationship"] == "HAS_REACHABILITY":
                    target_node = m1_graph.nodes.get(edge["target"], {})
                    reach_state = target_node.get("properties", {}).get("state", "UNKNOWN")
                    break

            try:
                rch = ReachabilityStatus(reach_state.upper())
            except ValueError:
                rch = ReachabilityStatus.UNKNOWN

            # Connected vulnerabilities
            vuln_nodes = m1_graph.get_vulnerabilities_for_package(pkg_id)
            for vuln_node in vuln_nodes:
                v_props = vuln_node.get("properties", {})
                vuln_id = v_props.get("vuln_id", vuln_node["id"].replace("vuln:", ""))
                severity_str = v_props.get("severity", "UNKNOWN").upper()
                try:
                    sev = SeverityLevel(severity_str)
                except ValueError:
                    sev = SeverityLevel.UNKNOWN

                raw_id = f"{project_id}:{pkg_purl}:{vuln_id}"
                finding_id = hashlib.sha256(raw_id.encode()).hexdigest()[:16]

                # Match canonical Member 1 evidence
                finding_evidence_ids = []
                for m1_ev in m1_evidences:
                    if m1_ev.get("vulnerability_id") == vuln_id and (not m1_ev.get("package_id") or m1_ev.get("package_id") == pkg_purl):
                        finding_evidence_ids.append(m1_ev["evidence_id"])

                        # Convert to read-only EvidenceBase
                        raw_res = {}
                        if m1_ev.get("raw_result"):
                            try:
                                raw_res = json.loads(m1_ev["raw_result"])
                            except Exception:
                                pass

                        norm_res = {}
                        if m1_ev.get("normalized_result"):
                            try:
                                norm_res = json.loads(m1_ev["normalized_result"])
                            except Exception:
                                pass

                        graph_refs = []
                        if m1_ev.get("graph_references"):
                            try:
                                gref_data = json.loads(m1_ev["graph_references"])
                                graph_refs = list(gref_data.keys()) if isinstance(gref_data, dict) else list(gref_data)
                            except Exception:
                                pass

                        ev_obj = EvidenceBase(
                            evidence_id=m1_ev["evidence_id"],
                            project_id=m1_ev["project_id"],
                            scan_id=m1_ev["scan_id"],
                            finding_id=finding_id,
                            source=m1_ev.get("source", "owasp-dep-scan"),
                            source_type=EvidenceSourceType.OWASP,
                            package=pkg_name,
                            version=pkg_version,
                            purl=pkg_purl,
                            package_id=m1_ev.get("package_id"),
                            vulnerability_id=m1_ev.get("vulnerability_id"),
                            content=v_props.get("description") or f"{vuln_id} in {pkg_name}",
                            tool_name=m1_ev.get("tool_name", "owasp-dep-scan"),
                            tool_version=m1_ev.get("tool_version", "5.0.0"),
                            analysis_status=m1_ev.get("analysis_status", "NEW"),
                            raw_result=raw_res,
                            normalized_result=norm_res,
                            graph_references=graph_refs,
                        )
                        if not any(e.evidence_id == ev_obj.evidence_id for e in evidence_list):
                            evidence_list.append(ev_obj)

                finding = FindingBase(
                    finding_id=finding_id,
                    scan_id=scan_id,
                    project_id=project_id,
                    package_name=pkg_name,
                    package_version=pkg_version,
                    ecosystem="",
                    purl=pkg_purl,
                    vulnerability_id=vuln_id,
                    severity=sev,
                    cvss=0.0,
                    cvss_vector="",
                    source="OWASP",
                    description=v_props.get("description", ""),
                    recommendation="",
                    affected_versions=[],
                    fixed_versions=[],
                    reachability_status=rch,
                    reachability_confidence=1.0 if rch != ReachabilityStatus.UNKNOWN else 0.0,
                    evidence_ids=finding_evidence_ids,
                    dependency_paths=[],
                )
                findings_map[finding_id] = finding

        return {
            "findings": findings_map,
            "evidence": evidence_list,
            "graph_adapter": Member1GraphAdapter(m1_graph),
            "scan": scan,
        }

    def adapt_scan_result(self, m1_result: NormalizedScanResult, m1_graph: Optional[EvidenceGraph] = None) -> dict[str, Any]:
        """Convert a canonical Member 1 scan result into Member 2 read-models."""
        findings_map: dict[str, FindingBase] = {}
        evidence_list: list[EvidenceBase] = []
        
        project_id = m1_result.project_id
        scan_id = m1_result.scan_id

        m1_evidences = self.m1_store.query(scan_id=scan_id)

        for pkg in m1_result.packages:
            for vuln in pkg.vulnerabilities:
                raw_id = f"{project_id}:{pkg.purl}:{vuln.id}"
                finding_id = hashlib.sha256(raw_id.encode()).hexdigest()[:16]

                sev_str = vuln.severity.upper() if vuln.severity else "UNKNOWN"
                try:
                    sev = SeverityLevel(sev_str)
                except ValueError:
                    sev = SeverityLevel.UNKNOWN

                rch_str = pkg.reachability.upper() if pkg.reachability else "UNKNOWN"
                try:
                    rch = ReachabilityStatus(rch_str)
                except ValueError:
                    rch = ReachabilityStatus.UNKNOWN

                finding_evidence_ids = []
                for m1_ev in m1_evidences:
                    if m1_ev.get("vulnerability_id") == vuln.id and (not m1_ev.get("package_id") or m1_ev.get("package_id") == pkg.purl):
                        finding_evidence_ids.append(m1_ev["evidence_id"])
                        
                        raw_res = {}
                        if m1_ev.get("raw_result"):
                            try:
                                raw_res = json.loads(m1_ev["raw_result"])
                            except Exception:
                                pass
                        
                        norm_res = {}
                        if m1_ev.get("normalized_result"):
                            try:
                                norm_res = json.loads(m1_ev["normalized_result"])
                            except Exception:
                                pass
                        
                        graph_refs = []
                        if m1_ev.get("graph_references"):
                            try:
                                gref_data = json.loads(m1_ev["graph_references"])
                                graph_refs = list(gref_data.keys()) if isinstance(gref_data, dict) else list(gref_data)
                            except Exception:
                                pass

                        ev2 = EvidenceBase(
                            evidence_id=m1_ev["evidence_id"],
                            project_id=m1_ev["project_id"],
                            scan_id=m1_ev["scan_id"],
                            finding_id=finding_id,
                            source=m1_ev.get("source", "Unknown"),
                            source_type=m1_ev.get("source", "Unknown"),
                            package=pkg.package,
                            version=pkg.version,
                            purl=pkg.purl,
                            package_id=m1_ev.get("package_id"),
                            vulnerability_id=m1_ev.get("vulnerability_id"),
                            content=vuln.description or f"{vuln.id} in {pkg.package}",
                            tool_name=m1_ev.get("tool_name", "Unknown"),
                            tool_version=m1_ev.get("tool_version", ""),
                            analysis_status=m1_ev.get("analysis_status", "UNKNOWN"),
                            raw_result=raw_res,
                            normalized_result=norm_res,
                            graph_references=graph_refs
                        )
                        if not any(e.evidence_id == ev2.evidence_id for e in evidence_list):
                            evidence_list.append(ev2)

                finding = FindingBase(
                    finding_id=finding_id,
                    scan_id=scan_id,
                    project_id=project_id,
                    package_name=pkg.package,
                    package_version=pkg.version,
                    ecosystem="",
                    purl=pkg.purl,
                    vulnerability_id=vuln.id,
                    severity=sev,
                    cvss=0.0,
                    cvss_vector="",
                    source=vuln.source_name or "OSV",
                    description=vuln.description or "",
                    recommendation="",
                    affected_versions=[],
                    fixed_versions=[],
                    reachability_status=rch,
                    reachability_confidence=1.0 if rch != ReachabilityStatus.UNKNOWN else 0.0,
                    license=", ".join(pkg.licenses) if pkg.licenses else "",
                    evidence_ids=finding_evidence_ids,
                    dependency_paths=[]
                )
                findings_map[finding_id] = finding

        res = {
            "findings": findings_map,
            "evidence": evidence_list,
        }
        if m1_graph is not None:
            res["graph_adapter"] = Member1GraphAdapter(m1_graph)
        return res
