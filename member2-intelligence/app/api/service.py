"""Service layer for ChainGuard API operations.

Decouples FastAPI routing logic from intelligence and persistence mechanisms.
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.evidence.provenance import create_evidence
from app.evidence.store import EvidenceStore
from app.graph.builder import GraphBuilder
from app.ingestion.normalizer import OWASPNormalizer
from app.ingestion.owasp_parser import DefaultOWASPAdapter
from app.ingestion.validators import IngestionValidator
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.orchestrator import FindingAnalysisOrchestrator
from app.jev.router import JEVRouter
from app.llm.analyst import AISecurityAnalyst
from app.rag import VectorlessRetriever
from app.schemas.enums import EvidenceSourceType, ReachabilityStatus, SeverityLevel
from app.schemas.finding import FindingBase
from app.validation.schema_validator import AIResponseValidator


class PlatformState:
    """Singleton service container maintaining in-memory state and engine instances."""

    def __init__(self):
        self.evidence_store = EvidenceStore()
        self.normalizer = OWASPNormalizer()
        self.adapter = DefaultOWASPAdapter()
        self.validator = IngestionValidator()
        self.graphs: dict[str, nx.DiGraph] = {}  # project_id -> nx.DiGraph
        self.findings: dict[str, dict[str, FindingBase]] = {}  # project_id -> {finding_id: Finding}
        self.scans: dict[str, dict[str, Any]] = {}  # scan_id -> metadata

    def get_or_create_graph(self, project_id: str) -> nx.DiGraph:
        if project_id not in self.graphs:
            builder = GraphBuilder(project_id)
            self.graphs[project_id] = builder.graph
        return self.graphs[project_id]

    def ingest_owasp_report(
        self,
        project_id: str,
        scan_id: str,
        report_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Ingest, parse, normalize, build graph, and index evidence."""
        parsed = self.adapter.parse_reports(report_data)
        self.validator.validate(parsed)

        findings, deps = self.normalizer.normalize(
            parsed,
            scan_id=scan_id,
            project_id=project_id,
        )

        builder = GraphBuilder(project_id)
        proj_findings = self.findings.setdefault(project_id, {})

        # Add dependencies to graph
        from app.schemas.dependency import DependencyBase
        for d in deps:
            dep_schema = DependencyBase(
                dependency_id=d.dependency_id,
                project_id=project_id,
                name=d.name,
                version=d.version,
                purl=d.purl,
                ecosystem=d.ecosystem,
                scope=d.scope,
                direct=d.direct,
                license_info=d.license_info,
                depends_on=d.depends_on,
            )
            builder.add_dependency(dep_schema)

        # Add findings and create evidence
        for f in findings:
            try:
                sev = SeverityLevel(f.severity)
            except ValueError:
                sev = SeverityLevel.UNKNOWN
            try:
                rch = ReachabilityStatus(f.reachability_status)
            except ValueError:
                rch = ReachabilityStatus.UNKNOWN

            graph_refs = [
                f"PROJECT:{project_id}",
                f.purl,
                f"VULN:{f.vulnerability_id}",
                f"FINDING:{f.finding_id}",
            ]

            normalized_finding_payload = {
                "finding_id": f.finding_id,
                "scan_id": scan_id,
                "project_id": project_id,
                "package_name": f.package_name,
                "package_version": f.package_version,
                "ecosystem": f.ecosystem,
                "purl": f.purl,
                "vulnerability_id": f.vulnerability_id,
                "severity": sev.value,
                "cvss_score": f.cvss_score,
                "cvss_vector": f.cvss_vector,
                "reachability_status": rch.value,
                "reachability_confidence": f.reachability_confidence,
                "description": f.description,
                "recommendation": f.recommendation,
                "affected_versions": f.affected_versions,
                "fixed_versions": f.fixed_versions,
                "license": f.license_info,
            }

            # Manufacture primary OWASP finding evidence with original untouched raw_result
            ev = create_evidence(
                project_id=project_id,
                scan_id=scan_id,
                finding_id=f.finding_id,
                source="OWASP dep-scan",
                source_type=EvidenceSourceType.OWASP,
                package=f.package_name,
                version=f.package_version,
                purl=f.purl,
                package_id=f.purl,
                vulnerability_id=f.vulnerability_id,
                content=f.description or f"Vulnerability {f.vulnerability_id} in {f.package_name}",
                tool_name="owasp-dep-scan",
                tool_version="5.0.0",
                analysis_status="NEW",
                raw_result=f.raw_payload or {},
                normalized_result=normalized_finding_payload,
                graph_references=graph_refs,
            )
            self.evidence_store.add_in_memory(ev)

            # If reachability slice exists, add reachability evidence
            if rch == ReachabilityStatus.REACHABLE:
                ev_reach = create_evidence(
                    project_id=project_id,
                    scan_id=scan_id,
                    finding_id=f.finding_id,
                    source="OWASP Reachability Analyzer",
                    source_type=EvidenceSourceType.REACHABILITY,
                    package=f.package_name,
                    version=f.package_version,
                    purl=f.purl,
                    package_id=f.purl,
                    vulnerability_id=f.vulnerability_id,
                    content=f"Static call flow confirmed reachability to {f.package_name} (confidence {f.reachability_confidence:.2f})",
                    tool_name="owasp-dep-scan",
                    tool_version="5.0.0",
                    analysis_status="NEW",
                    raw_result=f.raw_payload or {},
                    normalized_result={
                        "finding_id": f.finding_id,
                        "reachability_status": rch.value,
                        "reachability_confidence": f.reachability_confidence,
                    },
                    graph_references=graph_refs,
                )
                self.evidence_store.add_in_memory(ev_reach)
                f.evidence_ids.append(ev_reach.evidence_id)

            f.evidence_ids.append(ev.evidence_id)

            finding_schema = FindingBase(
                finding_id=f.finding_id,
                scan_id=f.scan_id,
                project_id=f.project_id,
                package_name=f.package_name,
                package_version=f.package_version,
                ecosystem=f.ecosystem,
                purl=f.purl,
                vulnerability_id=f.vulnerability_id,
                severity=sev,
                cvss=f.cvss_score,
                cvss_vector=f.cvss_vector,
                source=f.source,
                description=f.description,
                recommendation=f.recommendation,
                affected_versions=f.affected_versions,
                fixed_versions=f.fixed_versions,
                reachability_status=rch,
                reachability_confidence=f.reachability_confidence,
                license=f.license_info,
                evidence_ids=f.evidence_ids,
                dependency_paths=f.dependency_paths,
            )
            builder.add_finding(finding_schema)
            proj_findings[f.finding_id] = finding_schema

        # Ingest reachability flows into graph if present
        for rslice in parsed.reachability_slices:
            if rslice.reachable_flows:
                for flow in rslice.reachable_flows:
                    builder.add_reachability_flow(
                        endpoint_route=flow.get("source", "ENTRY:main"),
                        service_name=flow.get("service", "AppService"),
                        target_purl=rslice.purl,
                        flow_path=flow.get("path", []),
                    )

        self.graphs[project_id] = builder.graph
        self.scans[scan_id] = {
            "scan_id": scan_id,
            "project_id": project_id,
            "findings_count": len(findings),
            "dependencies_count": len(deps),
            "status": "INGESTED",
        }

        return {
            "status": "success",
            "scan_id": scan_id,
            "project_id": project_id,
            "findings_ingested": len(findings),
            "dependencies_ingested": len(deps),
        }

    def get_orchestrator(self, project_id: str) -> FindingAnalysisOrchestrator:
        graph = self.get_or_create_graph(project_id)
        return FindingAnalysisOrchestrator(
            graph=graph,
            evidence_store=self.evidence_store,
        )


_platform_state = PlatformState()


def get_platform_state() -> PlatformState:
    return _platform_state
