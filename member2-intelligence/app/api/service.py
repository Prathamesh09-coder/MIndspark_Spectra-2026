"""Service layer for ChainGuard API operations.

ARCHITECTURAL PRINCIPLE:
Member 1 (ScanManager, Normalizer, EvidenceStore, EvidenceGraph) is authoritative for:
- Scan execution, raw report ingestion & scan lifecycle
- Result normalization
- Canonical evidence persistence
- Canonical Security Evidence Graph

Member 2 owns ONLY read-only adaptation and security intelligence analytics
(Attack Paths, Blast Radius, Choke Points, RAG, JEV, AI Validation).
"""

from __future__ import annotations

import atexit
import json
import os
import tempfile
from typing import Any

from chainguard.manager import ScanManager
from chainguard.store import EvidenceStore as Member1EvidenceStore
from app.adapter.member1_client import Member1Adapter
from app.adapter.graph_adapter import Member1GraphAdapter
from app.evidence.store import EvidenceStore
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.orchestrator import FindingAnalysisOrchestrator
from app.schemas.finding import FindingBase
from app.core.logging import get_logger

logger = get_logger("service.platform_state")


class PlatformState:
    """Singleton service container maintaining in-memory state and engine instances."""

    def __init__(self, db_path: str | None = None):
        # Database backing Member 1 authoritative persistence
        self.m1_store_path = db_path or os.environ.get("CHAINGUARD_DB_PATH", "chainguard_evidence.db")


        # Authoritative Member 1 components
        self.scan_manager = ScanManager(db_path=self.m1_store_path)
        self.m1_store = Member1EvidenceStore(db_path=self.m1_store_path)

        # Member 2 read-only adapter and view components
        self.adapter = Member1Adapter(self.m1_store)
        self.evidence_store = EvidenceStore(m1_store=self.m1_store)

        # Derived analytical views (NEVER persisted as canonical storage)
        self.graph_adapters: dict[str, Member1GraphAdapter] = {}  # project_id -> Member1GraphAdapter
        self.findings: dict[str, dict[str, FindingBase]] = {}  # project_id -> {finding_id: FindingBase}
        self.scans: dict[str, dict[str, Any]] = {}  # scan_id -> metadata

        self._load_persisted_scans()

    def _load_persisted_scans(self):
        """Pre-populate in-memory analytical cache from persistent SQLite scans database."""
        try:
            import sqlite3
            if os.path.exists(self.m1_store_path):
                conn = sqlite3.connect(self.m1_store_path)
                cursor = conn.cursor()
                cursor.execute("SELECT scan_id, project_id FROM scans")
                rows = cursor.fetchall()
                conn.close()
                for scan_id, project_id in rows:
                    try:
                        adapted = self.adapter.adapt_from_scan(scan_id, self.scan_manager)
                        self.findings.setdefault(project_id, {}).update(adapted["findings"])
                        for ev in adapted["evidence"]:
                            self.evidence_store.add_in_memory(ev)
                        self.graph_adapters[project_id] = adapted["graph_adapter"]
                        self.scans[scan_id] = adapted["scan"]
                    except Exception:
                        pass
        except Exception:
            pass


    def get_or_create_graph(self, project_id: str) -> Member1GraphAdapter:
        """Fetch the Member 1 graph adapter for project, or instantiate an empty adapter."""
        if project_id not in self.graph_adapters:
            self.graph_adapters[project_id] = Member1GraphAdapter()
        return self.graph_adapters[project_id]

    def find_finding(self, project_id: str, finding_id: str) -> FindingBase | None:
        """Find a finding strictly within project boundaries. NEVER search across other projects."""
        proj_findings = self.findings.get(project_id, {})
        return proj_findings.get(finding_id)

    def get_scan(self, project_id: str, scan_id: str) -> dict[str, Any] | None:
        """Retrieve scan metadata strictly validating project ownership."""
        scan = self.scans.get(scan_id)
        if not scan and hasattr(self, "scan_manager") and self.scan_manager:
            scan = self.scan_manager.get_scan(scan_id)
        if not scan:
            return None
        if scan.get("project_id") != project_id:
            return None
        return scan

    def ingest_owasp_report(
        self,
        project_id: str,
        scan_id: str,
        report_data: dict[str, Any],
    ) -> dict[str, Any]:
        """Compatibility boundary: Delegates raw OWASP report processing entirely to Member 1 ScanManager."""
        # Ensure scan_id is not already owned by another project
        existing = self.scans.get(scan_id) or (
            self.scan_manager.get_scan(scan_id) if hasattr(self, "scan_manager") and self.scan_manager else None
        )
        if existing and existing.get("project_id") != project_id:
            raise ValueError(f"Scan '{scan_id}' already belongs to project '{existing.get('project_id')}'.")

        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as f:
            json.dump(report_data, f)
            temp_path = f.name

        try:
            # Member 1 ScanManager runs normalization, builds Member 1 EvidenceGraph,
            # and persists evidence to Member 1 EvidenceStore.
            completed_scan_id = self.scan_manager.run_scan_pipeline_from_results(
                raw_result_refs=[temp_path],
                project_id=project_id,
                store=self.m1_store,
                scan_id=scan_id,
            )

            # Member 2 Adapter transforms Member 1 output into Read-Only views
            adapted = self.adapter.adapt_from_scan(completed_scan_id, self.scan_manager)

            proj_findings = self.findings.setdefault(project_id, {})
            proj_findings.update(adapted["findings"])

            for ev in adapted["evidence"]:
                self.evidence_store.add_in_memory(ev)

            # Store the Member 1 graph adapter for this project
            self.graph_adapters[project_id] = adapted["graph_adapter"]
            self.scans[scan_id] = adapted["scan"]

            return {
                "status": "success",
                "scan_id": scan_id,
                "project_id": project_id,
                "findings_ingested": len(adapted["findings"]),
                "dependencies_ingested": len([
                    n for n in adapted["graph_adapter"].authoritative_graph.nodes.values()
                    if n.get("label") == "Package"
                ]),
            }
        finally:
            if os.path.exists(temp_path):
                try:
                    os.remove(temp_path)
                except Exception:
                    pass

    def run_scan_pipeline(self, project_path: str, project_id: str) -> str:
        """Execute full Member 1 scan pipeline on a project path, then adapt for Member 2."""
        scan_id = self.scan_manager.run_scan_pipeline(
            project_path=project_path,
            project_id=project_id,
            store=self.m1_store,
        )
        adapted = self.adapter.adapt_from_scan(scan_id, self.scan_manager)
        self.findings.setdefault(project_id, {}).update(adapted["findings"])
        for ev in adapted["evidence"]:
            self.evidence_store.add_in_memory(ev)
        self.graph_adapters[project_id] = adapted["graph_adapter"]
        self.scans[scan_id] = adapted["scan"]
        return scan_id

    def get_orchestrator(self, project_id: str) -> FindingAnalysisOrchestrator:
        graph = self.get_or_create_graph(project_id)
        return FindingAnalysisOrchestrator(
            graph=graph,
            evidence_store=self.evidence_store,
        )


_platform_state = PlatformState()


def get_platform_state() -> PlatformState:
    return _platform_state
