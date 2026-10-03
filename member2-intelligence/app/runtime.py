"""ChainGuard Runtime Pipeline — Unified execution entrypoint for Member 1 + Member 2.

Complete End-to-End Flow:
Project
→ Member 1 Ingestion (ingest_project)
→ Member 1 ScanManager (run_scan_pipeline)
→ OWASP Executor (DepScanExecutor -> local CLI)
→ Member 1 Normalization (DepScanNormalizer)
→ Member 1 EvidenceGraph (EvidenceGraph)
→ Member 1 EvidenceStore (EvidenceStore SQLite persistence)
→ Canonical Scan Result
→ Member 2 Adapter (Member1Adapter & Member1GraphAdapter)
→ Attack Paths (AttackPathEngine)
→ Blast Radius (BlastRadiusEngine)
→ Choke Points (ChokePointEngine)
→ Contextual Risk (ContextualRiskEngine)
→ Vectorless RAG (VectorlessRetriever)
→ JEV (JEVRouter)
→ AI Analyst (AISecurityAnalyst)
→ Deterministic Validator (AIResponseValidator)
"""

from __future__ import annotations

import os
import tempfile
from typing import Any, Optional

from chainguard.manager import ScanManager
from chainguard.status import AnalysisStatus
from chainguard.store import EvidenceStore as Member1EvidenceStore

from app.adapter.member1_client import Member1Adapter
from app.adapter.graph_adapter import Member1GraphAdapter
from app.core.logging import get_logger
from app.evidence.store import EvidenceStore as Member2EvidenceStore
from app.intelligence.orchestrator import FindingAnalysisOrchestrator
from app.llm.base import LLMProvider
from app.schemas.finding import FindingBase

logger = get_logger("runtime.pipeline")


class ChainGuardRuntimePipeline:
    """Unified runtime executor bridging Member 1 authoritative scanning and Member 2 intelligence."""

    def __init__(
        self,
        db_path: str | None = None,
        llm_provider: LLMProvider | None = None,
    ):
        if db_path is None:
            fd, self.db_path = tempfile.mkstemp(suffix="_chainguard.db")
            os.close(fd)
            self._owns_db = True
        else:
            self.db_path = db_path
            self._owns_db = False

        # 1. Authoritative Member 1 components
        self.m1_store = Member1EvidenceStore(db_path=self.db_path)
        self.scan_manager = ScanManager(db_path=self.db_path)

        # 2. Member 2 Adapter & Evidence Store (read-only view on Member 1)
        self.adapter = Member1Adapter(self.m1_store)
        self.m2_store = Member2EvidenceStore(m1_store=self.m1_store)

        self.llm_provider = llm_provider

    def cleanup(self) -> None:
        """Clean up temporary database if owned."""
        if self._owns_db and os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception as exc:
                logger.warning("cleanup_db_failed", error=str(exc))

    async def execute_project_scan(
        self,
        project_path: str,
        project_id: str,
    ) -> dict[str, Any]:
        """Execute the full end-to-end security intelligence pipeline on a project path."""
        logger.info("runtime_scan_started", project_id=project_id, path=project_path)

        # ── Step 1: Member 1 Scan Execution ─────────────────────────────────
        # Runs ingestion, OWASP dep-scan CLI, normalization, graph generation, and evidence persistence
        scan_id = self.scan_manager.run_scan_pipeline(
            project_path=project_path,
            project_id=project_id,
            store=self.m1_store,
        )

        canonical_scan = self.scan_manager.get_scan(scan_id)
        if not canonical_scan:
            raise RuntimeError(f"ScanManager failed to record scan '{scan_id}'")

        scan_status = canonical_scan.get("status")

        # If scan execution completely failed, return failure state preserving stored records
        if scan_status == "FAILED":
            return {
                "project_id": project_id,
                "scan_id": scan_id,
                "status": scan_status,
                "canonical_scan": canonical_scan,
                "findings_intelligence": {},
                "error": "Member 1 scan execution failed",
            }

        # ── Step 2: Member 2 Adaptation ─────────────────────────────────────
        # Read-only transformation of canonical Member 1 scan data
        adapted = self.adapter.adapt_from_scan(scan_id, self.scan_manager)
        findings_map: dict[str, FindingBase] = adapted["findings"]
        evidence_list = adapted["evidence"]
        graph_adapter: Member1GraphAdapter = adapted["graph_adapter"]

        # Cache adapted evidence for fast in-memory RAG lookups during finding analysis
        for ev in evidence_list:
            self.m2_store.add_in_memory(ev)

        # ── Step 3: Member 2 Intelligence & Orchestration ────────────────────
        from app.llm.analyst import AISecurityAnalyst
        analyst = AISecurityAnalyst(provider=self.llm_provider) if self.llm_provider else None

        orchestrator = FindingAnalysisOrchestrator(
            graph=graph_adapter,
            evidence_store=self.m2_store,
            analyst=analyst,
        )

        all_findings = list(findings_map.values())
        findings_intelligence: dict[str, Any] = {}

        for finding_id, finding in findings_map.items():
            intelligence = await orchestrator.analyze_finding(
                finding=finding,
                all_findings=all_findings,
            )
            findings_intelligence[finding_id] = intelligence

        # ── Step 4: Summary Result Assembly ─────────────────────────────────
        return {
            "project_id": project_id,
            "scan_id": scan_id,
            "status": scan_status,
            "canonical_scan": canonical_scan,
            "summary": {
                "total_findings": len(findings_map),
                "total_evidence_records": len(evidence_list),
                "graph_nodes": len(graph_adapter.authoritative_graph.nodes),
                "graph_edges": len(graph_adapter.authoritative_graph.edges),
            },
            "findings": [f.model_dump() for f in findings_map.values()],
            "findings_intelligence": findings_intelligence,
        }


async def execute_runtime_pipeline(
    project_path: str,
    project_id: str,
    db_path: str | None = None,
    llm_provider: LLMProvider | None = None,
) -> dict[str, Any]:
    """Convenience helper to execute the complete ChainGuard pipeline."""
    pipeline = ChainGuardRuntimePipeline(db_path=db_path, llm_provider=llm_provider)
    try:
        return await pipeline.execute_project_scan(project_path=project_path, project_id=project_id)
    finally:
        pipeline.cleanup()
