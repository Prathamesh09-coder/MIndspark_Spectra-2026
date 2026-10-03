"""EvidenceStore — Repository managing evidence with strict project isolation.

ARCHITECTURAL PRINCIPLE:
Member 1 (chainguard.store.EvidenceStore) is the sole authoritative persistence
system for canonical evidence records. Member 2 NEVER creates or persists canonical
evidence in a duplicate database table.

This repository provides:
- Tenant-isolated read-only querying of Member 1 evidence records.
- In-memory caching of adapted evidence models for Member 2 analytics (RAG, JEV, Validation).
- Enforces zero cross-project data leakage.
"""

from __future__ import annotations

import json
from typing import Any, Optional
from chainguard.store import EvidenceStore as Member1EvidenceStore

from app.core.logging import get_logger
from app.schemas.evidence import EvidenceBase, EvidenceRecord
from app.schemas.enums import ConfidenceLevel, EvidenceSourceType

logger = get_logger("evidence.store")


class EvidenceStore:
    """Manages evidence records with project-level isolation over Member 1 data."""

    def __init__(self, m1_store: Member1EvidenceStore | None = None, session: Any = None):
        self.m1_store = m1_store
        self.session = session
        self._memory_store: dict[str, dict[str, EvidenceBase]] = {}  # project_id -> {evidence_id: Evidence}

    def add_in_memory(self, evidence: EvidenceBase) -> None:
        """Store evidence in tenant-isolated memory."""
        if not evidence.project_id:
            raise ValueError("Evidence item must have a valid project_id.")
        proj = self._memory_store.setdefault(evidence.project_id, {})
        proj[evidence.evidence_id] = evidence

    def get_by_id_in_memory(
        self,
        project_id: str,
        evidence_id: str,
        scan_id: str | None = None,
    ) -> EvidenceBase | None:
        """Fetch evidence strictly checking tenant (and optionally scan) boundaries."""
        if not project_id:
            return None
        proj = self._memory_store.get(project_id, {})
        if evidence_id in proj:
            ev = proj[evidence_id]
            if ev.project_id != project_id:
                return None
            if scan_id is not None and ev.scan_id != scan_id:
                return None
            return ev

        # Fallback to Member 1 EvidenceStore if available
        if self.m1_store:
            record = self.m1_store.get_evidence(evidence_id)
            if record and record.get("project_id") == project_id:
                if scan_id is not None and record.get("scan_id") != scan_id:
                    return None
                ev = self._from_m1_dict(record)
                proj[evidence_id] = ev
                return ev
        return None

    def list_by_finding_in_memory(
        self,
        project_id: str,
        finding_id: str,
        scan_id: str | None = None,
    ) -> list[EvidenceBase]:
        """List all evidence belonging to a specific finding."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        in_mem = [
            e for e in proj.values()
            if e.project_id == project_id and e.finding_id == finding_id and (scan_id is None or e.scan_id == scan_id)
        ]
        if in_mem or not self.m1_store:
            return in_mem

        # Query Member 1 store
        records = self.m1_store.query(scan_id=scan_id, project_id=project_id)
        results = []
        for r in records:
            ev = self._from_m1_dict(r)
            proj[ev.evidence_id] = ev
            if ev.finding_id == finding_id:
                results.append(ev)
        return results

    def list_by_scan_in_memory(self, project_id: str, scan_id: str) -> list[EvidenceBase]:
        """List all evidence belonging to a specific scan execution."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        in_mem = [e for e in proj.values() if e.project_id == project_id and e.scan_id == scan_id]
        if in_mem or not self.m1_store:
            return in_mem

        # Query Member 1 store
        records = self.m1_store.query(scan_id=scan_id, project_id=project_id)
        results = []
        for r in records:
            ev = self._from_m1_dict(r)
            proj[ev.evidence_id] = ev
            results.append(ev)
        return results

    def list_by_package_in_memory(
        self,
        project_id: str,
        package_id: str,
        scan_id: str | None = None,
    ) -> list[EvidenceBase]:
        """List all evidence referencing a package or PURL with optional scan isolation."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        target = package_id.lower()
        in_mem = [
            e for e in proj.values()
            if e.project_id == project_id
            and (scan_id is None or e.scan_id == scan_id)
            and (
                (e.package_id and e.package_id.lower() == target)
                or (e.purl and e.purl.lower() == target)
                or (e.package and e.package.lower() == target)
            )
        ]
        if in_mem or not self.m1_store:
            return in_mem

        records = self.m1_store.query(project_id=project_id, package_id=package_id, scan_id=scan_id)
        results = []
        for r in records:
            ev = self._from_m1_dict(r)
            proj[ev.evidence_id] = ev
            if scan_id is None or ev.scan_id == scan_id:
                results.append(ev)
        return results

    def list_by_vulnerability_in_memory(
        self,
        project_id: str,
        vulnerability_id: str,
        scan_id: str | None = None,
    ) -> list[EvidenceBase]:
        """List all evidence referencing a CVE or vulnerability ID with optional scan isolation."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        target = vulnerability_id.upper()
        in_mem = [
            e for e in proj.values()
            if e.project_id == project_id
            and (scan_id is None or e.scan_id == scan_id)
            and (e.vulnerability_id and e.vulnerability_id.upper() == target)
        ]
        if in_mem or not self.m1_store:
            return in_mem

        records = self.m1_store.query(project_id=project_id, vulnerability_id=vulnerability_id, scan_id=scan_id)
        results = []
        for r in records:
            ev = self._from_m1_dict(r)
            proj[ev.evidence_id] = ev
            if scan_id is None or ev.scan_id == scan_id:
                results.append(ev)
        return results

    def list_by_graph_reference_in_memory(self, project_id: str, node_or_edge_id: str) -> list[EvidenceBase]:
        """List all evidence referencing a specific graph node or edge."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        return [
            e for e in proj.values()
            if e.project_id == project_id and node_or_edge_id in (e.graph_references or [])
        ]

    def list_all_for_project_in_memory(
        self,
        project_id: str,
        scan_id: str | None = None,
    ) -> list[EvidenceBase]:
        """List all evidence for a project enforcing tenant isolation."""
        if not project_id:
            return []
        proj = self._memory_store.get(project_id, {})
        in_mem = [
            e for e in proj.values()
            if e.project_id == project_id and (scan_id is None or e.scan_id == scan_id)
        ]
        if in_mem or not self.m1_store:
            return in_mem

        records = self.m1_store.query(project_id=project_id, scan_id=scan_id)
        results = []
        for r in records:
            ev = self._from_m1_dict(r)
            proj[ev.evidence_id] = ev
            if scan_id is None or ev.scan_id == scan_id:
                results.append(ev)
        return results

    async def save_to_db(self, evidence: EvidenceBase) -> None:
        """Deprecated: Member 2 does not independently persist canonical evidence.
        Maintains tenant memory representation only.
        """
        self.add_in_memory(evidence)

    async def get_by_id_from_db(self, project_id: str, evidence_id: str) -> EvidenceBase | None:
        """Retrieve evidence ensuring project isolation constraint."""
        return self.get_by_id_in_memory(project_id, evidence_id)

    async def list_for_finding_from_db(self, project_id: str, finding_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific finding, enforcing project isolation."""
        return self.list_by_finding_in_memory(project_id, finding_id)

    async def list_for_scan_from_db(self, project_id: str, scan_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific scan execution, enforcing project isolation."""
        return self.list_by_scan_in_memory(project_id, scan_id)

    async def list_for_vulnerability_from_db(self, project_id: str, vulnerability_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific CVE or advisory, enforcing project isolation."""
        return self.list_by_vulnerability_in_memory(project_id, vulnerability_id)

    async def list_for_package_from_db(self, project_id: str, package_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific package or PURL, enforcing project isolation."""
        return self.list_by_package_in_memory(project_id, package_id)

    @staticmethod
    def _from_m1_dict(data: dict[str, Any]) -> EvidenceBase:
        """Transforms a raw Member 1 EvidenceStore dict record into an EvidenceBase view."""
        raw_res = data.get("raw_result")
        if isinstance(raw_res, str):
            try:
                raw_res = json.loads(raw_res)
            except Exception:
                raw_res = {}

        norm_res = data.get("normalized_result")
        if isinstance(norm_res, str):
            try:
                norm_res = json.loads(norm_res)
            except Exception:
                norm_res = {}

        graph_refs = data.get("graph_references")
        if isinstance(graph_refs, str):
            try:
                graph_refs = json.loads(graph_refs)
            except Exception:
                graph_refs = {}
        graph_ref_list = list(graph_refs.keys()) if isinstance(graph_refs, dict) else (graph_refs or [])

        return EvidenceBase(
            evidence_id=data["evidence_id"],
            scan_id=data.get("scan_id", "default"),
            project_id=data.get("project_id", "default"),
            package_id=data.get("package_id"),
            vulnerability_id=data.get("vulnerability_id"),
            timestamp=data.get("timestamp", ""),
            source=data.get("source"),
            tool_name=data.get("tool_name"),
            tool_version=data.get("tool_version"),
            analysis_status=data.get("analysis_status"),
            raw_result=raw_res if isinstance(raw_res, dict) else {},
            normalized_result=norm_res if isinstance(norm_res, dict) else {},
            graph_references=graph_ref_list,
            source_type=EvidenceSourceType.OWASP,
            package=data.get("package_id", ""),
            purl=data.get("package_id", ""),
            content=f"Evidence {data['evidence_id']} for {data.get('vulnerability_id')}",
            confidence=ConfidenceLevel.UNKNOWN,
        )
