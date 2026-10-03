"""EvidenceStore — Repository managing evidence with strict project isolation.

Enforces zero-configuration SQLite persistence as default and memory-store fallback.
Never allow cross-project evidence retrieval!
"""

from __future__ import annotations

from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import get_logger
from app.db.models import EvidenceModel
from app.schemas.evidence import EvidenceBase, EvidenceRecord

logger = get_logger("evidence.store")


class EvidenceStore:
    """Manages evidence records with project-level isolation."""

    def __init__(self, session: AsyncSession | None = None):
        self.session = session
        self._memory_store: dict[str, dict[str, EvidenceBase]] = {}  # project_id -> {evidence_id: Evidence}

    def add_in_memory(self, evidence: EvidenceBase) -> None:
        """Store evidence in tenant-isolated memory."""
        proj = self._memory_store.setdefault(evidence.project_id, {})
        proj[evidence.evidence_id] = evidence

    def get_by_id_in_memory(self, project_id: str, evidence_id: str) -> EvidenceBase | None:
        """Fetch evidence strictly checking tenant boundaries."""
        proj = self._memory_store.get(project_id, {})
        return proj.get(evidence_id)

    def list_by_finding_in_memory(self, project_id: str, finding_id: str) -> list[EvidenceBase]:
        """List all evidence belonging to a specific finding."""
        proj = self._memory_store.get(project_id, {})
        return [e for e in proj.values() if e.finding_id == finding_id]

    def list_by_scan_in_memory(self, project_id: str, scan_id: str) -> list[EvidenceBase]:
        """List all evidence belonging to a specific scan execution."""
        proj = self._memory_store.get(project_id, {})
        return [e for e in proj.values() if e.scan_id == scan_id]

    def list_by_package_in_memory(self, project_id: str, package_id: str) -> list[EvidenceBase]:
        """List all evidence referencing a package or PURL."""
        proj = self._memory_store.get(project_id, {})
        target = package_id.lower()
        return [
            e for e in proj.values()
            if (e.package_id and e.package_id.lower() == target)
            or (e.purl and e.purl.lower() == target)
            or (e.package and e.package.lower() == target)
        ]

    def list_by_vulnerability_in_memory(self, project_id: str, vulnerability_id: str) -> list[EvidenceBase]:
        """List all evidence referencing a CVE or vulnerability ID."""
        proj = self._memory_store.get(project_id, {})
        target = vulnerability_id.upper()
        return [
            e for e in proj.values()
            if (e.vulnerability_id and e.vulnerability_id.upper() == target)
        ]

    def list_by_graph_reference_in_memory(self, project_id: str, node_or_edge_id: str) -> list[EvidenceBase]:
        """List all evidence referencing a specific graph node or edge."""
        proj = self._memory_store.get(project_id, {})
        return [
            e for e in proj.values()
            if node_or_edge_id in (e.graph_references or [])
        ]

    def list_all_for_project_in_memory(self, project_id: str) -> list[EvidenceBase]:
        """List all evidence for a project."""
        proj = self._memory_store.get(project_id, {})
        return list(proj.values())

    async def save_to_db(self, evidence: EvidenceBase) -> None:
        """Persist evidence to database with project_id isolation."""
        # Always maintain in-memory representation
        self.add_in_memory(evidence)

        if not self.session:
            return

        ts_str = evidence.timestamp if isinstance(evidence.timestamp, str) else evidence.timestamp.isoformat()
        st_val = evidence.source_type.value if hasattr(evidence.source_type, "value") else str(evidence.source_type)
        cl_val = evidence.confidence.value if hasattr(evidence.confidence, "value") else str(evidence.confidence)

        model = EvidenceModel(
            evidence_id=evidence.evidence_id,
            scan_id=evidence.scan_id or "default",
            project_id=evidence.project_id,
            package_id=evidence.package_id or evidence.purl or evidence.package or None,
            vulnerability_id=evidence.vulnerability_id or None,
            timestamp=ts_str,
            source=evidence.source,
            tool_name=evidence.tool_name,
            tool_version=evidence.tool_version,
            analysis_status=evidence.analysis_status,
            raw_result=evidence.raw_result if evidence.raw_result is not None else {},
            normalized_result=evidence.normalized_result if evidence.normalized_result is not None else {},
            graph_references=evidence.graph_references if evidence.graph_references is not None else [],
            finding_id=evidence.finding_id,
            source_type=st_val,
            source_url=evidence.source_url,
            source_document=evidence.source_document,
            package=evidence.package or (evidence.package_id or ""),
            version=evidence.version or "",
            purl=evidence.purl or "",
            content=evidence.content or "",
            confidence=cl_val,
            metadata_json=evidence.metadata or {},
        )
        self.session.add(model)
        await self.session.commit()

    async def get_by_id_from_db(self, project_id: str, evidence_id: str) -> EvidenceBase | None:
        """Retrieve evidence from DB with project isolation constraint."""
        if not self.session:
            return self.get_by_id_in_memory(project_id, evidence_id)

        stmt = select(EvidenceModel).where(
            EvidenceModel.project_id == project_id,
            EvidenceModel.evidence_id == evidence_id,
        )
        result = await self.session.execute(stmt)
        record = result.scalar_one_or_none()
        if not record:
            return None

        return self._to_schema(record)

    async def list_for_finding_from_db(self, project_id: str, finding_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific finding, enforcing project isolation."""
        if not self.session:
            return self.list_by_finding_in_memory(project_id, finding_id)

        stmt = select(EvidenceModel).where(
            EvidenceModel.project_id == project_id,
            EvidenceModel.finding_id == finding_id,
        )
        result = await self.session.execute(stmt)
        records = result.scalars().all()
        return [self._to_schema(r) for r in records]

    async def list_for_scan_from_db(self, project_id: str, scan_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific scan execution, enforcing project isolation."""
        if not self.session:
            return self.list_by_scan_in_memory(project_id, scan_id)

        stmt = select(EvidenceModel).where(
            EvidenceModel.project_id == project_id,
            EvidenceModel.scan_id == scan_id,
        )
        result = await self.session.execute(stmt)
        records = result.scalars().all()
        return [self._to_schema(r) for r in records]

    async def list_for_vulnerability_from_db(self, project_id: str, vulnerability_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific CVE or advisory, enforcing project isolation."""
        if not self.session:
            return self.list_by_vulnerability_in_memory(project_id, vulnerability_id)

        stmt = select(EvidenceModel).where(
            EvidenceModel.project_id == project_id,
            EvidenceModel.vulnerability_id == vulnerability_id,
        )
        result = await self.session.execute(stmt)
        records = result.scalars().all()
        return [self._to_schema(r) for r in records]

    async def list_for_package_from_db(self, project_id: str, package_id: str) -> list[EvidenceBase]:
        """Fetch all evidence for a specific package or PURL, enforcing project isolation."""
        if not self.session:
            return self.list_by_package_in_memory(project_id, package_id)

        stmt = select(EvidenceModel).where(
            EvidenceModel.project_id == project_id,
            (EvidenceModel.package_id == package_id) | (EvidenceModel.purl == package_id),
        )
        result = await self.session.execute(stmt)
        records = result.scalars().all()
        return [self._to_schema(r) for r in records]

    @staticmethod
    def _to_schema(model: EvidenceModel) -> EvidenceBase:
        from app.schemas.enums import ConfidenceLevel, EvidenceSourceType
        try:
            st = EvidenceSourceType(model.source_type)
        except (ValueError, TypeError):
            st = EvidenceSourceType.OWASP
        try:
            cl = ConfidenceLevel(model.confidence)
        except (ValueError, TypeError):
            cl = ConfidenceLevel.UNKNOWN

        return EvidenceBase(
            evidence_id=model.evidence_id,
            scan_id=model.scan_id,
            project_id=model.project_id,
            package_id=model.package_id or model.purl or model.package or None,
            vulnerability_id=model.vulnerability_id,
            timestamp=model.timestamp,
            source=model.source,
            tool_name=model.tool_name,
            tool_version=model.tool_version,
            analysis_status=model.analysis_status,
            raw_result=model.raw_result if model.raw_result is not None else {},
            normalized_result=model.normalized_result if model.normalized_result is not None else {},
            graph_references=model.graph_references if model.graph_references is not None else [],
            finding_id=model.finding_id,
            source_type=st,
            source_url=model.source_url,
            source_document=model.source_document,
            package=model.package or (model.package_id or ""),
            version=model.version or "",
            purl=model.purl or "",
            content=model.content or "",
            confidence=cl,
            metadata=model.metadata_json or {},
        )
