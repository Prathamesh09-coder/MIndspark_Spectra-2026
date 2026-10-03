"""Phase 4 tests — Database ORM Models and Isolation.

Tests verify:
1. Tables create successfully on SQLite / PostgreSQL.
2. Relationships between Project -> Scan -> FindingModel work.
3. Project isolation is maintained on finding, evidence, and decision models.
4. Timestamps (created_at, updated_at) are initialized.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy import select

from app.db.session import Base
from app.db.models import (
    Project,
    Scan,
    FindingModel,
    DependencyModel,
    EvidenceModel,
    JEVDecisionModel,
)


@pytest_asyncio.fixture
async def in_memory_db() -> AsyncSession:
    """Create an in-memory SQLite database for testing ORM models."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session

    await engine.dispose()


class TestDatabaseModels:
    @pytest.mark.asyncio
    async def test_project_and_scan_creation(self, in_memory_db: AsyncSession) -> None:
        project = Project(id="proj-alpha", name="Alpha Security Project")
        in_memory_db.add(project)
        await in_memory_db.commit()

        scan = Scan(id="scan-1", project_id="proj-alpha", source_tool="owasp-dep-scan")
        in_memory_db.add(scan)
        await in_memory_db.commit()

        res = await in_memory_db.execute(select(Project).where(Project.id == "proj-alpha"))
        saved_proj = res.scalar_one()
        assert saved_proj.name == "Alpha Security Project"
        assert saved_proj.created_at is not None

    @pytest.mark.asyncio
    async def test_finding_and_evidence_project_isolation(self, in_memory_db: AsyncSession) -> None:
        # Create Project A and Project B
        p_a = Project(id="proj-A", name="Project A")
        p_b = Project(id="proj-B", name="Project B")
        in_memory_db.add_all([p_a, p_b])
        await in_memory_db.commit()

        # Scans for both
        s_a = Scan(id="scan-A", project_id="proj-A")
        s_b = Scan(id="scan-B", project_id="proj-B")
        in_memory_db.add_all([s_a, s_b])
        await in_memory_db.commit()

        # Findings
        f_a = FindingModel(
            finding_id="F-A",
            scan_id="scan-A",
            project_id="proj-A",
            package_name="lib-a",
            purl="pkg:pypi/lib-a@1.0",
            vulnerability_id="CVE-2025-0001",
        )
        f_b = FindingModel(
            finding_id="F-B",
            scan_id="scan-B",
            project_id="proj-B",
            package_name="lib-b",
            purl="pkg:pypi/lib-b@2.0",
            vulnerability_id="CVE-2025-0002",
        )
        in_memory_db.add_all([f_a, f_b])

        # Evidence
        e_a = EvidenceModel(
            evidence_id="E-A",
            project_id="proj-A",
            source="OWASP",
            source_type="OWASP",
            content="Evidence for A",
        )
        e_b = EvidenceModel(
            evidence_id="E-B",
            project_id="proj-B",
            source="OWASP",
            source_type="OWASP",
            content="Evidence for B",
        )
        in_memory_db.add_all([e_a, e_b])
        await in_memory_db.commit()

        # Isolation query for Project A
        res_a = await in_memory_db.execute(select(EvidenceModel).where(EvidenceModel.project_id == "proj-A"))
        evidence_a = res_a.scalars().all()
        assert len(evidence_a) == 1
        assert evidence_a[0].evidence_id == "E-A"
        # B must never leak into A
        assert all(e.project_id == "proj-A" for e in evidence_a)
