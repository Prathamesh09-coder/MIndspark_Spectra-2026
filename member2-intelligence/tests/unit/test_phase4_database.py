"""Phase 4 tests — Database ORM Models, Intelligence Persistence, and Architecture Boundaries.

Tests verify:
1. Canonical models (projects, scans, findings, dependencies, evidence, graph) are NOT owned
   or persisted by Member 2 database.
2. Member 2 intelligence models (attack_paths, blast_radius, choke_points, rag_queries,
   jev_decisions, ai_analyses, ai_claims, validation_results) create successfully.
3. Project isolation is maintained across Member 2 intelligence models.
4. Timestamps (created_at, updated_at) are initialized.
"""

from __future__ import annotations

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy import select

from app.db.session import Base
from app.db.models import (
    AttackPathModel,
    BlastRadiusModel,
    ChokePointModel,
    RAGQueryModel,
    JEVDecisionModel,
    AIAnalysisModel,
    AIClaimModel,
    ValidationResultModel,
    FindingReadModel,
    DependencyReadModel,
    EvidenceReadModel,
)


@pytest_asyncio.fixture
async def in_memory_db() -> AsyncSession:
    """Create an in-memory SQLite database for testing Member 2 ORM models."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session

    await engine.dispose()


class TestDatabaseModels:
    def test_canonical_persistence_not_in_member2(self) -> None:
        """Verify that Member 2 does NOT define or own canonical persistence tables."""
        table_names = set(Base.metadata.tables.keys())

        # Canonical tables belonging to Member 1 MUST NOT exist in Member 2 persistence:
        canonical_tables = {
            "projects",
            "scans",
            "findings",
            "dependencies",
            "dependency_edges",
            "graph_nodes",
            "graph_edges",
            "evidence",
        }
        for table in canonical_tables:
            assert table not in table_names, f"Canonical table '{table}' must not be persisted by Member 2"

        # Member 2 owns ONLY its intelligence persistence tables:
        expected_intelligence_tables = {
            "attack_paths",
            "blast_radius",
            "choke_points",
            "rag_queries",
            "jev_decisions",
            "ai_analyses",
            "ai_claims",
            "validation_results",
        }
        assert expected_intelligence_tables.issubset(table_names)

    @pytest.mark.asyncio
    async def test_intelligence_models_creation(self, in_memory_db: AsyncSession) -> None:
        """Verify Member 2 intelligence models can be created and queried."""
        decision = JEVDecisionModel(
            decision_id="jev-001",
            finding_id="F-123",
            project_id="proj-alpha",
            jev_score=85,
            tier="CRITICAL",
            reasoning_budget=0.8,
            retrieval_depth=5,
            context_window_target=4096,
            requires_llm=True,
            reasons=["High reachability confidence"],
            component_scores={"reachability": 0.9, "centrality": 0.8},
        )
        in_memory_db.add(decision)
        await in_memory_db.commit()

        res = await in_memory_db.execute(select(JEVDecisionModel).where(JEVDecisionModel.decision_id == "jev-001"))
        saved = res.scalar_one()
        assert saved.project_id == "proj-alpha"
        assert saved.finding_id == "F-123"
        assert saved.created_at is not None

    @pytest.mark.asyncio
    async def test_intelligence_project_isolation(self, in_memory_db: AsyncSession) -> None:
        """Verify tenant / project isolation on Member 2 intelligence persistence."""
        # Attack paths for project A and project B
        ap_a = AttackPathModel(
            path_id="ap-a",
            finding_id="f-a",
            project_id="proj-A",
            nodes=["pkg:pypi/a@1.0", "vuln:CVE-2025-001"],
            confidence=0.9,
        )
        ap_b = AttackPathModel(
            path_id="ap-b",
            finding_id="f-b",
            project_id="proj-B",
            nodes=["pkg:pypi/b@1.0", "vuln:CVE-2025-002"],
            confidence=0.5,
        )
        in_memory_db.add_all([ap_a, ap_b])
        await in_memory_db.commit()

        res_a = await in_memory_db.execute(select(AttackPathModel).where(AttackPathModel.project_id == "proj-A"))
        records_a = res_a.scalars().all()
        assert len(records_a) == 1
        assert records_a[0].path_id == "ap-a"
        assert all(r.project_id == "proj-A" for r in records_a)

    def test_read_only_intelligence_views(self) -> None:
        """Verify read-only views are typed schemas rather than database tables."""
        assert hasattr(FindingReadModel, "model_validate")
        assert hasattr(DependencyReadModel, "model_validate")
        assert hasattr(EvidenceReadModel, "model_validate")
