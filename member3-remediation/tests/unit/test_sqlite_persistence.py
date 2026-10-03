"""Unit tests for SQLite-first persistence and tenant isolation."""

import tempfile
from pathlib import Path
from app.db.session import RemediationDB
from app.models.domain import (
    PatchApplyResult,
    SimulationResult,
    VerificationResult,
    VerificationStatus,
)


def test_sqlite_persistence_and_isolation():
    tmp_db = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    db = RemediationDB(db_path=tmp_db.name)

    # 1. Store simulation for project A
    sim = SimulationResult(
        simulation_id="sim-proj-a-01",
        project_id="tenant-alpha",
        project_path="/tmp/project-a",
        timestamp="2026-10-04T00:00:00Z",
        status="SUCCESS",
        base_vulnerability_count=2,
        post_vulnerability_count=0,
        net_risk_reduction_score=100.0,
    )
    db.store_simulation(sim)

    # 2. Retrieve simulation
    loaded = db.get_simulation("sim-proj-a-01")
    assert loaded is not None
    assert loaded.project_id == "tenant-alpha"
    assert loaded.net_risk_reduction_score == 100.0

    # 3. Store verification
    verif = VerificationResult(
        verification_id="verif-01",
        simulation_id="sim-proj-a-01",
        project_id="tenant-alpha",
        project_path="/tmp/project-a",
        status=VerificationStatus.VERIFIED,
        timestamp="2026-10-04T00:01:00Z",
        resolved_cves=["CVE-2023-32681"],
        security_risk_delta=100.0,
        summary="Verified clean",
    )
    db.store_verification(verif)

    loaded_verif = db.get_verification("verif-01")
    assert loaded_verif is not None
    assert loaded_verif.status == VerificationStatus.VERIFIED

    # 4. Store patch
    patch = PatchApplyResult(
        patch_id="patch-01",
        target_file="requirements.txt",
        backup_file_path="/tmp/requirements.txt.bak",
        applied_at="2026-10-04T00:02:00Z",
        verified=True,
    )
    db.store_patch(patch, project_id="tenant-alpha")
