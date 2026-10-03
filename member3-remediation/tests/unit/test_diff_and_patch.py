"""Unit tests for FixPilot diff engine, patcher, and rollback."""

import pytest
from pathlib import Path
from app.fixpilot.diff_engine import DiffEngine
from app.fixpilot.patcher import FixPatcher
from app.fixpilot.rollback import RollbackManager
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact


def test_diff_engine():
    engine = DiffEngine()
    orig = "requests==2.25.0\n"
    patched = "requests>=2.31.0\n"
    preview = engine.generate_preview("requirements.txt", orig, patched, ["cand-1"])
    assert preview.unified_diff != ""
    assert "--- a/requirements.txt" in preview.unified_diff
    assert "+++ b/requirements.txt" in preview.unified_diff


@pytest.mark.asyncio
async def test_patcher_and_rollback(temp_project_dir):
    patcher = FixPatcher()
    rollback = RollbackManager()

    candidate = RemediationCandidate(
        id="cand-req-patch",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="requirements.txt",
    )

    # 1. Preview
    previews = patcher.preview_patch(temp_project_dir, [candidate])
    assert len(previews) == 1

    # 2. Apply
    results = await patcher.apply_patch(temp_project_dir, [candidate], create_backup=True)
    assert len(results) == 1
    req_file = temp_project_dir / "requirements.txt"
    assert "2.31.0" in req_file.read_text(encoding="utf-8")
    assert (temp_project_dir / "requirements.txt.bak").exists()

    # 3. Rollback
    rollback.restore_backup(temp_project_dir / "requirements.txt.bak", req_file)
    assert "requests==2.25.0" in req_file.read_text(encoding="utf-8")
