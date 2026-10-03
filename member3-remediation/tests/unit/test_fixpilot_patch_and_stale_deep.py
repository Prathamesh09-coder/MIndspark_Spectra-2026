"""Deep validation of FixPilot Diff Generation, Stale Patch Protection, and Byte-for-Byte Rollback."""

import hashlib
import pytest
from pathlib import Path
from app.core.exceptions import PatchApplicationError
from app.fixpilot.diff_engine import DiffEngine
from app.fixpilot.patcher import FixPatcher
from app.fixpilot.rollback import RollbackManager
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact


def test_diff_engine_unified_format_and_hashing():
    engine = DiffEngine()
    orig = "requests==2.25.0\npytest==8.0.0\n"
    patched = "requests>=2.31.0\npytest==8.0.0\n"
    preview = engine.generate_preview("requirements.txt", orig, patched, ["cand-01"])

    assert preview.target_file == "requirements.txt"
    assert "--- a/requirements.txt" in preview.unified_diff
    assert "+++ b/requirements.txt" in preview.unified_diff
    assert "-requests==2.25.0" in preview.unified_diff
    assert "+requests>=2.31.0" in preview.unified_diff
    assert preview.original_hash == hashlib.sha256(orig.encode("utf-8")).hexdigest()


@pytest.mark.asyncio
async def test_stale_patch_protection_and_rollback_byte_for_byte(temp_project_dir):
    patcher = FixPatcher()
    rollback = RollbackManager()
    req_file = temp_project_dir / "requirements.txt"

    # Calculate initial hash
    initial_hash = hashlib.sha256(req_file.read_bytes()).hexdigest()

    candidate = RemediationCandidate(
        id="cand-stale-deep",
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

    # 2. Case A: Stale modification before apply
    # Modify original file on disk
    req_file.write_text("requests==2.25.0\n# concurrent edit\n", encoding="utf-8")
    with pytest.raises(PatchApplicationError) as exc_info:
        await patcher.apply_patch(
            temp_project_dir,
            [candidate],
            expected_hashes={"requirements.txt": previews[0].original_hash},
        )
    assert "Stale patch detected" in str(exc_info.value)

    # 3. Case B: Clean Apply with Backup
    # Restore original text
    req_file.write_text("requests==2.25.0\nurllib3==1.26.4\n# Comment line\npytest>=8.0.0\n", encoding="utf-8")
    clean_previews = patcher.preview_patch(temp_project_dir, [candidate])
    apply_res = await patcher.apply_patch(
        temp_project_dir,
        [candidate],
        create_backup=True,
        expected_hashes={"requirements.txt": clean_previews[0].original_hash},
    )
    assert len(apply_res) == 1
    assert (temp_project_dir / "requirements.txt.bak").exists()

    # 4. Case C: Rollback returns byte-for-byte to initial state
    rollback.restore_backup(temp_project_dir / "requirements.txt.bak", req_file)
    restored_hash = hashlib.sha256(req_file.read_bytes()).hexdigest()
    assert restored_hash == initial_hash, "Rollback failed to restore exact byte-for-byte original content!"
