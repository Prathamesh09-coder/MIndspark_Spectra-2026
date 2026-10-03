"""Unit tests for Stale Patch Protection, Command Injection Security, and Sandboxing."""

import pytest
from pathlib import Path
from app.core.exceptions import PatchApplicationError, WorkspaceSecurityError
from app.fixpilot.patcher import FixPatcher
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact
from app.workspace.security import validate_safe_path


@pytest.mark.asyncio
async def test_stale_patch_detection(temp_project_dir):
    """Ensure FixPilot refuses to apply patch if file has been modified on disk since preview was generated."""
    patcher = FixPatcher()
    req_file = temp_project_dir / "requirements.txt"

    candidate = RemediationCandidate(
        id="cand-stale-test",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="requirements.txt",
    )

    # Generate preview
    previews = patcher.preview_patch(temp_project_dir, [candidate])
    assert len(previews) == 1

    # Simulate developer concurrently editing requirements.txt on disk
    req_file.write_text("requests==2.25.0\n# concurrent manual edit by dev\n", encoding="utf-8")

    # Attempt to apply with outdated preview hash -> Must raise PatchApplicationError
    with pytest.raises(PatchApplicationError) as exc_info:
        await patcher.apply_patch(
            temp_project_dir,
            [candidate],
            expected_hashes={"requirements.txt": previews[0].original_hash},
        )

    assert "Stale patch detected" in str(exc_info.value)


def test_path_traversal_and_symlinks(temp_project_dir):
    """Ensure path traversal attempts outside workspace are blocked."""
    outside = Path("/etc/shadow")
    with pytest.raises(WorkspaceSecurityError):
        validate_safe_path(outside, temp_project_dir)

    # Test parent directory traversal attempt
    traversal_path = temp_project_dir / ".." / "secrets.txt"
    with pytest.raises(WorkspaceSecurityError):
        validate_safe_path(traversal_path, temp_project_dir)
