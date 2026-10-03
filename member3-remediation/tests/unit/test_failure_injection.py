"""Deep validation of Failure Injection and Graceful Error Handling."""

import pytest
from pathlib import Path
from unittest.mock import patch, AsyncMock
from app.core.exceptions import PatchApplicationError, WorkspaceSecurityError
from app.fixpilot.patcher import FixPatcher
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact
from app.simulation.runner import SimulationRunner
from app.simulation.simulator import RemediationSimulator


@pytest.mark.asyncio
async def test_scanner_timeout_failure_handling(temp_project_dir):
    """Injected failure: Scanner execution times out. System must fail safely and report status without crashing."""
    runner = SimulationRunner()

    with patch("asyncio.wait_for", side_effect=TimeoutError("Simulated scanner timeout")):
        result = await runner.run_scan_on_directory(temp_project_dir)
        assert result["success"] is False
        assert "timed out" in result.get("error", "").lower()
        assert result["build_status"] == "FAIL"


@pytest.mark.asyncio
async def test_manifest_write_failure_leaves_no_corrupted_state(temp_project_dir):
    """Injected failure: Disk write failure during patch application. System must restore backup cleanly."""
    patcher = FixPatcher()
    req_file = temp_project_dir / "requirements.txt"
    initial_content = req_file.read_text(encoding="utf-8")

    candidate = RemediationCandidate(
        id="cand-fail-inj",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="requirements.txt",
    )

    # Mock write_text to fail after backup
    with patch.object(Path, "write_text", side_effect=IOError("Simulated disk write failure")):
        with pytest.raises(PatchApplicationError):
            await patcher.apply_patch(temp_project_dir, [candidate], create_backup=True)

    # Verify original file content was restored
    assert req_file.read_text(encoding="utf-8") == initial_content
