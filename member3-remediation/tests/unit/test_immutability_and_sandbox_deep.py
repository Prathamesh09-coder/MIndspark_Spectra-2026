"""Deep validation of Workspace Sandbox Isolation and Original Project Immutability."""

import hashlib
import os
import pytest
from pathlib import Path
from app.core.exceptions import WorkspaceSecurityError
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact
from app.simulation.simulator import RemediationSimulator
from app.workspace.manager import IsolatedWorkspaceManager
from app.workspace.security import validate_safe_path


def _hash_directory_tree(dir_path: Path) -> dict[str, str]:
    """Calculate SHA-256 hash for every file in directory tree."""
    hashes = {}
    for root, _, files in os.walk(dir_path):
        for f in files:
            p = Path(root) / f
            hashes[str(p.relative_to(dir_path))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return hashes


@pytest.mark.asyncio
async def test_original_project_immutability(temp_project_dir):
    """STRICT ASSERTION: Not a single byte of the original project changes during what-if simulation."""
    # 1. Take snapshot of all hashes before simulation
    hashes_before = _hash_directory_tree(temp_project_dir)
    assert len(hashes_before) > 0

    candidate = RemediationCandidate(
        id="cand-sim-immutability",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="requirements.txt",
    )

    # 2. Run simulation
    sim = RemediationSimulator()
    result = await sim.simulate(str(temp_project_dir), [candidate], run_dep_scan=False)
    assert result.status == "SUCCESS"

    # 3. Take snapshot of all hashes after simulation
    hashes_after = _hash_directory_tree(temp_project_dir)

    # 4. Strict equivalence assertion
    assert hashes_before == hashes_after, "Original project files were mutated during simulation!"


def test_path_traversal_and_symlink_attacks(temp_project_dir, monkeypatch):
    """Adversarial testing of sandbox path traversal and symlink escapes."""
    # 1. Direct path traversal escapes
    for attack in ["../../etc/passwd", "../../../etc/shadow", "..%2F..%2Fetc%2Fpasswd", "/etc/passwd"]:
        with pytest.raises(WorkspaceSecurityError):
            validate_safe_path(Path(attack), temp_project_dir)

    # 2. Symlink escape attempt pointing outside sandbox
    external_target = Path("/tmp")
    symlink_path = temp_project_dir / "evil_symlink"
    
    # Mock is_symlink and resolve to simulate a symlink escape without admin privileges
    original_resolve = Path.resolve
    def mock_resolve(self, strict=False):
        if self.name == "evil_symlink":
            return external_target.resolve()
        return original_resolve(self, strict=strict)
        
    def mock_is_symlink(self):
        if self.name == "evil_symlink":
            return True
        # Since pathlib.Path.is_symlink is a method, we can't easily call the original if we overwrite it in a simple way on the object,
        # but for this test, we can just return False for everything else
        return False
        
    monkeypatch.setattr(Path, "resolve", mock_resolve)
    monkeypatch.setattr(Path, "is_symlink", mock_is_symlink)

    with pytest.raises(WorkspaceSecurityError):
        validate_safe_path(symlink_path, temp_project_dir)



def test_unique_sandbox_lifecycle_and_cleanup(temp_project_dir):
    """Verify unique workspace creation and automatic cleanup on completion and on exception."""
    mgr = IsolatedWorkspaceManager()

    # Normal lifecycle
    with mgr.create_sandbox(str(temp_project_dir)) as ws:
        sandbox_path = ws.temp_path
        assert sandbox_path.exists()
        assert (sandbox_path / "package.json").exists()

    assert not sandbox_path.exists(), "Sandbox directory was not cleaned up on exit!"

    # Exception lifecycle
    try:
        with mgr.create_sandbox(str(temp_project_dir)) as ws_err:
            sandbox_err_path = ws_err.temp_path
            assert sandbox_err_path.exists()
            raise RuntimeError("Simulated crash inside simulation")
    except RuntimeError:
        pass

    assert not sandbox_err_path.exists(), "Sandbox directory was not cleaned up on exception!"
