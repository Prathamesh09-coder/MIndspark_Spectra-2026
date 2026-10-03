"""Unit tests for isolated workspace and security."""

import pytest
from pathlib import Path
from app.core.exceptions import WorkspaceSecurityError
from app.workspace.manager import IsolatedWorkspaceManager
from app.workspace.security import validate_safe_path, sanitize_workspace_path


def test_sanitize_workspace_path(temp_project_dir):
    p = sanitize_workspace_path(str(temp_project_dir))
    assert p.exists()
    assert p.is_dir()

    with pytest.raises(WorkspaceSecurityError):
        sanitize_workspace_path("/non/existent/path/xyz_123")


def test_validate_safe_path(temp_project_dir):
    valid_file = temp_project_dir / "package.json"
    res = validate_safe_path(valid_file, temp_project_dir)
    assert res == valid_file.resolve()

    outside_file = Path("/etc/passwd")
    with pytest.raises(WorkspaceSecurityError):
        validate_safe_path(outside_file, temp_project_dir)


def test_isolated_workspace_lifecycle(temp_project_dir):
    mgr = IsolatedWorkspaceManager()

    with mgr.create_sandbox(str(temp_project_dir)) as ws:
        assert ws.temp_path.exists()
        assert (ws.temp_path / "package.json").exists()
        assert (ws.temp_path / "requirements.txt").exists()

        # Write inside sandbox
        ws.write_file("new_file.txt", "hello sandbox")
        assert (ws.temp_path / "new_file.txt").exists()
        assert ws.read_file("new_file.txt") == "hello sandbox"

        temp_dir_path = ws.temp_path

    # Verify cleanup on exit
    assert not temp_dir_path.exists()
