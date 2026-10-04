import os
import stat
from unittest.mock import Mock

import pytest

from app.schemas.verification import ExecutionResult
from app.services.sandbox import SandboxService


@pytest.fixture
def runner():
    return Mock()


@pytest.fixture
def sandbox(runner):
    return SandboxService(runner=runner)


@pytest.fixture
def workspace(sandbox):
    path = sandbox.create_workspace()
    yield path
    if path.exists():
        sandbox.cleanup(path)


def test_workspace_is_private_to_current_user(sandbox, workspace):
    if os.name == "posix":
        assert stat.S_IMODE(workspace.stat().st_mode) == 0o700
    assert sandbox.is_managed_workspace(workspace)


def test_execution_delegates_to_runner_with_timeout_and_explicit_environment(
    sandbox, runner, workspace
):
    expected = ExecutionResult(
        status="PASS",
        exit_code=0,
        duration_ms=14,
        stdout="out",
        stderr="",
    )
    runner.execute.return_value = expected

    result = sandbox.execute(
        workspace,
        ["python", "-c", "print('out')"],
        timeout_seconds=30,
        env={"FIXTURE_MODE": "1"},
    )

    assert result is expected
    called_workspace, called_command, config = runner.execute.call_args.args
    assert called_workspace == workspace
    assert called_command == ["python", "-c", "print('out')"]
    assert config.timeout_seconds == 30
    assert runner.execute.call_args.kwargs["env"] == {"FIXTURE_MODE": "1"}


def test_execution_rejects_invalid_timeout(sandbox, runner, workspace):
    with pytest.raises(ValueError, match="timeout_seconds must be finite and positive"):
        sandbox.execute(workspace, ["python", "-c", "pass"], timeout_seconds=0)
    runner.execute.assert_not_called()


def test_cleanup_removes_workspace_and_revokes_runner_access(sandbox, workspace):
    (workspace / "marker.txt").write_text("temporary", encoding="utf-8")

    sandbox.cleanup(workspace)

    assert not workspace.exists()
    assert not sandbox.is_managed_workspace(workspace)


def test_cleanup_rejects_unmanaged_workspace(sandbox, tmp_path):
    with pytest.raises(ValueError, match="not managed"):
        sandbox.cleanup(tmp_path)
