import os
import stat
import sys
import time

import pytest

from app.services.sandbox import SandboxService


@pytest.fixture
def sandbox():
    return SandboxService()


@pytest.fixture
def workspace(sandbox):
    path = sandbox.create_workspace()
    yield path
    if path.exists():
        sandbox.cleanup(path)


def test_successful_command_captures_result(sandbox, workspace):
    result = sandbox.execute(
        workspace,
        [sys.executable, "-c", "print('out'); import sys; print('err', file=sys.stderr)"],
        timeout_seconds=5,
    )

    assert result.status == "PASS"
    assert result.exit_code == 0
    assert result.stdout == "out\n"
    assert result.stderr == "err\n"
    assert result.duration_ms is not None


def test_failed_command_captures_exit_code(sandbox, workspace):
    result = sandbox.execute(
        workspace,
        [sys.executable, "-c", "import sys; print('failed', file=sys.stderr); sys.exit(7)"],
        timeout_seconds=5,
    )

    assert result.status == "FAIL"
    assert result.exit_code == 7
    assert result.stderr == "failed\n"


def test_timeout_is_reported(sandbox, workspace):
    started = time.monotonic()
    result = sandbox.execute(
        workspace,
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_seconds=0.1,
    )

    assert result.status == "FAIL"
    assert result.timed_out is True
    assert result.exit_code is None
    assert time.monotonic() - started < 3


def test_cleanup_removes_workspace(sandbox, workspace):
    marker = workspace / "marker.txt"
    marker.write_text("temporary")

    sandbox.cleanup(workspace)

    assert not workspace.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX workspace permissions")
def test_workspace_is_private_to_current_user(sandbox, workspace):
    assert stat.S_IMODE(workspace.stat().st_mode) == 0o700


def test_execution_rejects_unmanaged_workspace(sandbox, tmp_path):
    with pytest.raises(ValueError, match="active sandbox workspace"):
        sandbox.execute(tmp_path, [sys.executable, "-c", "pass"], timeout_seconds=5)


def test_execution_rejects_non_positive_timeout(sandbox, workspace):
    with pytest.raises(ValueError, match="timeout_seconds must be finite and positive"):
        sandbox.execute(workspace, [sys.executable, "-c", "pass"], timeout_seconds=0)


@pytest.mark.parametrize("timeout_seconds", [float("nan"), float("inf")])
def test_execution_rejects_unbounded_timeout(sandbox, workspace, timeout_seconds):
    with pytest.raises(ValueError, match="timeout_seconds must be finite and positive"):
        sandbox.execute(
            workspace,
            [sys.executable, "-c", "pass"],
            timeout_seconds=timeout_seconds,
        )
