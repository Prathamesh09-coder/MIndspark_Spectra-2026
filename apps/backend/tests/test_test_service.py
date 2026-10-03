import shutil
from pathlib import Path
from unittest.mock import Mock

from app.schemas.verification import ExecutionResult
from app.services.sandbox import SandboxService
from app.services.test import TestService


FIXTURE_PROJECT = Path(__file__).parent / "fixtures" / "python_build_project"


def test_test_command_success_returns_execution_details(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(FIXTURE_PROJECT, project)
    sandbox = Mock(spec=SandboxService)
    sandbox.execute.return_value = ExecutionResult(
        status="PASS",
        command="python -m pytest",
        exit_code=0,
        duration_ms=24,
        stdout="2 passed\n",
        stderr="",
    )
    service = TestService(sandbox, timeout_seconds=30)

    result = service.run(project)

    assert result.status == "PASS"
    assert result.exit_code == 0
    assert result.duration_ms == 24
    assert result.logs == "2 passed\n"
    sandbox.execute.assert_called_once_with(
        project, ["python", "-m", "pytest"], 30
    )


def test_test_command_failure_returns_execution_details(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(FIXTURE_PROJECT, project)
    sandbox = Mock(spec=SandboxService)
    sandbox.execute.return_value = ExecutionResult(
        status="FAIL",
        command="python -m pytest",
        exit_code=1,
        duration_ms=19,
        stdout="1 failed\n",
        stderr="assertion failed\n",
    )
    service = TestService(sandbox, timeout_seconds=30)

    result = service.run(project)

    assert result.status == "FAIL"
    assert result.exit_code == 1
    assert result.duration_ms == 19
    assert result.logs == "1 failed\n\nassertion failed\n"
    sandbox.execute.assert_called_once_with(
        project, ["python", "-m", "pytest"], 30
    )
