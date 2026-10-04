import shutil
from pathlib import Path
from unittest.mock import Mock

from app.schemas.verification import ExecutionResult
from app.services.build import BuildService
from app.services.isolated_runner import DockerIsolatedRunner, RunnerConfig


FIXTURE_PROJECT = Path(__file__).parent / "fixtures" / "python_build_project"


def test_build_service_defaults_to_docker_runner_and_120_second_timeout():
    service = BuildService()

    assert isinstance(service.runner, DockerIsolatedRunner)
    assert service.timeout_seconds == 120


def test_unavailable_runner_does_not_report_build_success(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(FIXTURE_PROJECT, project)
    runner = Mock(available=False)
    service = BuildService(runner, timeout_seconds=5)

    result = service.run(project)

    assert result.status == "UNAVAILABLE"
    assert result.exit_code is None
    assert result.duration_ms == 0
    assert "not executed" in result.stderr
    runner.execute.assert_not_called()


def test_runner_unavailable_result_is_propagated(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(FIXTURE_PROJECT, project)
    runner = Mock()
    runner.available = True
    runner.execute.return_value = ExecutionResult(
        status="UNAVAILABLE",
        command="python -c print('fixture build')",
        exit_code=None,
        duration_ms=0,
        stderr="Isolation unavailable",
    )
    service = BuildService(runner, timeout_seconds=5)

    result = service.run(project)

    assert result.status == "UNAVAILABLE"
    assert result.exit_code is None
    assert result.stderr == "Isolation unavailable"
    assert result.logs == "Isolation unavailable"
    runner.execute.assert_called_once()
