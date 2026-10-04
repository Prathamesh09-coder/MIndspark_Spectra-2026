from pathlib import Path

import pytest

from app.services.isolated_runner import RunnerConfig, UnavailableIsolatedRunner


def config(**overrides):
    values = {
        "cpu_limit": 1.5,
        "memory_limit_mb": 512,
        "timeout_seconds": 12,
    }
    values.update(overrides)
    return RunnerConfig(**values)


def test_runner_configuration_records_limits_and_security_defaults():
    runner_config = config()

    assert runner_config.cpu_limit == 1.5
    assert runner_config.memory_limit_mb == 512
    assert runner_config.timeout_seconds == 12
    assert runner_config.drop_capabilities == ("ALL",)
    assert runner_config.non_privileged is True
    assert runner_config.expose_host_secrets is False


@pytest.mark.parametrize(
    "overrides",
    [
        {"cpu_limit": 0},
        {"cpu_limit": float("nan")},
        {"cpu_limit": float("inf")},
        {"memory_limit_mb": 0},
        {"timeout_seconds": 0},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
        {"drop_capabilities": ()},
        {"expose_host_secrets": True},
        {"non_privileged": False},
    ],
)
def test_runner_rejects_unsafe_or_invalid_configuration(overrides):
    with pytest.raises(ValueError):
        config(**overrides)


def test_runner_lifecycle_creates_and_cleans_temporary_workspace(tmp_path):
    runner = UnavailableIsolatedRunner(config())
    workspace = runner.create_workspace()
    (workspace / "fixture.txt").write_text("temporary")

    runner.cleanup(workspace)

    assert not workspace.exists()


def test_runner_reports_unavailable_and_includes_requested_limits(tmp_path):
    runner = UnavailableIsolatedRunner(config())
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    result = runner.execute(workspace, ["safe-command", "--arg"])

    assert runner.available is False
    assert result.status == "UNAVAILABLE"
    assert result.exit_code is None
    assert "cpu=1.5" in result.stderr
    assert "memory_mb=512" in result.stderr
    assert "timeout_seconds=12" in result.stderr
    assert workspace.exists()
