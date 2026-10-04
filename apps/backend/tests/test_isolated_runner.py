import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.services.isolated_runner import (
    DockerIsolatedRunner,
    RunnerConfig,
    UnavailableIsolatedRunner,
)
from app.services.sandbox import SandboxService


def config(**overrides):
    values = {
        "cpu_limit": 1.5,
        "memory_limit_mb": 512,
        "timeout_seconds": 12,
    }
    values.update(overrides)
    return RunnerConfig(**values)


def test_runner_configuration_records_limits_and_security_defaults(monkeypatch):
    monkeypatch.delenv("CHAINGUARD_SANDBOX_NETWORK", raising=False)
    runner_config = config()

    assert runner_config.cpu_limit == 1.5
    assert runner_config.memory_limit_mb == 512
    assert runner_config.timeout_seconds == 12
    assert runner_config.network_mode == "none"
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
        {"network_mode": "host"},
        {"network_mode": "container:other"},
        {"drop_capabilities": ()},
        {"drop_capabilities": ("NET_RAW",)},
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


class FakeContainer:
    def __init__(self, *, exit_code=0, wait_error=None, stdout=b"out\n", stderr=b"err\n"):
        self.exit_code = exit_code
        self.wait_error = wait_error
        self.output = (stdout, stderr)
        self.wait = Mock(side_effect=self._wait)
        self.logs = Mock(return_value=self.output)
        self.start = Mock()
        self.kill = Mock()
        self.remove = Mock()

    def _wait(self, timeout):
        if self.wait_error is not None:
            raise self.wait_error
        return {"StatusCode": self.exit_code}


class FakeDockerClient:
    def __init__(self, container=None, ping_result=True, ping_error=None):
        self.ping = Mock(side_effect=ping_error) if ping_error else Mock(return_value=ping_result)
        self.containers = Mock()
        self.containers.create.return_value = container or FakeContainer()


def make_docker_runner(request, *, client=None, **kwargs):
    sandbox = SandboxService(runner=Mock())
    workspace = sandbox.create_workspace()
    request.addfinalizer(lambda: sandbox.cleanup(workspace) if workspace.exists() else None)
    runner = DockerIsolatedRunner(
        client=client or FakeDockerClient(),
        sandbox=sandbox,
        user="1000:1000",
        image="chainguard-test:py311",
        **kwargs,
    )
    return runner, sandbox, workspace


def test_docker_sdk_client_is_initialized_from_environment(monkeypatch):
    client = FakeDockerClient()
    from_env = Mock(return_value=client)
    monkeypatch.setitem(sys.modules, "docker", SimpleNamespace(from_env=from_env))

    runner = DockerIsolatedRunner(user="1000:1000")

    assert runner.available
    from_env.assert_called_once_with()


def test_docker_daemon_available_is_checked_before_execution(tmp_path, request):
    client = FakeDockerClient()
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "pass"], config())

    assert result.status == "PASS"
    client.ping.assert_called_once_with()
    client.containers.create.assert_called_once()


def test_docker_daemon_unavailable_returns_structured_unavailable_without_host_fallback(
    tmp_path, request, monkeypatch
):
    client = FakeDockerClient(ping_error=RuntimeError("daemon unavailable"))
    runner, _sandbox, workspace = make_docker_runner(request, client=client)
    host_run = Mock(side_effect=AssertionError("host execution forbidden"))
    monkeypatch.setattr(subprocess, "run", host_run)

    result = runner.execute(workspace, ["python", "-c", "print('unsafe')"], config())

    assert runner.available is False
    assert result.status == "UNAVAILABLE"
    assert result.exit_code is None
    assert "Docker daemon is unavailable" in result.stderr
    client.containers.create.assert_not_called()
    host_run.assert_not_called()


def test_docker_execution_applies_isolation_limits_and_workspace_only_mount(tmp_path, request, monkeypatch):
    container = FakeContainer()
    client = FakeDockerClient(container)
    runner, _sandbox, workspace = make_docker_runner(request, client=client)
    monkeypatch.setenv("CHAIN_GUARD_TEST_HOST_SECRET", "not-forwarded")
    result = runner.execute(
        workspace,
        ["python", "-c", "print('out')"],
        config(cpu_limit=1, memory_limit_mb=512, timeout_seconds=9, network_mode="none"),
        env={"EXPLICIT_VALUE": "yes"},
    )

    options = client.containers.create.call_args.kwargs
    assert options["volumes"] == {
        str(workspace): {"bind": "/workspace", "mode": "rw"}
    }
    assert len(options["volumes"]) == 1
    assert options["working_dir"] == "/workspace"
    assert options["network_mode"] == "none"
    assert options["cap_drop"] == ["ALL"]
    assert options["security_opt"] == ["no-new-privileges:true"]
    assert options["user"] == "1000:1000"
    assert options["mem_limit"] == "512m"
    assert options["nano_cpus"] == 1_000_000_000
    assert options["pids_limit"] == 100
    assert options["privileged"] is False
    assert options["read_only"] is True
    assert options["environment"] == {
        "HOME": "/tmp",
        "TMPDIR": "/tmp",
        "EXPLICIT_VALUE": "yes",
    }
    assert "CHAIN_GUARD_TEST_HOST_SECRET" not in options["environment"]
    assert "docker.sock" not in str(options["volumes"])
    assert result.stdout == "out\n"
    assert result.stderr == "err\n"
    assert result.status == "PASS"
    assert result.exit_code == 0
    container.wait.assert_called_once_with(timeout=9)
    container.remove.assert_called_once_with(force=True)


def test_sandbox_network_mode_can_be_configured_from_environment(monkeypatch):
    monkeypatch.setenv("CHAINGUARD_SANDBOX_NETWORK", "bridge")

    assert RunnerConfig().network_mode == "bridge"


def test_configured_bridge_network_is_passed_to_docker(request, monkeypatch):
    monkeypatch.setenv("CHAINGUARD_SANDBOX_NETWORK", "bridge")
    client = FakeDockerClient()
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "pass"], config())

    assert result.status == "PASS"
    options = client.containers.create.call_args.kwargs
    assert options["network_mode"] == "bridge"
    assert options["cap_drop"] == ["ALL"]
    assert options["security_opt"] == ["no-new-privileges:true"]
    assert options["user"] == "1000:1000"
    assert options["mem_limit"] == "512m"
    assert options["nano_cpus"] == 1_500_000_000
    assert options["pids_limit"] == 100
    assert options["privileged"] is False
    assert len(options["volumes"]) == 1
    assert options["volumes"][str(workspace)] == {"bind": "/workspace", "mode": "rw"}
    client.containers.create.return_value.remove.assert_called_once_with(force=True)


def test_string_command_is_split_without_shell_interpolation(request):
    client = FakeDockerClient()
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(
        workspace,
        "python -c 'print(1)' ; touch /tmp/should-not-run",
        config(),
    )

    assert result.status == "PASS"
    assert client.containers.create.call_args.kwargs["command"] == [
        "python",
        "-c",
        "print(1)",
        ";",
        "touch",
        "/tmp/should-not-run",
    ]


def test_workspace_paths_in_arguments_are_mapped_to_container_mount(request):
    client = FakeDockerClient()
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(
        workspace,
        ["scanner", "--project", str(workspace), "--report", str(workspace / "report.json")],
        config(),
    )

    assert result.status == "PASS"
    assert client.containers.create.call_args.kwargs["command"] == [
        "scanner",
        "--project",
        "/workspace",
        "--report",
        "/workspace/report.json",
    ]


def test_docker_nonzero_exit_is_returned_normally_and_container_is_removed(tmp_path, request):
    container = FakeContainer(exit_code=7, stdout=b"partial", stderr=b"failed")
    client = FakeDockerClient(container)
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "raise SystemExit(7)"], config())

    assert result.status == "FAIL"
    assert result.exit_code == 7
    assert result.stdout == "partial"
    assert result.stderr == "failed"
    container.remove.assert_called_once_with(force=True)


def test_docker_timeout_kills_and_removes_container(tmp_path, request):
    container = FakeContainer(wait_error=TimeoutError("execution timed out"))
    client = FakeDockerClient(container)
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "sleep forever"], config(timeout_seconds=2))

    assert result.status == "FAIL"
    assert result.timed_out is True
    assert result.exit_code is None
    container.kill.assert_called_once_with()
    container.remove.assert_called_once_with(force=True)


def test_docker_container_is_removed_if_start_fails(tmp_path, request):
    container = FakeContainer()
    container.start.side_effect = RuntimeError("start failed")
    client = FakeDockerClient(container)
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "pass"], config())

    assert result.status == "FAIL"
    assert "start failed" in result.stderr
    container.remove.assert_called_once_with(force=True)


def test_docker_runner_rejects_unmanaged_workspace_before_mount(tmp_path, request):
    client = FakeDockerClient()
    runner, _sandbox, _workspace = make_docker_runner(request, client=client)
    arbitrary_host_path = tmp_path / "project"
    arbitrary_host_path.mkdir()

    result = runner.execute(arbitrary_host_path, ["python", "-c", "pass"], config())

    assert result.status == "FAIL"
    assert "active ChainGuard temporary workspace" in result.stderr
    client.containers.create.assert_not_called()


def test_docker_runner_rejects_invalid_environment_without_starting_container(tmp_path, request):
    client = FakeDockerClient()
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "pass"], config(), env={"BAD": None})

    assert result.status == "FAIL"
    assert "env must contain" in result.stderr
    client.containers.create.assert_not_called()


def test_docker_image_missing_is_unavailable_without_auto_pull(tmp_path, request):
    class ImageNotFound(Exception):
        pass

    client = FakeDockerClient()
    client.containers.create.side_effect = ImageNotFound("missing image")
    runner, _sandbox, workspace = make_docker_runner(request, client=client)

    result = runner.execute(workspace, ["python", "-c", "pass"], config())

    assert result.status == "UNAVAILABLE"
    assert "Build the documented" in result.stderr
    assert not hasattr(client, "images")


def test_runner_default_timeout_and_image_are_configurable(monkeypatch):
    monkeypatch.setenv("CHAINGUARD_RUNNER_IMAGE", "local/custom-runner:1")
    client = FakeDockerClient()
    runner = DockerIsolatedRunner(client=client, user="1000:1000")

    assert runner.config.timeout_seconds == 120
    assert runner.image == "local/custom-runner:1"


@pytest.mark.parametrize("user", ["0:0", "1000:0", "root:root", "bad"])
def test_docker_runner_rejects_root_or_invalid_users(user):
    with pytest.raises(ValueError):
        DockerIsolatedRunner(client=FakeDockerClient(), user=user)
