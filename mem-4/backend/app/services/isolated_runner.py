"""Isolation runner boundary; no host-process fallback is provided."""

from __future__ import annotations

import math
import os
import shlex
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Mapping, Protocol, Sequence

from app.schemas.verification import ExecutionResult
from app.services.sandbox import SandboxService


@dataclass(frozen=True)
class RunnerConfig:
    cpu_limit: float = 1.0
    memory_limit_mb: int = 512
    timeout_seconds: float = 120.0
    network_mode: str = field(
        default_factory=lambda: os.getenv("CHAINGUARD_SANDBOX_NETWORK", "none")
    )
    drop_capabilities: tuple[str, ...] = ("ALL",)
    expose_host_secrets: bool = False
    non_privileged: bool = True

    def __post_init__(self) -> None:
        if not math.isfinite(self.cpu_limit) or self.cpu_limit <= 0:
            raise ValueError("cpu_limit must be finite and positive")
        if self.memory_limit_mb <= 0:
            raise ValueError("memory_limit_mb must be positive")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if self.network_mode not in {"none", "bridge"}:
            raise ValueError("network_mode must be 'none' or 'bridge'")
        if self.drop_capabilities != ("ALL",):
            raise ValueError("drop_capabilities must be exactly ('ALL',)")
        if self.expose_host_secrets:
            raise ValueError("host secrets must not be exposed")
        if not self.non_privileged:
            raise ValueError("runner must use non-privileged execution")


class IsolatedRunner(Protocol):
    """Replaceable interface for isolated command execution backends."""

    @property
    def available(self) -> bool: ...

    def execute(
        self,
        workspace: Path,
        command: str | Sequence[str],
        config: RunnerConfig,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult: ...


class UnavailableIsolatedRunner:
    """Explicit disabled-runner adapter retained for callers that opt out."""

    def __init__(self, config: RunnerConfig, sandbox: SandboxService | None = None):
        self.config = config
        self.sandbox = sandbox or SandboxService(runner=self)

    @property
    def available(self) -> bool:
        return False

    def create_workspace(self) -> Path:
        return self.sandbox.create_workspace()

    def execute(
        self,
        workspace: Path,
        command: str | Sequence[str],
        config: RunnerConfig | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        """Do not run commands until isolation can enforce this configuration."""
        requested_config = config or self.config
        return ExecutionResult(
            status="UNAVAILABLE",
            command=command if isinstance(command, str) else " ".join(command),
            exit_code=None,
            duration_ms=0,
            stderr=(
                "Isolated execution is unavailable; no isolation runtime is configured. "
                f"Requested limits: cpu={requested_config.cpu_limit}, "
                f"memory_mb={requested_config.memory_limit_mb}, "
                f"timeout_seconds={requested_config.timeout_seconds}."
            ),
        )

    def cleanup(self, workspace: Path) -> None:
        self.sandbox.cleanup(workspace)


class DockerIsolatedRunner:
    """Execute verification commands in disposable, constrained containers."""

    DEFAULT_IMAGE = "chainguard-verification:py311"
    CONTAINER_WORKDIR = "/workspace"

    def __init__(
        self,
        config: RunnerConfig | None = None,
        *,
        image: str | None = None,
        user: str | None = None,
        client=None,
        sandbox: SandboxService | None = None,
    ) -> None:
        self.config = config or RunnerConfig()
        self.image = image or os.getenv("CHAINGUARD_RUNNER_IMAGE", self.DEFAULT_IMAGE)
        self.user = _configured_docker_user(user)
        self.sandbox = sandbox
        self._client = client
        self._client_error: Exception | None = None
        if self._client is None:
            try:
                import docker

                self._client = docker.from_env()
            except Exception as exc:
                self._client_error = exc

    @property
    def available(self) -> bool:
        if self._client is None:
            return False
        try:
            return bool(self._client.ping())
        except Exception as exc:
            self._client_error = exc
            return False

    def create_workspace(self) -> Path:
        if self.sandbox is None:
            self.sandbox = SandboxService(runner=self)
        return self.sandbox.create_workspace()

    def cleanup(self, workspace: Path) -> None:
        if self.sandbox is None:
            self.sandbox = SandboxService(runner=self)
        self.sandbox.cleanup(workspace)

    def execute(
        self,
        workspace: Path,
        command: str | Sequence[str],
        config: RunnerConfig | None = None,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        requested_config = config or self.config
        started = time.monotonic()
        try:
            command_args, command_text = _command_args(command)
        except (TypeError, ValueError) as exc:
            return _result("FAIL", str(command), started, stderr=str(exc))
        if not command_args:
            return _result("FAIL", command_text, started, stderr="Command must not be empty.")
        if not _valid_environment(env):
            return _result("FAIL", command_text, started, stderr="env must contain only string keys and values.")

        managed_workspace = _validated_workspace(workspace)
        if managed_workspace is None:
            return _result(
                "FAIL",
                command_text,
                started,
                stderr="Workspace must be an active ChainGuard temporary workspace.",
            )
        if not self.available:
            detail = f" Docker error: {self._client_error}" if self._client_error else ""
            return _result(
                "UNAVAILABLE",
                command_text,
                started,
                stderr=f"Docker daemon is unavailable; command was not executed.{detail}",
            )
        try:
            _prepare_workspace_owner(managed_workspace, self.user)
        except (OSError, ValueError) as exc:
            return _result("FAIL", command_text, started, stderr=f"Workspace is not writable by runner user {self.user}: {exc}")

        container = None
        result: ExecutionResult | None = None
        cleanup_error = None
        container_environment = {"HOME": "/tmp", "TMPDIR": "/tmp"}
        if env:
            container_environment.update(env)
        translated_command = _translate_workspace_arguments(command_args, managed_workspace)
        try:
            container = self._client.containers.create(
                image=self.image,
                command=translated_command,
                name=f"chainguard-verify-{uuid.uuid4().hex}",
                detach=True,
                volumes={
                    str(managed_workspace): {
                        "bind": self.CONTAINER_WORKDIR,
                        "mode": "rw",
                    }
                },
                working_dir=self.CONTAINER_WORKDIR,
                network_mode=requested_config.network_mode,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                user=self.user,
                mem_limit=f"{requested_config.memory_limit_mb}m",
                nano_cpus=int(requested_config.cpu_limit * 1_000_000_000),
                pids_limit=100,
                privileged=False,
                read_only=True,
                tmpfs={"/tmp": "rw,nosuid,nodev,size=64m"},
                environment=container_environment,
                init=True,
            )
            container.start()
            try:
                exit_status = container.wait(timeout=requested_config.timeout_seconds)
                exit_code = exit_status.get("StatusCode")
                stdout, stderr = _container_logs(container)
                result = _result(
                    "PASS" if exit_code == 0 else "FAIL",
                    command_text,
                    started,
                    exit_code=exit_code,
                    stdout=stdout,
                    stderr=stderr,
                )
            except Exception as exc:
                if not _is_timeout(exc):
                    raise
                try:
                    container.kill()
                except Exception:
                    pass
                stdout, stderr = _container_logs(container)
                result = _result(
                    "FAIL",
                    command_text,
                    started,
                    stdout=stdout,
                    stderr=stderr,
                    timed_out=True,
                )
        except Exception as exc:
            status = "UNAVAILABLE" if _is_image_missing(exc) else "FAIL"
            result = _result(status, command_text, started, stderr=_docker_error_message(exc, self.image))
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception as exc:
                    cleanup_error = exc

        if result is None:
            result = _result("FAIL", command_text, started, stderr="Docker runner did not produce a result.")
        if cleanup_error is not None:
            result.status = "FAIL"
            detail = f"Container cleanup failed: {cleanup_error}"
            result.stderr = "\n".join(part for part in (result.stderr, detail) if part)
            result.logs = "\n".join(part for part in (result.stdout, result.stderr) if part)
        return result


def _configured_docker_user(user: str | None) -> str:
    value = user or os.getenv("CHAINGUARD_DOCKER_USER")
    if value is None:
        if os.name == "posix" and hasattr(os, "getuid") and os.getuid() > 0:
            value = f"{os.getuid()}:{os.getgid()}"
        else:
            value = "1000:1000"
    try:
        uid_text, gid_text = value.split(":", 1)
        uid, gid = int(uid_text), int(gid_text)
    except (AttributeError, ValueError) as exc:
        raise ValueError("Docker runner user must be specified as numeric UID:GID") from exc
    if uid <= 0 or gid <= 0:
        raise ValueError("Docker runner UID and GID must be non-root positive IDs")
    return f"{uid}:{gid}"


def _validated_workspace(workspace: Path) -> Path | None:
    try:
        resolved = workspace.resolve(strict=True)
        temp_root = Path(tempfile.gettempdir()).resolve(strict=True)
        if (
            resolved.parent != temp_root
            or not resolved.name.startswith("chainguard-sandbox-")
            or not resolved.is_dir()
            or not SandboxService.is_managed_workspace(resolved)
        ):
            return None
        return resolved
    except (OSError, RuntimeError, TypeError):
        return None


def _prepare_workspace_owner(workspace: Path, user: str) -> None:
    if os.name != "posix":
        return
    uid, gid = (int(value) for value in user.split(":"))
    owner_uid = workspace.stat().st_uid
    if os.geteuid() != 0:
        if owner_uid != uid:
            raise ValueError(f"workspace owner UID {owner_uid} does not match runner UID {uid}")
        return
    for current, directories, files in os.walk(workspace, followlinks=False):
        os.chown(current, uid, gid)
        for child in directories + files:
            child_path = Path(current, child)
            if not child_path.is_symlink():
                os.chown(child_path, uid, gid)


def _command_args(command: str | Sequence[str]) -> tuple[list[str], str]:
    if isinstance(command, str):
        args = shlex.split(command, posix=True)
        text = command
    else:
        args = list(command)
        text = shlex.join(args)
    if not all(isinstance(part, str) and "\x00" not in part for part in args):
        raise ValueError("Command arguments must be strings without NUL bytes")
    return args, text


def _translate_workspace_arguments(command: list[str], workspace: Path) -> list[str]:
    host_path = str(workspace)
    translated = []
    for part in command:
        if part == host_path:
            translated.append(DockerIsolatedRunner.CONTAINER_WORKDIR)
        elif part.startswith(host_path + os.sep):
            relative = Path(part).relative_to(workspace).as_posix()
            translated.append(str(PurePosixPath(DockerIsolatedRunner.CONTAINER_WORKDIR, relative)))
        else:
            translated.append(part)
    return translated


def _valid_environment(env: Mapping[str, str] | None) -> bool:
    return env is None or (
        isinstance(env, Mapping)
        and all(
            isinstance(key, str)
            and isinstance(value, str)
            and "\x00" not in key
            and "\x00" not in value
            and "=" not in key
            for key, value in env.items()
        )
    )


def _container_logs(container) -> tuple[str, str]:
    try:
        stdout, stderr = container.logs(stdout=True, stderr=True, demux=True)
    except Exception:
        return "", ""
    return _decode_output(stdout), _decode_output(stderr)


def _decode_output(output: str | bytes | None) -> str:
    if output is None:
        return ""
    return output.decode(errors="replace") if isinstance(output, bytes) else output


def _is_timeout(exc: Exception) -> bool:
    return isinstance(exc, TimeoutError) or any(
        cls.__name__ in {"ReadTimeout", "Timeout"} for cls in type(exc).__mro__
    )


def _is_image_missing(exc: Exception) -> bool:
    return any(cls.__name__ == "ImageNotFound" for cls in type(exc).__mro__)


def _docker_error_message(exc: Exception, image: str) -> str:
    if _is_image_missing(exc):
        return (
            f"Runner image {image!r} is not available locally. Build the documented "
            "verification runner image before executing commands."
        )
    return f"Docker isolated execution failed: {exc}"


def _result(
    status: str,
    command: str,
    started: float,
    *,
    exit_code: int | None = None,
    stdout: str = "",
    stderr: str = "",
    timed_out: bool = False,
) -> ExecutionResult:
    return ExecutionResult(
        status=status,
        command=command,
        exit_code=exit_code,
        duration_ms=round((time.monotonic() - started) * 1000),
        stdout=stdout,
        stderr=stderr,
        logs="\n".join(part for part in (stdout, stderr) if part),
        timed_out=timed_out,
    )
