"""Configured build command execution for Python project workspaces."""

from __future__ import annotations

import os
import shlex
import tomllib
from pathlib import Path
from typing import Sequence

from app.schemas.verification import ExecutionResult
from app.services.isolated_runner import DockerIsolatedRunner, IsolatedRunner, RunnerConfig


class BuildService:
    """Resolve and run a project's configured build command."""

    def __init__(self, runner: IsolatedRunner | None = None, timeout_seconds: float = 120):
        self.runner = runner or DockerIsolatedRunner()
        self.timeout_seconds = timeout_seconds

    def determine_command(self, workspace: Path) -> str | Sequence[str] | None:
        """Resolve the Python build command from env or pyproject.toml."""
        configured = os.environ.get("CHAINGUARD_BUILD_COMMAND")
        if configured:
            return shlex.split(configured, posix=os.name != "nt")

        pyproject = workspace / "pyproject.toml"
        if not pyproject.is_file():
            return None
        try:
            with pyproject.open("rb") as file:
                project_config = tomllib.load(file)
        except (OSError, tomllib.TOMLDecodeError):
            return None

        command = (
            project_config.get("tool", {})
            .get("chainguard", {})
            .get("build-command")
        )
        if isinstance(command, str) and command.strip():
            return shlex.split(command, posix=os.name != "nt")
        if isinstance(command, list) and command and all(
            isinstance(part, str) for part in command
        ):
            return command
        return None

    def run(self, workspace: Path) -> ExecutionResult:
        command = self.determine_command(workspace)
        if command is None:
            return ExecutionResult(
                status="FAIL",
                exit_code=None,
                duration_ms=0,
                logs="No build command configured for this Python project.",
                stderr="No build command configured for this Python project.",
            )

        if not self.runner.available:
            message = "Isolated build execution is unavailable; command was not executed."
            return ExecutionResult(
                status="UNAVAILABLE",
                command=command if isinstance(command, str) else " ".join(command),
                exit_code=None,
                duration_ms=0,
                logs=message,
                stderr=message,
            )

        result = self.runner.execute(
            workspace,
            command,
            RunnerConfig(
                cpu_limit=1,
                memory_limit_mb=512,
                timeout_seconds=self.timeout_seconds,
            ),
        )
        result.logs = "\n".join(part for part in (result.stdout, result.stderr) if part)
        return result
