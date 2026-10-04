"""Configured test command execution for Python project workspaces."""

from __future__ import annotations

import os
import shlex
import tomllib
from pathlib import Path
from typing import Sequence

from app.schemas.verification import ExecutionResult
from app.services.sandbox import SandboxService


class TestService:
    """Resolve and execute a Python project's configured test command."""

    def __init__(self, sandbox: SandboxService, timeout_seconds: float = 120):
        self.sandbox = sandbox
        self.timeout_seconds = timeout_seconds

    def determine_command(self, workspace: Path) -> str | Sequence[str] | None:
        configured = os.environ.get("CHAINGUARD_TEST_COMMAND")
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
            .get("test-command")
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
            message = "No test command configured for this Python project."
            return ExecutionResult(
                status="FAIL",
                exit_code=None,
                duration_ms=0,
                logs=message,
                stderr=message,
            )

        result = self.sandbox.execute(workspace, command, self.timeout_seconds)
        result.logs = "\n".join(part for part in (result.stdout, result.stderr) if part)
        return result
