"""Temporary workspaces with command execution delegated to an isolated runner."""

from __future__ import annotations

import os
import shutil
import stat
import tempfile
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Mapping, Sequence

from app.schemas.verification import ExecutionResult

if TYPE_CHECKING:
    from app.services.isolated_runner import IsolatedRunner


class SandboxService:
    """Manage temporary workspaces and delegate commands without host fallback."""

    _workspaces: set[Path] = set()
    _lock = threading.Lock()

    def __init__(self, runner: IsolatedRunner | None = None) -> None:
        if runner is None:
            from app.services.isolated_runner import DockerIsolatedRunner

            runner = DockerIsolatedRunner(sandbox=self)
        self.runner = runner

    def create_workspace(self) -> Path:
        workspace = Path(tempfile.mkdtemp(prefix="chainguard-sandbox-")).resolve()
        try:
            if os.name == "posix":
                workspace.chmod(stat.S_IRWXU)
            with type(self)._lock:
                type(self)._workspaces.add(workspace)
            return workspace
        except Exception:
            shutil.rmtree(workspace, ignore_errors=True)
            raise

    def execute(
        self,
        workspace: Path,
        command: str | Sequence[str],
        timeout_seconds: float,
        env: Mapping[str, str] | None = None,
    ) -> ExecutionResult:
        """Execute only through the configured isolated runner."""
        from app.services.isolated_runner import RunnerConfig

        return self.runner.execute(
            workspace,
            command,
            RunnerConfig(cpu_limit=1, memory_limit_mb=512, timeout_seconds=timeout_seconds),
            env=env,
        )

    def cleanup(self, workspace: Path) -> None:
        managed_workspace = workspace.resolve()
        with type(self)._lock:
            if managed_workspace not in type(self)._workspaces:
                raise ValueError("workspace is not managed by this sandbox")
            type(self)._workspaces.remove(managed_workspace)
        shutil.rmtree(managed_workspace)

    @classmethod
    def is_managed_workspace(cls, workspace: Path) -> bool:
        try:
            resolved = workspace.resolve(strict=True)
        except (OSError, RuntimeError):
            return False
        with cls._lock:
            return resolved in cls._workspaces
