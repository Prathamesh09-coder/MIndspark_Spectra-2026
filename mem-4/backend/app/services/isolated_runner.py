"""Isolation runner boundary; no host-process fallback is provided."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Sequence

from app.schemas.verification import ExecutionResult
from app.services.sandbox import SandboxService


@dataclass(frozen=True)
class RunnerConfig:
    cpu_limit: float
    memory_limit_mb: int
    timeout_seconds: float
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
        if not self.drop_capabilities:
            raise ValueError("drop_capabilities must not be empty")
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
    ) -> ExecutionResult: ...


class UnavailableIsolatedRunner:
    """Configuration boundary used until an actual isolation runtime exists."""

    def __init__(self, config: RunnerConfig, sandbox: SandboxService | None = None):
        self.config = config
        self.sandbox = sandbox or SandboxService()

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
