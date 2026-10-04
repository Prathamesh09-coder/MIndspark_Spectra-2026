"""Temporary workspace and command execution abstraction.

The local backend is intentionally replaceable by an isolated runner later.
It provides lifecycle and result contracts, not an OS-level security boundary.
"""

from __future__ import annotations

import math
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Sequence

from app.schemas.verification import ExecutionResult


class SandboxService:
    """Manage private temporary workspaces for the local execution adapter.

    This adapter is not an OS isolation boundary. The isolated runner remains
    unavailable until a runtime capable of enforcing container controls exists.
    """

    def __init__(self) -> None:
        self._workspaces: set[Path] = set()
        self._lock = threading.Lock()

    def create_workspace(self) -> Path:
        workspace = Path(tempfile.mkdtemp(prefix="chainguard-sandbox-")).resolve()
        try:
            if os.name == "posix":
                workspace.chmod(stat.S_IRWXU)
            with self._lock:
                self._workspaces.add(workspace)
            return workspace
        except Exception:
            shutil.rmtree(workspace, ignore_errors=True)
            raise

    def execute(
        self,
        workspace: Path,
        command: str | Sequence[str],
        timeout_seconds: float,
    ) -> ExecutionResult:
        """Execute a command and return captured output and timing details."""
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        try:
            managed_workspace = workspace.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise ValueError("workspace must be an active sandbox workspace") from exc
        with self._lock:
            is_managed = managed_workspace in self._workspaces
        if not is_managed or not managed_workspace.is_dir():
            raise ValueError("workspace must be an active sandbox workspace")

        started = time.monotonic()
        command_text = command if isinstance(command, str) else subprocess.list2cmdline(command)
        try:
            completed = subprocess.run(
                command,
                cwd=managed_workspace,
                shell=isinstance(command, str),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            return ExecutionResult(
                status="PASS" if completed.returncode == 0 else "FAIL",
                command=command_text,
                exit_code=completed.returncode,
                duration_ms=round((time.monotonic() - started) * 1000),
                stdout=completed.stdout,
                stderr=completed.stderr,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = _decode_output(exc.stdout)
            stderr = _decode_output(exc.stderr)
            return ExecutionResult(
                status="FAIL",
                command=command_text,
                exit_code=None,
                duration_ms=round((time.monotonic() - started) * 1000),
                stdout=stdout,
                stderr=stderr,
                timed_out=True,
            )

    def cleanup(self, workspace: Path) -> None:
        managed_workspace = workspace.resolve()
        with self._lock:
            if managed_workspace not in self._workspaces:
                raise ValueError("workspace is not managed by this sandbox")
            self._workspaces.remove(managed_workspace)
        shutil.rmtree(managed_workspace)


def _decode_output(output: str | bytes | None) -> str:
    if output is None:
        return ""
    return output.decode(errors="replace") if isinstance(output, bytes) else output
