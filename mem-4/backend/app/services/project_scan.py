"""Project scan adapter boundary and configured command implementation."""

from __future__ import annotations

import json
import os
import shlex
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from app.schemas.scan import ScanResult
from app.services.owasp import OwaspService
from app.services.owasp_normalizer import OwaspNormalizer
from app.services.sandbox import SandboxService


class AnalyzerUnavailable(RuntimeError):
    pass


class ProjectSecurityAnalyzer(Protocol):
    def scan(self, project: Path, project_id: str, scan_id: str): ...


class CommandProjectSecurityAnalyzer:
    """Run a configured analyzer command in the isolated project workspace.

    The command must print JSON accepted by OwaspNormalizer to stdout. This
    adapter deliberately returns unavailable when no real analyzer is set.
    """

    def __init__(self, sandbox: SandboxService | None = None, command: str | None = None):
        self.sandbox = sandbox or SandboxService()
        configured = command if command is not None else os.getenv("CHAINGUARD_SCAN_COMMAND")
        self.command = shlex.split(configured, posix=os.name != "nt") if configured else None
        self.owasp = OwaspService(self.sandbox)

    def scan(self, project: Path, project_id: str, scan_id: str):
        if not project.is_dir():
            raise ValueError("Project path must be an existing directory")
        if not self.command and self.owasp.command is None:
            raise AnalyzerUnavailable(
                "No project analyzer is configured. Set CHAINGUARD_SCAN_COMMAND or OWASP_DEPSCAN_COMMAND."
            )

        workspace = self.sandbox.create_workspace()
        try:
            shutil.copytree(project, workspace, dirs_exist_ok=True, symlinks=True)
            if self.command:
                command = [
                    part.format(project=str(workspace), project_id=project_id, scan_id=scan_id)
                    for part in self.command
                ]
                execution = self.sandbox.execute(workspace, command, timeout_seconds=300)
                if execution.status != "PASS":
                    raise AnalyzerUnavailable(
                        execution.stderr or execution.logs or f"Analyzer execution status: {execution.status}"
                    )
                try:
                    raw = json.loads(execution.stdout or "")
                except json.JSONDecodeError as exc:
                    raise AnalyzerUnavailable("Analyzer output must be a JSON security report.") from exc
            else:
                result = self.owasp.scan(workspace)
                if result.status != "PASS" or result.raw_result is None:
                    raise AnalyzerUnavailable(str((result.raw_result or {}).get("error", "OWASP analyzer failed.")))
                raw = result.raw_result
            return OwaspNormalizer.normalize(
                raw,
                project_id=project_id,
                scan_id=scan_id,
                timestamp=datetime.now(timezone.utc),
            )
        finally:
            self.sandbox.cleanup(workspace)


class ProjectScanService:
    def __init__(self, analyzer: ProjectSecurityAnalyzer):
        self.analyzer = analyzer

    def scan(self, project: Path, project_id: str | None = None) -> ScanResult:
        project = project.resolve()
        if not project.is_dir():
            raise ValueError("Project path must be an existing directory")
        timestamp = datetime.now(timezone.utc)
        scan_id = str(uuid4())
        resolved_project_id = project_id or project.name
        try:
            state = self.analyzer.scan(project, resolved_project_id, scan_id)
        except Exception as exc:
            return ScanResult(
                scan_id=scan_id,
                project_id=resolved_project_id,
                project_path=str(project),
                timestamp=timestamp,
                status="ERROR",
                error=str(exc) if isinstance(exc, AnalyzerUnavailable) else f"Analyzer failed: {exc}",
            )
        return ScanResult(
            scan_id=scan_id,
            project_id=resolved_project_id,
            project_path=str(project),
            timestamp=timestamp,
            status="PARTIAL" if state.status == "PARTIAL" else "COMPLETE",
            security_state=state,
        )
