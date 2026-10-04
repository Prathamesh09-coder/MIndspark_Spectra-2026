"""Adapter for configured OWASP dep-scan report execution and parsing."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from typing import Any, Sequence

from app.schemas.verification import ExecutionResult, OWASPRescanResult
from app.services.sandbox import SandboxService


class OwaspService:
    def __init__(
        self,
        sandbox: SandboxService,
        command: str | Sequence[str] | None = None,
        timeout_seconds: float = 120,
    ):
        self.sandbox = sandbox
        configured_command = command or os.environ.get("OWASP_DEPSCAN_COMMAND")
        self.command = _parse_command(configured_command) if configured_command else None
        self.timeout_seconds = timeout_seconds

    def scan(self, project: Path, sbom: Path | None = None) -> OWASPRescanResult:
        if self.command is None:
            return _error("OWASP dep-scan command is not configured.")

        command = [
            part.format(project=str(project), sbom=str(sbom or ""))
            for part in self.command
        ]
        execution = self.sandbox.execute(project, command, self.timeout_seconds)
        return self.adapt_execution(execution)

    @staticmethod
    def parse_report(raw_report: str | dict[str, Any]) -> OWASPRescanResult:
        try:
            report = json.loads(raw_report) if isinstance(raw_report, str) else raw_report
        except (json.JSONDecodeError, TypeError):
            return _error("OWASP dep-scan returned invalid JSON.")
        if not isinstance(report, dict):
            return _error("OWASP dep-scan report must be a JSON object.")

        vulnerabilities = report.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            return _error("OWASP report vulnerabilities must be a list.", report)

        try:
            return OWASPRescanResult(
                status="PASS",
                scanner=str(report.get("scanner", "owasp-dep-scan")),
                tool_version=report.get("tool_version"),
                vulnerabilities_before=int(report.get("vulnerabilities_before", 0)),
                vulnerabilities_after=int(
                    report.get("vulnerabilities_after", len(vulnerabilities))
                ),
                resolved=_string_list(report.get("resolved", [])),
                new=_string_list(report.get("new", [])),
                raw_result=report,
            )
        except (TypeError, ValueError):
            return _error("OWASP report contains invalid summary fields.", report)

    @classmethod
    def adapt_execution(cls, execution: ExecutionResult) -> OWASPRescanResult:
        if execution.status != "PASS":
            return _error(
                execution.stderr or execution.logs or "OWASP dep-scan execution failed."
            )
        return cls.parse_report(execution.stdout or "")


def _parse_command(command: str | Sequence[str]) -> list[str]:
    parts = shlex.split(command, posix=os.name != "nt") if isinstance(command, str) else list(command)
    if not parts or not all(isinstance(part, str) for part in parts):
        raise ValueError("OWASP dep-scan command must contain command arguments")
    return parts


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError("expected a list of strings")
    return value


def _error(message: str, raw_result: dict[str, Any] | None = None) -> OWASPRescanResult:
    return OWASPRescanResult(
        status="ERROR",
        raw_result=raw_result or {"error": message},
    )
