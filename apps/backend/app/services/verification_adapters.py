"""Adapter contracts used by the verification workflow."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from app.schemas.fix import Fix
from app.schemas.security_state import SecurityState
from app.schemas.verification import ExecutionResult, OWASPRescanResult


@runtime_checkable
class FixPilotPatchProvider(Protocol):
    def __call__(self, project: Path, fix_id: str) -> bool: ...


@runtime_checkable
class SecurityStateProvider(Protocol):
    def before_state(self, project_id: str) -> SecurityState: ...

    def after_state(self, project_id: str) -> SecurityState: ...


@runtime_checkable
class OwaspResultProvider(Protocol):
    def scan(self, project: Path, sbom: Path | None = None) -> OWASPRescanResult: ...


class ExecutionResultProvider(Protocol):
    def run(self, workspace: Path) -> ExecutionResult: ...


class FixDetailsProvider(Protocol):
    def get(self, fix_id: str) -> Fix: ...


@dataclass(frozen=True)
class VerificationAdapters:
    """Replaceable integrations assembled for one verification run."""

    patch_provider: FixPilotPatchProvider
    security_state_provider: SecurityStateProvider
    owasp_result_provider: OwaspResultProvider
    build_provider: ExecutionResultProvider
    test_provider: ExecutionResultProvider
    fix_details_provider: FixDetailsProvider


class VerificationAdapterFactory(Protocol):
    def for_scenario(self, scenario: str) -> VerificationAdapters: ...
