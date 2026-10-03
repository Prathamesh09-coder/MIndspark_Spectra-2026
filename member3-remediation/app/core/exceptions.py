"""Domain and runtime exceptions for the Remediation engine."""

from __future__ import annotations


class RemediationError(Exception):
    """Base exception for all remediation errors."""

    def __init__(self, message: str, details: dict | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}


class WorkspaceSecurityError(RemediationError):
    """Raised when an operation violates workspace path or sandbox constraints."""


class ManifestParseError(RemediationError):
    """Raised when a manifest file cannot be parsed or modified."""


class SimulationExecutionError(RemediationError):
    """Raised when an isolated OWASP dep-scan simulation run fails."""


class PatchApplicationError(RemediationError):
    """Raised when FixPilot fails to safely apply a patch."""


class RollbackError(RemediationError):
    """Raised when rollback of an applied patch fails."""


class SolverInfeasibleError(RemediationError):
    """Raised when minimal-fix solver cannot find a feasible resolution."""


class TenantIsolationViolationError(ValueError, RemediationError):
    """Raised when an operation violates tenant, project, or scan boundaries."""
