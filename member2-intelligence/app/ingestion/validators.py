"""Ingestion validators — validate OWASP input data quality."""

from __future__ import annotations

from typing import Any

from app.core.logging import get_logger
from app.ingestion.owasp_parser import OWASPParseResult, DataAvailability

logger = get_logger("ingestion.validators")


class IngestionValidationError(Exception):
    """Raised when OWASP data fails validation."""
    def __init__(self, message: str, warnings: list[str] | None = None):
        super().__init__(message)
        self.warnings = warnings or []


class IngestionValidator:
    """Validate parsed OWASP data before normalization."""

    def validate(self, result: OWASPParseResult) -> list[str]:
        """Validate parsed OWASP result. Returns list of warnings.

        Raises IngestionValidationError if data is critically invalid.
        """
        warnings: list[str] = []

        # Must have at least some data
        has_vulns = result.data_availability.get("vulnerabilities") == DataAvailability.AVAILABLE
        has_deps = result.data_availability.get("dependencies") == DataAvailability.AVAILABLE

        if not has_vulns and not has_deps:
            raise IngestionValidationError(
                "OWASP report contains neither vulnerability nor dependency data.",
                warnings=result.parse_warnings,
            )

        # Validate vulnerability entries
        for vuln in result.vulnerabilities:
            if not vuln.vulnerability_id or vuln.vulnerability_id == "UNKNOWN":
                warnings.append(
                    f"Vulnerability entry missing ID: package={vuln.package_name}"
                )
            if not vuln.package_name and not vuln.purl:
                warnings.append(
                    f"Vulnerability {vuln.vulnerability_id} missing both package_name and PURL."
                )

        # Validate dependency entries
        for dep in result.dependencies:
            if not dep.name and not dep.purl:
                warnings.append("Dependency entry missing both name and PURL.")

        if warnings:
            logger.warning(
                "ingestion_validation_warnings",
                warning_count=len(warnings),
            )

        return warnings
