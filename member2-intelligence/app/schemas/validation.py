"""Canonical Validation Schemas.

Represents deterministic validation outcomes verifying AI statements against
factual OWASP and graph evidence.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from app.schemas.enums import ValidationStatus


class CheckResult(BaseModel):
    check_name: str
    passed: bool
    status: ValidationStatus = ValidationStatus.PASS
    details: str = ""
    rejection_reason: str | None = None


class ValidationResult(BaseModel):
    validation_id: str
    finding_id: str
    project_id: str
    overall_status: ValidationStatus = Field(default=ValidationStatus.PASS)
    checks: list[CheckResult] = Field(default_factory=list)
    rejected_claims: list[str] = Field(default_factory=list)
    remediation_verified: bool = False
    evidence_coverage: float = Field(default=1.0, ge=0.0, le=1.0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
