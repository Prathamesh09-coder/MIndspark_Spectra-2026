"""Member 3 -> Member 4 Verification Adapter alias."""

from chainguard.verification.adapter import (
    Member3VerificationAdapter,
    validate_plan_provenance,
    validate_remediation_provenance,
)

__all__ = [
    "Member3VerificationAdapter",
    "validate_plan_provenance",
    "validate_remediation_provenance",
]
