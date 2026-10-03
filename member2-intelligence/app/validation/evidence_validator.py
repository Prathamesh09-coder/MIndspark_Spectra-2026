"""EvidenceValidator — Ensures all evidence IDs cited by the AI actually exist in the Evidence Store."""

from __future__ import annotations

from app.evidence.store import EvidenceStore
from app.schemas.enums import ValidationStatus
from app.schemas.validation import CheckResult


class EvidenceValidator:
    """Validates that cited evidence IDs are authentic and belong to the correct tenant."""

    def __init__(self, evidence_store: EvidenceStore):
        self.evidence_store = evidence_store

    def validate_cited_evidence_ids(
        self,
        project_id: str,
        cited_ids: list[str],
        scan_id: str | None = None,
        finding_id: str | None = None,
    ) -> CheckResult:
        """Verify that every cited evidence ID exists in the tenant's evidence store and belongs to authorized context."""
        if not cited_ids:
            return CheckResult(
                check_name="evidence_citation_existence",
                passed=True,
                details="No evidence IDs cited.",
            )

        missing_or_unauthorized: list[str] = []
        for eid in cited_ids:
            ev = self.evidence_store.get_by_id_in_memory(project_id, eid, scan_id=scan_id)
            if not ev:
                missing_or_unauthorized.append(eid)
                continue
            if ev.project_id != project_id:
                missing_or_unauthorized.append(eid)
                continue
            if finding_id and ev.finding_id and ev.finding_id != finding_id:
                missing_or_unauthorized.append(eid)
                continue
            if scan_id and ev.scan_id and ev.scan_id != scan_id:
                missing_or_unauthorized.append(eid)
                continue

        if missing_or_unauthorized:
            return CheckResult(
                check_name="evidence_citation_existence",
                passed=False,
                status=ValidationStatus.REJECTED_CLAIM,
                details=f"Unrecognized or cross-project evidence IDs: {missing_or_unauthorized}",
                rejection_reason=f"Evidence IDs {missing_or_unauthorized} do not exist in authorized project context.",
            )

        return CheckResult(
            check_name="evidence_citation_existence",
            passed=True,
            details=f"All {len(cited_ids)} cited evidence IDs verified.",
        )
