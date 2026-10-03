"""AIResponseValidator — Central orchestrator for hallucination protection and second-pass verification."""

from __future__ import annotations

import uuid
from typing import Any

from app.core.logging import get_logger
from app.evidence.store import EvidenceStore
from app.schemas.ai_response import AIAnalysisRecord, AIAnalystResponse, AIClaim
from app.schemas.enums import ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.validation import CheckResult, ValidationResult
from app.validation.claim_validator import ClaimValidator
from app.validation.evidence_validator import EvidenceValidator
from app.validation.security_validator import SecurityValidator

logger = get_logger("validation.orchestrator")


class AIResponseValidator:
    """Deterministic validation pipeline for LLM outputs."""

    def __init__(self, evidence_store: EvidenceStore):
        self.evidence_store = evidence_store
        self.claim_validator = ClaimValidator()
        self.evidence_validator = EvidenceValidator(evidence_store)
        self.security_validator = SecurityValidator()

    def validate_analysis(
        self,
        finding: FindingBase,
        response: AIAnalystResponse,
        record: AIAnalysisRecord | None = None,
        valid_cves: set[str] | None = None,
    ) -> tuple[ValidationResult, AIAnalystResponse]:
        """Execute comprehensive deterministic validation and second-pass claim filter."""
        validation_id = f"VAL-{uuid.uuid4().hex[:12]}"
        project_id = finding.project_id
        valid_cves = valid_cves or {finding.vulnerability_id.upper()}

        checks: list[CheckResult] = []
        rejected_claims: list[str] = []

        # 1. Structural security alignment
        sec_checks = self.security_validator.validate_finding_alignment(finding, response.summary)
        checks.extend(sec_checks)

        # 2. Evidence citation existence within authorized context
        ev_check = self.evidence_validator.validate_cited_evidence_ids(
            project_id=project_id,
            cited_ids=response.evidence_ids,
            scan_id=finding.scan_id,
            finding_id=finding.finding_id,
        )
        checks.append(ev_check)
        if not ev_check.passed:
            rejected_claims.append(ev_check.rejection_reason or "Invalid or cross-project evidence citation")

        # 3. Claims validation
        claims = record.claims if record else []
        for claim in claims:
            # Check claim finding context
            if claim.finding_id and claim.finding_id != finding.finding_id:
                c_fid = CheckResult(
                    check_name="claim_finding_context",
                    passed=False,
                    status=ValidationStatus.REJECTED_CLAIM,
                    details=f"Claim finding_id '{claim.finding_id}' does not match context finding '{finding.finding_id}'",
                    rejection_reason=f"Claim finding_id '{claim.finding_id}' does not match context finding '{finding.finding_id}'.",
                )
                checks.append(c_fid)
                claim.validation_status = ValidationStatus.REJECTED_CLAIM
                claim.rejection_reason = c_fid.rejection_reason
                rejected_claims.append(c_fid.rejection_reason)

            # Check claim-level cited evidence IDs
            if claim.cited_evidence_ids:
                c_ev = self.evidence_validator.validate_cited_evidence_ids(
                    project_id=project_id,
                    cited_ids=claim.cited_evidence_ids,
                    scan_id=finding.scan_id,
                    finding_id=finding.finding_id,
                )
                checks.append(c_ev)
                if not c_ev.passed:
                    claim.validation_status = ValidationStatus.REJECTED_CLAIM
                    claim.rejection_reason = c_ev.rejection_reason
                    rejected_claims.append(c_ev.rejection_reason or "Cross-project evidence cited in claim")

            # Check CVE grounding
            c_cve = self.claim_validator.validate_cve_claim(claim, valid_cves)
            checks.append(c_cve)
            if not c_cve.passed:
                claim.validation_status = ValidationStatus.REJECTED_CLAIM
                claim.rejection_reason = c_cve.rejection_reason
                rejected_claims.append(c_cve.rejection_reason or "Invented CVE")

            # Check runtime exploitation bounds
            c_exp = self.claim_validator.validate_exploitation_claim(claim)
            checks.append(c_exp)
            if not c_exp.passed:
                claim.validation_status = ValidationStatus.REJECTED_CLAIM
                claim.rejection_reason = c_exp.rejection_reason
                rejected_claims.append(c_exp.rejection_reason or "Unsubstantiated runtime exploit claim")

            # Check reachability fidelity
            c_rch = self.claim_validator.validate_reachability_claim(claim, finding.reachability_status)
            checks.append(c_rch)
            if not c_rch.passed:
                claim.validation_status = ValidationStatus.REJECTED_CLAIM
                claim.rejection_reason = c_rch.rejection_reason
                rejected_claims.append(c_rch.rejection_reason or "Violated reachability fidelity")

            # Check remediation version grounding
            c_rem = self.claim_validator.validate_remediation_claim(claim, finding.fixed_versions)
            checks.append(c_rem)
            if not c_rem.passed:
                claim.validation_status = ValidationStatus.REJECTED_CLAIM
                claim.rejection_reason = c_rem.rejection_reason
                rejected_claims.append(c_rem.rejection_reason or "Invented remediation version")

        # Second-Pass Sanitation: If claims are rejected, scrub / sanitize response
        sanitized_response = response.model_copy()
        if not ev_check.passed:
            # Strip invalid/cross-project evidence IDs from sanitized response
            valid_eids = [
                eid for eid in response.evidence_ids
                if self.evidence_store.get_by_id_in_memory(project_id, eid, scan_id=finding.scan_id) is not None
            ]
            sanitized_response.evidence_ids = valid_eids

        if rejected_claims:
            overall_status = ValidationStatus.REJECTED_CLAIM
            for rej in rejected_claims:
                if "exploitation" in rej.lower():
                    sanitized_response.impact = (
                        "Static analysis indicates call path reachability. "
                        "Runtime exploitation has NOT been confirmed."
                    )
                if "remediation" in rej.lower():
                    sanitized_response.recommended_action = (
                        finding.recommendation or "Review upstream vendor advisories for an approved patch."
                    )
                if "reachability" in rej.lower():
                    sanitized_response.reachability_explanation = (
                        f"Reachability status is deterministically {finding.reachability_status.value}."
                    )
            sanitized_response.unknowns.extend(rejected_claims)
        else:
            overall_status = ValidationStatus.PASS

        val_result = ValidationResult(
            validation_id=validation_id,
            finding_id=finding.finding_id,
            project_id=project_id,
            overall_status=overall_status,
            checks=checks,
            rejected_claims=rejected_claims,
            remediation_verified=bool(finding.fixed_versions and not any("remediation" in r.lower() for r in rejected_claims)),
            evidence_coverage=1.0 if not any("evidence" in r.lower() for r in rejected_claims) else 0.5,
        )

        logger.info(
            "validation_completed",
            finding_id=finding.finding_id,
            overall_status=overall_status.value,
            rejected_count=len(rejected_claims),
        )

        return val_result, sanitized_response
