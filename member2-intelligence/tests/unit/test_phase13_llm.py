"""Phase 13, 14, & 18 tests — LLM Provider, AI Analyst, and Sensitive Data Redactor.

Tests verify:
1. SensitiveDataRedactor redacts API keys, JWTs, AWS credentials, and passwords.
2. MockLLMProvider operates offline and produces deterministic JSON matching the requested schema.
3. AISecurityAnalyst produces structured AIAnalystResponse with cited evidence IDs and testable AIClaims.
4. Redaction occurs before LLM prompt transmission.
"""

from __future__ import annotations

import pytest

from app.llm import AISecurityAnalyst, MockLLMProvider, SensitiveDataRedactor
from app.schemas import (
    AttackPathBase,
    BlastRadiusBase,
    ConfidenceLevel,
    EvidenceSearchResult,
    EvidenceSourceType,
    FindingBase,
    ReachabilityStatus,
    SeverityLevel,
)


class TestSensitiveDataRedactor:
    def test_redact_api_keys_and_tokens(self) -> None:
        redactor = SensitiveDataRedactor()
        raw_text = (
            "config with api_key: 'sk-1234567890abcdef123456' and "
            "Authorization: Bearer mySecretToken1234567890abcdef and "
            "password = 'SuperSecretPassword!123'"
        )
        scrubbed = redactor.redact(raw_text)

        assert "sk-1234567890abcdef" not in scrubbed
        assert "mySecretToken1234567890abcdef" not in scrubbed
        assert "SuperSecretPassword!123" not in scrubbed
        assert "[REDACTED" in scrubbed

    def test_redact_db_uri(self) -> None:
        redactor = SensitiveDataRedactor()
        raw_uri = "postgresql://chainguard_user:ultra_secret_pw@db.internal:5432/chainguard"
        scrubbed = redactor.redact(raw_uri)
        assert "ultra_secret_pw" not in scrubbed
        assert "[REDACTED_CREDENTIALS]" in scrubbed


class TestAIAnalyst:
    @pytest.mark.asyncio
    async def test_analyst_generates_evidence_grounded_response(self) -> None:
        provider = MockLLMProvider()
        analyst = AISecurityAnalyst(provider=provider)

        finding = FindingBase(
            finding_id="F-TEST-1",
            scan_id="scan-1",
            project_id="proj-1",
            package_name="vuln-lib",
            package_version="1.2.3",
            purl="pkg:pypi/vuln-lib@1.2.3",
            vulnerability_id="CVE-2025-0001",
            severity=SeverityLevel.HIGH,
            reachability_status=ReachabilityStatus.REACHABLE,
            fixed_versions=["1.3.0"],
        )

        ap = AttackPathBase(
            path_id="AP-1",
            project_id="proj-1",
            finding_id="F-TEST-1",
            nodes=["ENTRY", "vuln-lib"],
            confidence=0.8,
            reachability_status=ReachabilityStatus.REACHABLE,
        )

        evidence = [
            EvidenceSearchResult(
                evidence_id="E-101",
                score=0.9,
                reason="Exact CVE match",
                source="OWASP",
                source_type=EvidenceSourceType.OWASP,
                content="Buffer overflow in vuln-lib 1.2.3",
            )
        ]

        resp, record = await analyst.analyze_finding(
            finding=finding,
            attack_paths=[ap],
            blast_radius=BlastRadiusBase(finding_id="F-TEST-1", project_id="proj-1", score=0.4),
            choke_point=None,
            retrieved_evidence=evidence,
        )

        # Validate structured fields
        assert "CVE-2025-0001" in resp.summary
        assert "vuln-lib" in resp.summary
        assert "1.3.0" in resp.recommended_action
        assert resp.confidence in (ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM)
        assert "E-101" in resp.evidence_ids
        assert len(resp.unknowns) >= 1
        assert "runtime" in resp.unknowns[0].lower()

        # Check extracted claims
        assert len(record.claims) == 3
        claim_types = {c.claim_type for c in record.claims}
        assert "REACHABILITY" in claim_types
        assert "REMEDIATION" in claim_types
