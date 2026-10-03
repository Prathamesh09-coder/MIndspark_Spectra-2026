"""AISecurityAnalyst — Coordinates LLM security reasoning with curated evidence context."""

from __future__ import annotations

import json
import uuid
from typing import Any

from app.core.logging import get_logger
from app.llm.base import LLMProvider
from app.llm.prompts import (
    SECURITY_ANALYST_SYSTEM_PROMPT,
    build_analyst_user_prompt,
)
from app.llm.provider import get_llm_provider
from app.schemas.ai_response import AIAnalysisRecord, AIAnalystResponse, AIClaim
from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.choke_point import ChokePointBase
from app.schemas.enums import ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.jev import JEVResult
from app.schemas.rag import EvidenceSearchResult

logger = get_logger("llm.analyst")


class AISecurityAnalyst:
    """Security analysis agent generating structured, evidence-grounded insights."""

    def __init__(self, provider: LLMProvider | None = None):
        self.provider = provider or get_llm_provider()

    async def analyze_finding(
        self,
        finding: FindingBase,
        attack_paths: list[AttackPathBase],
        blast_radius: BlastRadiusBase | None,
        choke_point: ChokePointBase | None,
        retrieved_evidence: list[EvidenceSearchResult],
        jev_decision: JEVResult | None = None,
    ) -> tuple[AIAnalystResponse, AIAnalysisRecord]:
        """Produce structured, evidence-grounded AI analysis of a finding."""
        user_prompt = build_analyst_user_prompt(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            choke_point=choke_point,
            retrieved_evidence=retrieved_evidence,
        )

        max_tokens = 2048
        if jev_decision and jev_decision.context_window_target > 4096:
            max_tokens = 4096

        logger.info(
            "llm_analyst_invoked",
            finding_id=finding.finding_id,
            evidence_count=len(retrieved_evidence),
            attack_path_count=len(attack_paths),
        )

        gen_result = await self.provider.generate(
            prompt=user_prompt,
            system_prompt=SECURITY_ANALYST_SYSTEM_PROMPT,
            temperature=0.1,
            max_tokens=max_tokens,
        )

        # Parse JSON
        raw_json: dict[str, Any] = {}
        try:
            raw_json = json.loads(gen_result.content)
        except Exception as exc:
            logger.error("llm_json_parse_failed", error=str(exc), content=gen_result.content[:200])
            # Graceful fallback to avoid pipeline crashing
            raw_json = {
                "summary": f"Analysis for {finding.vulnerability_id}",
                "why_it_matters": "Identified in scan findings",
                "impact": "Requires investigation",
                "reachability_explanation": f"Status: {finding.reachability_status.value}",
                "attack_path_explanation": "See structural attack paths",
                "blast_radius_explanation": "See blast radius metrics",
                "recommended_action": finding.recommendation or "Review component dependencies",
                "confidence": "UNKNOWN",
                "evidence_ids": [e.evidence_id for e in retrieved_evidence[:2]],
                "unknowns": ["LLM response did not format cleanly"],
            }

        parsed_response = AIAnalystResponse(**raw_json)

        # Extract claims for downstream deterministic validation
        claims = self._extract_claims_from_response(finding.finding_id, parsed_response)

        record = AIAnalysisRecord(
            analysis_id=f"A-{uuid.uuid4().hex[:12]}",
            finding_id=finding.finding_id,
            project_id=finding.project_id,
            model_name=gen_result.model_name,
            prompt_tokens=gen_result.prompt_tokens,
            completion_tokens=gen_result.completion_tokens,
            raw_response=raw_json,
            validated_response=parsed_response,
            claims=claims,
            validation_status=ValidationStatus.PASS,
        )

        return parsed_response, record

    @staticmethod
    def _extract_claims_from_response(finding_id: str, resp: AIAnalystResponse) -> list[AIClaim]:
        """Extract testable factual claims from the AI output."""
        claims: list[AIClaim] = []

        # Claim 1: Reachability
        claims.append(
            AIClaim(
                claim_id=f"CLM-{uuid.uuid4().hex[:8]}",
                finding_id=finding_id,
                claim_type="REACHABILITY",
                statement=resp.reachability_explanation,
                cited_evidence_ids=resp.evidence_ids,
            )
        )
        # Claim 2: Recommendation / Remediation
        claims.append(
            AIClaim(
                claim_id=f"CLM-{uuid.uuid4().hex[:8]}",
                finding_id=finding_id,
                claim_type="REMEDIATION",
                statement=resp.recommended_action,
                cited_evidence_ids=resp.evidence_ids,
            )
        )
        # Claim 3: Impact / Exploitation
        claims.append(
            AIClaim(
                claim_id=f"CLM-{uuid.uuid4().hex[:8]}",
                finding_id=finding_id,
                claim_type="EXPLOITATION",
                statement=resp.impact,
                cited_evidence_ids=resp.evidence_ids,
            )
        )

        return claims
