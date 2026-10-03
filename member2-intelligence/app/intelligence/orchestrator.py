"""FindingAnalysisOrchestrator — Central end-to-end intelligence coordination service.

Flow:
  Finding
  ↓
  Dependency Context
  ↓
  Graph Context
  ↓
  Reachability
  ↓
  Attack Paths
  ↓
  Blast Radius
  ↓
  Choke Points
  ↓
  Risk Context
  ↓
  Evidence Retrieval (Vectorless RAG)
  ↓
  JEV (Adaptive Reasoning Evaluation)
  ↓
  LLM Routing (skip LLM if JEV determines unnecessary)
  ↓
  LLM Analyst
  ↓
  Deterministic Validation (Claims, Evidence, CVEs, Reachability, Remediation)
  ↓
  Final Evidence-Backed Explanation
"""

from __future__ import annotations

from typing import Any
import networkx as nx

from app.core.logging import get_logger
from app.evidence.store import EvidenceStore
from app.intelligence.attack_paths import AttackPathEngine
from app.intelligence.blast_radius import BlastRadiusEngine
from app.intelligence.choke_points import ChokePointEngine
from app.intelligence.contextual_risk import ContextualRiskEngine
from app.jev.router import JEVRouter
from app.llm.analyst import AISecurityAnalyst
from app.rag import VectorlessRetriever
from app.schemas.ai_response import AIAnalystResponse
from app.schemas.enums import ConfidenceLevel, ValidationStatus
from app.schemas.finding import FindingBase
from app.schemas.rag import RAGQuery
from app.validation.schema_validator import AIResponseValidator

logger = get_logger("intelligence.orchestrator")


class FindingAnalysisOrchestrator:
    """Coordinates specialized services into a unified, evidence-grounded intelligence response."""

    def __init__(
        self,
        graph: Any,
        evidence_store: EvidenceStore,
        analyst: AISecurityAnalyst | None = None,
        retriever: VectorlessRetriever | None = None,
        router: JEVRouter | None = None,
        validator: AIResponseValidator | None = None,
    ):
        self.graph = graph
        self.evidence_store = evidence_store
        self.attack_path_engine = AttackPathEngine(graph)
        self.blast_radius_engine = BlastRadiusEngine(graph)
        self.choke_point_engine = ChokePointEngine(graph)
        self.contextual_risk_engine = ContextualRiskEngine()
        self.router = router or JEVRouter()
        self.retriever = retriever or VectorlessRetriever(evidence_store=evidence_store, graph=graph)
        self.analyst = analyst or AISecurityAnalyst()
        self.validator = validator or AIResponseValidator(evidence_store=evidence_store)

    async def analyze_finding(
        self,
        finding: FindingBase,
        all_findings: list[FindingBase] | None = None,
    ) -> dict[str, Any]:
        """Execute full end-to-end intelligence pipeline for a finding."""
        logger.info("orchestrator_analysis_started", finding_id=finding.finding_id, purl=finding.purl)

        # 1. Attack Paths
        attack_paths = self.attack_path_engine.generate_attack_paths_for_finding(finding)

        # 2. Blast Radius
        blast_radius = self.blast_radius_engine.calculate_blast_radius(
            finding,
            attack_paths_count=len(attack_paths),
        )

        # 3. Choke Points
        choke_points = self.choke_point_engine.identify_project_choke_points(
            project_id=finding.project_id,
            findings=all_findings or [finding],
        )
        target_choke = next((cp for cp in choke_points if cp.purl == finding.purl), None)

        # 3.5 Contextual Risk
        contextual_risk = self.contextual_risk_engine.evaluate_risk(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            choke_point=target_choke,
        )

        # 4. Evidence Retrieval via Vectorless RAG
        rag_query = RAGQuery(
            query=f"{finding.vulnerability_id} {finding.package_name} {finding.package_version} vulnerability remediation",
            project_id=finding.project_id,
            scan_id=finding.scan_id,
            finding_id=finding.finding_id,
            top_k=8,
        )
        search_resp = self.retriever.search(rag_query)
        retrieved_evidence = search_resp.results

        # 5. JEV Routing
        jev_decision = self.router.route_finding(
            finding=finding,
            attack_paths=attack_paths,
            blast_radius=blast_radius,
            graph_complexity_factor=0.3 if len(self.graph) > 5 else 0.1,
            evidence_uncertainty_factor=0.2 if retrieved_evidence else 0.8,
        )

        # 6. LLM Security Analyst (Invoked only if JEV determines it is justified)
        if jev_decision.requires_llm:
            ai_resp, record = await self.analyst.analyze_finding(
                finding=finding,
                attack_paths=attack_paths,
                blast_radius=blast_radius,
                choke_point=target_choke,
                retrieved_evidence=retrieved_evidence,
                jev_decision=jev_decision,
            )

            # 7. Deterministic Second-Pass Validation
            val_result, validated_ai_resp = self.validator.validate_analysis(
                finding=finding,
                response=ai_resp,
                record=record,
            )
        else:
            # Deterministic explanation when LLM reasoning is not needed
            validated_ai_resp = AIAnalystResponse(
                summary=f"Deterministic scan summary for {finding.vulnerability_id} in {finding.package_name}.",
                why_it_matters=f"Vulnerability has severity {finding.severity.value}.",
                impact="Assessed structurally via deterministic graph analysis.",
                reachability_explanation=f"Reachability is deterministically {finding.reachability_status.value}.",
                attack_path_explanation=(
                    f"{len(attack_paths)} structural attack path(s) identified."
                    if attack_paths else "No structural attack paths from perimeter found."
                ),
                blast_radius_explanation=f"Blast radius score is {blast_radius.score:.2f}.",
                recommended_action=finding.recommendation or "Upgrade package if a fixed release is available.",
                confidence=ConfidenceLevel.HIGH if finding.reachability_confidence > 0.8 else ConfidenceLevel.MEDIUM,
                evidence_ids=finding.evidence_ids or [e.evidence_id for e in retrieved_evidence[:2]],
                unknowns=["LLM analysis skipped (JEV determined deterministic metrics were sufficient)."],
            )
            from app.schemas.validation import ValidationResult
            val_result = ValidationResult(
                validation_id="VAL-DETERMINISTIC",
                finding_id=finding.finding_id,
                project_id=finding.project_id,
                overall_status=ValidationStatus.PASS,
                checks=[],
            )

        # 8. Assemble Phase 28 final response shape
        return {
            "finding": {
                "vulnerability_id": finding.vulnerability_id,
                "package": finding.package_name,
                "version": finding.package_version,
                "severity": finding.severity.value,
                "purl": finding.purl,
            },
            "reachability": {
                "status": finding.reachability_status.value,
                "confidence": finding.reachability_confidence,
            },
            "contextual_risk": contextual_risk.model_dump(),
            "attack_paths": [
                {
                    "path_id": ap.path_id,
                    "path": ap.nodes,
                    "confidence": ap.confidence,
                }
                for ap in attack_paths
            ],
            "blast_radius": {
                "packages": blast_radius.affected_package_count,
                "services": blast_radius.affected_service_count,
                "endpoints": blast_radius.affected_endpoint_count,
                "attack_paths": blast_radius.affected_attack_path_count,
                "score": blast_radius.score,
            },
            "choke_point": {
                "is_choke_point": target_choke.is_choke_point if target_choke else False,
                "dependent_count": target_choke.dependent_count if target_choke else 0,
                "risk_context": target_choke.risk_context if target_choke else "",
            },
            "jev": {
                "score": jev_decision.jev_score,
                "tier": jev_decision.tier.value,
                "requires_llm": jev_decision.requires_llm,
                "reasons": jev_decision.reasons,
            },
            "ai_analysis": validated_ai_resp.model_dump(),
            "validation": {
                "status": val_result.overall_status.value,
                "rejected_claims": val_result.rejected_claims,
            },
        }
