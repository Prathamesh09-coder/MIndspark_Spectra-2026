"""Prompts and Context Templates for ChainGuard Security Analyst."""

from __future__ import annotations

import json
from typing import Any

from app.schemas.attack_path import AttackPathBase
from app.schemas.blast_radius import BlastRadiusBase
from app.schemas.choke_point import ChokePointBase
from app.schemas.finding import FindingBase
from app.schemas.rag import EvidenceSearchResult

SECURITY_ANALYST_SYSTEM_PROMPT = """You are ChainGuard Security Analyst.

You are an evidence-grounded software supply-chain security assistant.

Rules:
1. Never invent CVEs.
2. Never invent package versions.
3. Never invent reachability.
4. Never invent attack paths.
5. Never claim runtime exploitation from static analysis alone.
6. Every factual claim must reference evidence IDs.
7. If evidence is missing, say UNKNOWN.
8. Never override deterministic OWASP findings.
9. Never invent remediation versions.
10. Use only retrieved evidence for external security claims.

Output MUST be valid JSON strictly adhering to this schema:
{
  "summary": "High-level summary of the vulnerability finding",
  "why_it_matters": "Why this finding matters to the developer",
  "impact": "Potential technical or operational impact",
  "reachability_explanation": "Evidence-backed explanation of reachability",
  "attack_path_explanation": "Explanation of structural path from perimeter",
  "blast_radius_explanation": "Contextual explanation of affected components",
  "recommended_action": "Remediation action grounded in fixed versions",
  "confidence": "HIGH | MEDIUM | LOW | UNKNOWN",
  "evidence_ids": ["E-101", "E-102"],
  "unknowns": ["Explicit list of unverified factors or missing runtime telemetry"]
}
"""


def build_analyst_user_prompt(
    finding: FindingBase,
    attack_paths: list[AttackPathBase],
    blast_radius: BlastRadiusBase | None,
    choke_point: ChokePointBase | None,
    retrieved_evidence: list[EvidenceSearchResult],
) -> str:
    """Build curated, evidence-grounded context payload for the LLM strictly isolated to finding's project."""
    # Enforce strict project and scan isolation on all context components
    safe_evidence = [
        e for e in retrieved_evidence
        if (getattr(e, "project_id", None) is None or getattr(e, "project_id", None) == finding.project_id)
        and (getattr(e, "finding_id", None) is None or getattr(e, "finding_id", None) == finding.finding_id)
        and (not getattr(finding, "scan_id", None) or getattr(e, "scan_id", None) is None or getattr(e, "scan_id", None) == finding.scan_id)
    ]
    safe_paths = [
        ap for ap in attack_paths
        if getattr(ap, "project_id", None) == finding.project_id
    ]
    safe_blast = blast_radius if (blast_radius and getattr(blast_radius, "project_id", None) == finding.project_id) else None
    safe_choke = choke_point if (choke_point and (getattr(choke_point, "project_id", None) is None or getattr(choke_point, "project_id", None) == finding.project_id)) else None

    context: dict[str, Any] = {
        "finding": {
            "finding_id": finding.finding_id,
            "project_id": finding.project_id,
            "scan_id": finding.scan_id,
            "vulnerability_id": finding.vulnerability_id,
            "package_name": finding.package_name,
            "package_version": finding.package_version,
            "purl": finding.purl,
            "severity": finding.severity.value,
            "cvss": finding.cvss,
            "reachability_status": finding.reachability_status.value,
            "reachability_confidence": finding.reachability_confidence,
            "affected_versions": finding.affected_versions,
            "fixed_versions": finding.fixed_versions,
            "description": finding.description,
        },
        "attack_paths": [
            {
                "path_id": ap.path_id,
                "nodes": ap.nodes,
                "confidence": ap.confidence,
                "reachability_status": ap.reachability_status.value,
                "explanation": ap.explanation,
            }
            for ap in safe_paths
        ],
        "blast_radius": {
            "score": safe_blast.score if safe_blast else 0.0,
            "affected_packages": safe_blast.affected_package_count if safe_blast else 0,
            "affected_services": safe_blast.affected_service_count if safe_blast else 0,
            "affected_endpoints": safe_blast.affected_endpoint_count if safe_blast else 0,
        } if safe_blast else {},
        "choke_point": {
            "is_choke_point": safe_choke.is_choke_point if safe_choke else False,
            "dependent_count": safe_choke.dependent_count if safe_choke else 0,
            "risk_context": safe_choke.risk_context if safe_choke else "",
        } if safe_choke else {},
        "retrieved_evidence": [
            {
                "evidence_id": e.evidence_id,
                "source": e.source,
                "source_type": e.source_type.value,
                "content": e.content,
                "score": e.score,
            }
            for e in safe_evidence
        ],
    }

    return (
        "Analyze the following software supply-chain security finding based strictly on the provided context.\n\n"
        f"CONTEXT:\n{json.dumps(context, indent=2)}\n\n"
        "Provide your analysis as valid JSON matching the requested schema."
    )
