"""Deterministic Reranker for Vectorless RAG.

ChainGuard Deterministic Retrieval Scoring Formula:
  final_score =
      0.35 * exact_match_score
    + 0.25 * keyword_score
    + 0.15 * metadata_score
    + 0.15 * graph_relevance_score
    + 0.10 * source_confidence_score

All components are strictly normalized between 0.0 and 1.0.
NO vector or embedding similarity is used.
Every returned evidence item preserves full source provenance.
"""

from __future__ import annotations

from typing import Any
from app.core.config import get_settings
from app.schemas.enums import ConfidenceLevel
from app.schemas.evidence import EvidenceBase
from app.schemas.rag import EvidenceSearchResult


class DeterministicReranker:
    """Combines exact matches, keywords, metadata, graph relevance, and source confidence deterministically."""

    def __init__(self):
        self.settings = get_settings()

    def rank_candidates(
        self,
        query: str,
        candidates: list[dict[str, Any]],
        top_k: int = 10,
    ) -> list[EvidenceSearchResult]:
        """Score each candidate deterministically and return sorted results with provenance.

        Each candidate dict contains:
          - "evidence": EvidenceBase
          - "exact_match": float (0.0 to 1.0)
          - "keyword_score": float (0.0 to 1.0)
          - "metadata_match": float (0.0 to 1.0)
          - "graph_relevance": float (0.0 to 1.0)
          - "source_confidence": float (0.0 to 1.0, optional - derived from evidence if missing)
        """
        scored_results: list[EvidenceSearchResult] = []

        w_exact = self.settings.rag_exact_weight
        w_kw = self.settings.rag_keyword_weight
        w_meta = self.settings.rag_metadata_weight
        w_graph = self.settings.rag_graph_weight
        w_conf = self.settings.rag_confidence_weight

        confidence_map = {
            ConfidenceLevel.HIGH: 1.0,
            ConfidenceLevel.MEDIUM: 0.7,
            ConfidenceLevel.LOW: 0.3,
            ConfidenceLevel.UNKNOWN: 0.1,
        }

        for item in candidates:
            ev: EvidenceBase = item["evidence"]
            s_exact = max(0.0, min(1.0, float(item.get("exact_match", 0.0))))
            s_kw = max(0.0, min(1.0, float(item.get("keyword_score", 0.0))))
            s_meta = max(0.0, min(1.0, float(item.get("metadata_match", 0.0))))
            s_graph = max(0.0, min(1.0, float(item.get("graph_relevance", 0.0))))

            if "source_confidence" in item:
                s_conf = max(0.0, min(1.0, float(item["source_confidence"])))
            else:
                s_conf = confidence_map.get(ev.confidence, 0.1)

            final_score = (
                w_exact * s_exact
                + w_kw * s_kw
                + w_meta * s_meta
                + w_graph * s_graph
                + w_conf * s_conf
            )
            final_score = round(min(1.0, max(0.0, final_score)), 3)

            reasons = []
            if s_exact >= 0.7:
                reasons.append("exact identifier match")
            elif s_exact > 0.3:
                reasons.append("partial identifier match")
            if s_kw > 0.4:
                reasons.append("high keyword overlap")
            elif s_kw > 0.1:
                reasons.append("moderate keyword match")
            if s_graph > 0.5:
                reasons.append("connected graph neighborhood")
            if s_conf >= 0.7:
                reasons.append("high authoritative confidence")
            reason_str = ", ".join(reasons) if reasons else "baseline deterministic match"

            scored_results.append(
                EvidenceSearchResult(
                    evidence_id=ev.evidence_id,
                    score=final_score,
                    reason=f"Score {final_score:.2f} due to {reason_str}",
                    source=ev.source,
                    source_type=ev.source_type,
                    content=ev.content,
                    package=ev.package or None,
                    version=ev.version or None,
                    purl=ev.purl or None,
                    vulnerability_id=ev.vulnerability_id or None,
                    finding_id=ev.finding_id or None,
                    scan_id=ev.scan_id or None,
                    project_id=ev.project_id or None,
                    metadata=ev.metadata,
                )
            )

        # Sort descending by score; ties broken deterministically by evidence_id
        scored_results.sort(key=lambda r: (r.score, r.evidence_id), reverse=True)
        return scored_results[:top_k]
