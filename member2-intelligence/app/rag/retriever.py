"""VectorlessRetriever — Deterministic multi-stage retrieval for supply-chain security evidence.

Pipeline:
  User Query
  ↓
  Deterministic Query Classification (No LLM / No Embeddings)
  ↓
  Exact Identifier Retrieval (CVE, GHSA, PURL, package, version, finding_id)
  ↓
  SQLite-Compatible Keyword / FTS Retrieval (Tokenized text search over content & metadata)
  ↓
  Metadata Filtering (Strict project isolation, scan_id, finding_id)
  ↓
  Graph Retrieval (Trace upstream callers, entry points, attack paths)
  ↓
  Deterministic Reranking (5-factor formula)
  ↓
  Curated Evidence Selection

NO vector database, NO embedding model, and NO semantic vector similarity is used.
"""

from __future__ import annotations

import re
from typing import Any
import networkx as nx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.evidence.store import EvidenceStore
from app.rag.classifier import DeterministicQueryClassifier, QueryIntent
from app.rag.reranker import DeterministicReranker
from app.schemas.evidence import EvidenceBase
from app.schemas.rag import EvidenceSearchResult, RAGQuery, RAGSearchResponse

logger = get_logger("rag.vectorless_retriever")


class VectorlessRetriever:
    """Orchestrates 100% deterministic, vectorless evidence retrieval for ChainGuard."""

    def __init__(
        self,
        evidence_store: EvidenceStore,
        graph: nx.DiGraph | None = None,
        classifier: DeterministicQueryClassifier | None = None,
        reranker: DeterministicReranker | None = None,
    ):
        self.evidence_store = evidence_store
        self.graph = graph
        self.classifier = classifier or DeterministicQueryClassifier()
        self.reranker = reranker or DeterministicReranker()
        self.settings = get_settings()

    def search(self, query: RAGQuery) -> RAGSearchResponse:
        """Execute multi-stage deterministic retrieval strictly isolated to query.project_id."""
        project_id = query.project_id
        q_text = query.query.strip()

        # Step 0: Tenant Isolation — Fetch candidate evidence for this project ONLY
        all_tenant_evidence = self.evidence_store.list_all_for_project_in_memory(project_id)
        if not all_tenant_evidence:
            return RAGSearchResponse(
                query=query.query,
                project_id=project_id,
                total_results=0,
                results=[],
                retrieval_method="vectorless",
                query_type="GENERAL_SECURITY_QUERY",
                ranking_explanation={"reason": "No evidence found for project"},
            )

        # Step 1: Query Classification & Identifier Extraction
        classified = self.classifier.classify(q_text)
        intent = classified.primary_intent

        target_cves = set(classified.cve_ids)
        target_ghsas = set(classified.ghsa_ids)
        target_purls = set(classified.purls)
        target_finding_ids = set(classified.finding_ids)
        query_tokens = set(classified.tokens)
        # Filter out common query stop words from token matching
        STOP_WORDS = {
            "a", "an", "the", "in", "on", "of", "for", "to", "and", "or", "is", "are",
            "what", "why", "how", "show", "get", "find", "this", "that", "it", "with",
            "package", "vulnerability", "cve", "pkg", "lib",
        }
        content_query_tokens = {t for t in query_tokens if t not in STOP_WORDS and len(t) > 2}

        # Step 2: Extract Graph Neighborhood if graph and finding_id are present
        graph_connected_nodes: set[str] = set()
        if self.graph:
            anchor_nodes = set()
            if query.finding_id:
                anchor_nodes.add(f"FINDING:{query.finding_id}")
            for cve in target_cves:
                anchor_nodes.add(f"VULN:{cve}")
                anchor_nodes.add(cve)
            for purl in target_purls:
                anchor_nodes.add(purl)
            for tok in content_query_tokens:
                for node in self.graph.nodes:
                    if tok in str(node).lower():
                        anchor_nodes.add(node)

            for anchor in anchor_nodes:
                if self.graph.has_node(anchor):
                    graph_connected_nodes.add(anchor)
                    # Add 1-hop predecessors and successors
                    graph_connected_nodes.update(self.graph.predecessors(anchor))
                    graph_connected_nodes.update(self.graph.successors(anchor))

        candidate_pool: list[dict[str, Any]] = []

        # Step 3: Evaluate Candidate Evidence
        for ev in all_tenant_evidence:
            # 3A: Metadata Filtering
            if query.scan_id and ev.scan_id != query.scan_id:
                continue
            if query.metadata_filters:
                match_filters = True
                for k, v in query.metadata_filters.items():
                    val = getattr(ev, k, None)
                    if val is None and isinstance(ev.metadata, dict):
                        val = ev.metadata.get(k)
                    if val != v:
                        match_filters = False
                        break
                if not match_filters:
                    continue

            # 3B: Exact Identifier Retrieval
            exact_match_score = 0.0
            ev_vuln_upper = ev.vulnerability_id.upper() if ev.vulnerability_id else ""
            ev_purl_lower = (ev.purl or ev.package_id or "").lower()
            ev_pkg_lower = (ev.package or ev.package_id or "").lower()

            # Exact CVE or GHSA match
            if ev_vuln_upper and (ev_vuln_upper in target_cves or ev_vuln_upper in target_ghsas):
                exact_match_score = 1.0
            # Exact PURL match
            elif ev_purl_lower and any(p.lower() == ev_purl_lower for p in target_purls):
                exact_match_score = 1.0
            # Exact Finding ID match
            elif ev.finding_id and ev.finding_id in target_finding_ids:
                exact_match_score = 1.0
            # Exact Package name match in query tokens
            elif ev_pkg_lower and ev_pkg_lower in content_query_tokens:
                if ev.version and ev.version in q_text:
                    exact_match_score = 0.9
                else:
                    exact_match_score = 0.7

            # 3C: Keyword / FTS Token Matching
            content_tokens = set(re.findall(r"\w+", ev.content.lower()))
            overlap = content_query_tokens.intersection(content_tokens)
            base_kw_score = len(overlap) / max(1, len(content_query_tokens)) if content_query_tokens else 0.0

            # Intent-directed keyword reinforcement
            intent_boost = 0.0
            if overlap:
                if intent == QueryIntent.REMEDIATION_LOOKUP:
                    if any(w in content_tokens for w in {"fix", "upgrade", "patch", "remediation", "resolve"}):
                        intent_boost = 0.2
                elif intent == QueryIntent.ATTACK_PATH_LOOKUP:
                    if any(w in content_tokens for w in {"flow", "endpoint", "entry", "controller", "call"}):
                        intent_boost = 0.2
                elif intent == QueryIntent.BLAST_RADIUS_LOOKUP:
                    if any(w in content_tokens for w in {"affected", "impact", "dependents", "service"}):
                        intent_boost = 0.2

            keyword_score = min(1.0, base_kw_score + intent_boost) if overlap else 0.0

            # 3D: Metadata Alignment
            metadata_score = 0.0
            if query.finding_id and ev.finding_id == query.finding_id:
                metadata_score = 1.0
            elif ev.source_type.value.lower() in q_text.lower():
                metadata_score = 0.8
            elif exact_match_score > 0.0 or keyword_score > 0.2:
                metadata_score = 0.3

            # 3E: Graph Relevance
            graph_relevance = 0.0
            if graph_connected_nodes:
                ev_graph_ids = {
                    ev.purl,
                    ev.package,
                    ev.package_id,
                    ev.vulnerability_id,
                    f"VULN:{ev.vulnerability_id}",
                    f"FINDING:{ev.finding_id}",
                }
                if ev.graph_references:
                    ev_graph_ids.update(ev.graph_references)
                if any(gid in graph_connected_nodes for gid in ev_graph_ids if gid):
                    graph_relevance = 1.0

            # Qualification check: candidate must have at least one meaningful match signal
            if exact_match_score == 0.0 and keyword_score == 0.0 and graph_relevance == 0.0 and metadata_score == 0.0:
                continue

            candidate_pool.append({
                "evidence": ev,
                "exact_match": exact_match_score,
                "keyword_score": keyword_score,
                "metadata_match": metadata_score,
                "graph_relevance": graph_relevance,
            })

        # Step 4: Deterministic Reranking
        ranked = self.reranker.rank_candidates(
            query=q_text,
            candidates=candidate_pool,
            top_k=query.top_k,
        )

        logger.info(
            "vectorless_retrieval_completed",
            project_id=project_id,
            intent=intent.value,
            query=q_text[:40],
            candidates_considered=len(candidate_pool),
            top_returned=len(ranked),
        )

        ranking_explanation = {
            "retrieval_method": "vectorless",
            "intent": intent.value,
            "weights": {
                "exact_match": self.settings.rag_exact_weight,
                "keyword_fts": self.settings.rag_keyword_weight,
                "metadata": self.settings.rag_metadata_weight,
                "graph_relevance": self.settings.rag_graph_weight,
                "source_confidence": self.settings.rag_confidence_weight,
            },
        }

        return RAGSearchResponse(
            query=query.query,
            project_id=project_id,
            total_results=len(ranked),
            results=ranked,
            retrieval_method="vectorless",
            query_type=intent.value,
            ranking_explanation=ranking_explanation,
        )


# Backward-compatible alias.
# The actual implementation is VectorlessRetriever.
HybridRetriever = VectorlessRetriever
