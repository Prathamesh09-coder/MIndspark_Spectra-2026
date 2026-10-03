"""RAG search endpoints.

POST /api/v1/rag/search — Vectorless deterministic exact, keyword, metadata, and graph search.
"""

from __future__ import annotations

from typing import Any
from fastapi import APIRouter

from app.api.service import get_platform_state
from app.rag import VectorlessRetriever
from app.schemas.rag import RAGQuery, RAGSearchResponse

router = APIRouter(prefix="/rag", tags=["rag"])


@router.post("/search", response_model=RAGSearchResponse)
async def vectorless_search_endpoint(query: RAGQuery) -> RAGSearchResponse:
    """Execute vectorless evidence retrieval for user queries with tenant isolation."""
    state = get_platform_state()
    graph = state.get_or_create_graph(query.project_id)
    retriever = VectorlessRetriever(evidence_store=state.evidence_store, graph=graph)
    return retriever.search(query)


# Backward-compatible alias
hybrid_search_endpoint = vectorless_search_endpoint
