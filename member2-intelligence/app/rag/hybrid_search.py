"""Backward-compatibility shim for legacy hybrid search imports.

This module exists solely as a compatibility layer for existing callers and tests.
The actual implementation is 100% VectorlessRetriever (Vectorless RAG), with
NO vector databases, NO embeddings, and NO hybrid search.
"""

# Backward-compatible aliases.
# The actual implementation is VectorlessRetriever.
from app.rag.retriever import HybridRetriever, VectorlessRetriever

__all__ = ["HybridRetriever", "VectorlessRetriever"]
