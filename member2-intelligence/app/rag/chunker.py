"""Document chunker for security reports and advisory documents."""

from __future__ import annotations

import re


class SecurityDocumentChunker:
    """Splits large security advisories, OWASP reports, and SBOMs into discrete chunks."""

    def __init__(self, chunk_size: int = 500, overlap: int = 50):
        self.chunk_size = chunk_size
        self.overlap = overlap

    def chunk_text(self, text: str) -> list[str]:
        """Split text into overlapping semantic chunks."""
        text = text.strip()
        if not text:
            return []
        if len(text) <= self.chunk_size:
            return [text]

        # Break into sentences or paragraphs
        paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
        chunks: list[str] = []
        current = ""

        for p in paragraphs:
            if len(current) + len(p) + 1 <= self.chunk_size:
                current = f"{current}\n\n{p}".strip()
            else:
                if current:
                    chunks.append(current)
                if len(p) > self.chunk_size:
                    # Hard slice long paragraphs
                    words = p.split()
                    sub_chunk = ""
                    for w in words:
                        if len(sub_chunk) + len(w) + 1 <= self.chunk_size:
                            sub_chunk = f"{sub_chunk} {w}".strip()
                        else:
                            chunks.append(sub_chunk)
                            sub_chunk = w
                    if sub_chunk:
                        current = sub_chunk
                else:
                    current = p

        if current:
            chunks.append(current)

        return chunks
