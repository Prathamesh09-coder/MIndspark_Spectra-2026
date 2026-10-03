"""LLM Provider Base Protocol and Data Structures."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, AsyncGenerator, Protocol


@dataclass
class LLMGenerationResult:
    content: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model_name: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class LLMProvider(Protocol):
    """Protocol for pluggable LLM backends (Mock, OpenAI-compatible, vLLM, Nemotron)."""

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        """Execute non-streaming generation."""
        ...

    async def stream(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> AsyncGenerator[str, None]:
        """Stream response chunks."""
        ...

    async def estimate_cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        """Estimate token cost."""
        ...

    async def health_check(self) -> bool:
        """Check provider connectivity."""
        ...
