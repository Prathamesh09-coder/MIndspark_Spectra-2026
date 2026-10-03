"""LLM Provider Implementations: Mock and OpenAI-Compatible.

Supports:
- Mock provider for reliable offline tests and deterministic pipelines
- OpenAI-compatible provider (OpenAI, vLLM, Ollama, NVIDIA Nemotron)
- SensitiveDataRedactor is automatically applied prior to sending prompts
"""

from __future__ import annotations

import json
import re
from typing import Any, AsyncGenerator
import httpx

from app.core.config import get_settings
from app.core.logging import get_logger
from app.llm.base import LLMGenerationResult, LLMProvider
from app.llm.redactor import SensitiveDataRedactor

logger = get_logger("llm.provider")


class MockLLMProvider:
    """Mock provider for testing — returns deterministic, evidence-grounded JSON."""

    def __init__(self, redactor: SensitiveDataRedactor | None = None):
        self.redactor = redactor or SensitiveDataRedactor()
        self.model_name = "mock-analyst-v1"

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        # Scrub prompt through redactor
        scrubbed = self.redactor.redact(prompt)

        # Parse context from prompt if possible
        cve_match = re.search(r'"vulnerability_id":\s*"([^"]+)"', scrubbed)
        pkg_match = re.search(r'"package_name":\s*"([^"]+)"', scrubbed)
        ver_match = re.search(r'"package_version":\s*"([^"]+)"', scrubbed)
        reach_match = re.search(r'"reachability_status":\s*"([^"]+)"', scrubbed)
        fixed_match = re.findall(r'"fixed_versions":\s*\[\s*"([^"]+)"\s*\]', scrubbed)
        evidence_matches = re.findall(r'"evidence_id":\s*"([^"]+)"', scrubbed)

        cve = cve_match.group(1) if cve_match else "CVE-UNKNOWN"
        pkg = pkg_match.group(1) if pkg_match else "unknown-pkg"
        ver = ver_match.group(1) if ver_match else "0.0.0"
        reach = reach_match.group(1) if reach_match else "UNKNOWN"
        fixed = fixed_match[0] if fixed_match else "UNKNOWN"
        ev_ids = list(dict.fromkeys(evidence_matches))[:3]

        rec = (
            f"Upgrade {pkg} to version {fixed}."
            if fixed != "UNKNOWN"
            else f"Upgrade {pkg} once a patched version is published."
        )

        mock_payload = {
            "summary": f"Identified vulnerability {cve} affecting dependency {pkg}@{ver}.",
            "why_it_matters": (
                f"{pkg} is incorporated into application services. Vulnerability {cve} exposes "
                "the component to potential unauthorized access or state disruption."
            ),
            "impact": "Exploitation could compromise integrity and service availability.",
            "reachability_explanation": (
                f"Analysis shows status {reach} based on static call graph inspection."
            ),
            "attack_path_explanation": (
                f"Request flows from public perimeter through internal controllers into {pkg}."
            ),
            "blast_radius_explanation": (
                "Downstream services and endpoints relying on this package are potentially exposed."
            ),
            "recommended_action": rec,
            "confidence": "HIGH" if ev_ids else "MEDIUM",
            "evidence_ids": ev_ids,
            "unknowns": [
                "Runtime dynamic exploitation has not been demonstrated with telemetry."
            ],
        }

        content_str = json.dumps(mock_payload, indent=2)

        return LLMGenerationResult(
            content=content_str,
            prompt_tokens=len(prompt.split()),
            completion_tokens=len(content_str.split()),
            model_name=self.model_name,
        )

    async def stream(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> AsyncGenerator[str, None]:
        res = await self.generate(prompt, system_prompt, temperature, max_tokens)
        yield res.content

    async def estimate_cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        return 0.0

    async def health_check(self) -> bool:
        return True


class OpenAICompatibleProvider:
    """Universal provider for OpenAI, NVIDIA Nemotron, vLLM, or Ollama endpoints."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model_name: str,
        redactor: SensitiveDataRedactor | None = None,
    ):
        self.base_url = base_url.rstrip("/") if base_url else "https://api.openai.com/v1"
        self.api_key = api_key
        self.model_name = model_name
        self.redactor = redactor or SensitiveDataRedactor()

    async def generate(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> LLMGenerationResult:
        # Scrub prompt before transmitting
        clean_prompt = self.redactor.redact(prompt)

        messages = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": clean_prompt})

        payload = {
            "model": self.model_name,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
        }

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }

        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{self.base_url}/chat/completions",
                json=payload,
                headers=headers,
            )
            resp.raise_for_status()
            data = resp.json()

        choice = data["choices"][0]["message"]
        usage = data.get("usage", {})

        return LLMGenerationResult(
            content=choice.get("content", "{}"),
            prompt_tokens=usage.get("prompt_tokens", 0),
            completion_tokens=usage.get("completion_tokens", 0),
            model_name=self.model_name,
            metadata={"id": data.get("id")},
        )

    async def stream(
        self,
        prompt: str,
        system_prompt: str | None = None,
        temperature: float = 0.1,
        max_tokens: int = 2048,
    ) -> AsyncGenerator[str, None]:
        res = await self.generate(prompt, system_prompt, temperature, max_tokens)
        yield res.content

    async def estimate_cost(self, prompt_tokens: int, completion_tokens: int) -> float:
        # Generic heuristic: $0.002 per 1k tokens
        return ((prompt_tokens + completion_tokens) / 1000.0) * 0.002

    async def health_check(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(
                    f"{self.base_url}/models",
                    headers={"Authorization": f"Bearer {self.api_key}"},
                )
                return resp.status_code == 200
        except Exception:
            return False


def get_llm_provider() -> LLMProvider:
    """Factory creating configured LLM provider singleton."""
    settings = get_settings()
    provider_type = settings.llm_provider.lower().strip()

    if provider_type == "mock":
        return MockLLMProvider()

    return OpenAICompatibleProvider(
        base_url=settings.llm_base_url,
        api_key=settings.llm_api_key,
        model_name=settings.llm_model,
    )
