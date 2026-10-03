"""ChainGuard application configuration.

All important parameters are configurable via environment variables.
No secrets are hard-coded. Uses Pydantic Settings for validation.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Central application settings — loaded from environment / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ── Application ──────────────────────────────────────────────────────
    app_name: str = "ChainGuard"
    app_version: str = "0.1.0"
    app_env: Literal["development", "staging", "production"] = "development"
    debug: bool = False
    log_level: str = "INFO"
    secret_key: str = Field(default="change-this-to-a-random-secret-key")

    # ── Database ─────────────────────────────────────────────────────────
    database_url: str = "sqlite+aiosqlite:///chainguard.db"
    database_sync_url: str = "sqlite:///chainguard.db"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    db_echo: bool = False

    # ── Redis (optional) ─────────────────────────────────────────────────
    redis_url: str = "redis://localhost:6379/0"
    redis_enabled: bool = False

    # ── LLM Provider ─────────────────────────────────────────────────────
    llm_provider: str = "mock"
    llm_base_url: str = ""
    llm_api_key: str = ""
    llm_model: str = ""
    llm_max_tokens: int = 4096
    llm_temperature: float = 0.1

    # ── RAG (Vectorless) ──────────────────────────────────────────────────
    rag_top_k: int = 10
    rag_exact_weight: float = 0.35
    rag_keyword_weight: float = 0.25
    rag_metadata_weight: float = 0.15
    rag_graph_weight: float = 0.15
    rag_confidence_weight: float = 0.10

    # ── JEV ──────────────────────────────────────────────────────────────
    jev_low_threshold: int = 25
    jev_medium_threshold: int = 60
    jev_high_threshold: int = 80
    jev_severity_weight: float = 0.20
    jev_graph_complexity_weight: float = 0.15
    jev_reachability_uncertainty_weight: float = 0.20
    jev_attack_path_complexity_weight: float = 0.15
    jev_blast_radius_weight: float = 0.10
    jev_remediation_complexity_weight: float = 0.10
    jev_evidence_uncertainty_weight: float = 0.10

    # ── Blast Radius ─────────────────────────────────────────────────────
    blast_radius_dependents_weight: float = 0.20
    blast_radius_services_weight: float = 0.20
    blast_radius_endpoints_weight: float = 0.20
    blast_radius_attack_paths_weight: float = 0.20
    blast_radius_centrality_weight: float = 0.20

    # ── Attack Path ──────────────────────────────────────────────────────
    attack_path_max_depth: int = 10
    attack_path_severity_weight: float = 0.40
    attack_path_reachability_weight: float = 0.35
    attack_path_depth_weight: float = 0.25

    # ── Choke Points ─────────────────────────────────────────────────────
    choke_point_dependent_threshold: int = 3
    choke_point_centrality_threshold: float = 0.1

    # ── Contextual Risk ──────────────────────────────────────────────────
    contextual_risk_severity_weight: float = 0.30
    contextual_risk_reachability_weight: float = 0.25
    contextual_risk_attack_path_weight: float = 0.20
    contextual_risk_blast_radius_weight: float = 0.15
    contextual_risk_choke_point_weight: float = 0.10
    contextual_risk_critical_threshold: float = 80.0
    contextual_risk_high_threshold: float = 60.0
    contextual_risk_medium_threshold: float = 40.0

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        allowed = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        upper = v.upper()
        if upper not in allowed:
            raise ValueError(f"log_level must be one of {allowed}")
        return upper

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
