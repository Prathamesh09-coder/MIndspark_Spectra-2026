"""Configuration management using Pydantic Settings."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings for Member 3 Remediation Engine."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ChainGuard Remediation & FixPilot"
    app_env: str = "development"
    app_version: str = "1.0.0"
    debug: bool = True
    port: int = 8002
    host: str = "0.0.0.0"
    log_level: str = "INFO"

    # Database
    database_url: str = "sqlite+aiosqlite:///chainguard_remediation.db"

    # Workspace & File Sandbox
    temp_workspace_base_dir: Path = Path("/tmp/chainguard_workspaces")
    max_concurrent_simulations: int = 4
    simulation_timeout_seconds: int = 180
    max_workspace_size_mb: int = 250

    # OWASP Dep-Scan execution
    workspace_root: Path = Path(
        os.getenv(
            "CHAINGUARD_ROOT",
            str(Path(__file__).resolve().parent.parent.parent.parent),
        )
    )
    dep_scan_cmd: str = "python3 run_scan.py"

    # Member 2 Service URL
    member2_api_url: str = "http://localhost:8000"

    # Intelligence & Analysis Defaults
    attack_path_max_depth: int = 10
    attack_path_severity_weight: float = 0.40
    attack_path_reachability_weight: float = 0.35
    attack_path_depth_weight: float = 0.25

    blast_radius_dependents_weight: float = 0.20
    blast_radius_services_weight: float = 0.20
    blast_radius_endpoints_weight: float = 0.20
    blast_radius_attack_paths_weight: float = 0.20
    blast_radius_centrality_weight: float = 0.20

    choke_point_dependent_threshold: int = 3
    choke_point_centrality_threshold: float = 0.1

    contextual_risk_severity_weight: float = 0.30
    contextual_risk_reachability_weight: float = 0.25
    contextual_risk_attack_path_weight: float = 0.20
    contextual_risk_blast_radius_weight: float = 0.15
    contextual_risk_choke_point_weight: float = 0.10
    contextual_risk_critical_threshold: float = 80.0
    contextual_risk_high_threshold: float = 60.0
    contextual_risk_medium_threshold: float = 40.0

    @property
    def is_production(self) -> bool:
        return self.app_env.lower() in ("production", "prod")


@lru_cache
def get_settings() -> Settings:
    """Singleton getter for configuration settings."""
    return Settings()
