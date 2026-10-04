from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.security_state import SecurityState


class ScanRequest(BaseModel):
    project_path: Path
    project_id: str | None = None


class ScanResult(BaseModel):
    schema_version: str = "1.0"
    scan_id: str
    project_id: str
    project_path: str
    timestamp: datetime
    status: Literal["COMPLETE", "PARTIAL", "ERROR"]
    security_state: SecurityState | None = None
    error: str | None = None


class WhatIfRequest(BaseModel):
    scan_id: str
    package: str
    proposed_version: str


class FixRequest(BaseModel):
    project_path: Path
    fix_id: str
    scan_id: str | None = None
    vulnerability_id: str | None = None


class FixResult(BaseModel):
    fix_id: str
    adapter: str | None = None
    project_id: str | None = None
    project_path: str | None = None
    target_vulnerability_id: str | None = None
    package: str | None = None
    original_version: str | None = None
    recommended_version: str | None = None
    status: Literal["APPLIED", "NOT_APPLIED", "UNAVAILABLE", "ERROR"]
    patch_applied: bool
    changed_files: list[str] = Field(default_factory=list)
    patch_summary: str
    error: str | None = None
