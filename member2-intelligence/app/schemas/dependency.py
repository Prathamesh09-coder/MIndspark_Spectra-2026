"""Canonical Dependency Schema.

Represents a software package component in the project graph.
PURL is the primary identity.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field, model_validator


class DependencyBase(BaseModel):
    """Core dependency fields."""
    dependency_id: str = Field(..., description="Deterministic component ID (e.g. D-hash)")
    project_id: str = Field(..., description="Project / Tenant identifier")
    name: str = Field(..., description="Package / component name")
    version: str = Field(default="", description="Package version")
    purl: str = Field(..., description="Package URL (primary identity)")
    ecosystem: str = Field(default="generic", description="Ecosystem (pypi, npm, maven, etc.)")
    scope: str = Field(default="required", description="Scope (e.g. required, optional, dev)")
    direct: bool | None = Field(default=None, description="Whether this is a direct dependency")
    license_info: str = Field(default="", description="Declared license")
    depends_on: list[str] = Field(default_factory=list, description="List of PURLs this package depends on")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @model_validator(mode="after")
    def prioritize_purl(self) -> DependencyBase:
        if not self.purl and self.name:
            ver = f"@{self.version}" if self.version else ""
            self.purl = f"pkg:{self.ecosystem}/{self.name}{ver}"
        return self


class DependencyCreate(DependencyBase):
    raw_payload: dict[str, Any] = Field(default_factory=dict)


class DependencyRead(DependencyBase):
    updated_at: datetime | None = None
