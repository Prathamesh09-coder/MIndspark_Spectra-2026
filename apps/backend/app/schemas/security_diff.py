from typing import Any

from pydantic import BaseModel, Field


class DependencyVersionChange(BaseModel):
    package_id: str
    package: str
    before: str
    after: str


class DependencyDiff(BaseModel):
    added: list[dict[str, Any]] = Field(default_factory=list)
    removed: list[dict[str, Any]] = Field(default_factory=list)
    version_changes: list[DependencyVersionChange] = Field(
        default_factory=list
    )


class VulnerabilityDiff(BaseModel):
    new: list[dict[str, Any]] = Field(default_factory=list)
    resolved: list[dict[str, Any]] = Field(default_factory=list)
    unchanged: list[dict[str, Any]] = Field(default_factory=list)


class ReachabilityDiff(BaseModel):
    added: list[dict[str, Any]] = Field(default_factory=list)
    removed: list[dict[str, Any]] = Field(default_factory=list)
    changed: list[dict[str, Any]] = Field(default_factory=list)


class AttackPathDiff(BaseModel):
    added: list[dict[str, Any]] = Field(default_factory=list)
    removed: list[dict[str, Any]] = Field(default_factory=list)
    changed: list[dict[str, Any]] = Field(default_factory=list)


class LicenseDiff(BaseModel):
    new_issues: list[dict[str, Any]] = Field(default_factory=list)
    resolved_issues: list[dict[str, Any]] = Field(default_factory=list)
    changed: list[dict[str, Any]] = Field(default_factory=list)


class RiskDiff(BaseModel):
    before: float | None = None
    after: float | None = None
    delta: float | None = None
    changed: bool = False


class Regression(BaseModel):
    type: str
    severity: str | None = None
    package_id: str | None = None
    description: str


class VerificationChecks(BaseModel):
    build: str
    tests: str
    owasp_rescan: str


class SecurityStateDiff(BaseModel):
    schema_version: str = "1.0"

    before_state_id: str
    after_state_id: str

    dependencies: DependencyDiff
    vulnerabilities: VulnerabilityDiff
    reachability: ReachabilityDiff
    attack_paths: AttackPathDiff
    licenses: LicenseDiff
    risk: RiskDiff

    regressions: list[Regression] = Field(default_factory=list)

    verification: VerificationChecks
