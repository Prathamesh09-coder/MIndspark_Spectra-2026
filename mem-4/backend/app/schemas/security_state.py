from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


DependencyRelationship = Literal["DIRECT", "TRANSITIVE", "UNKNOWN"]

VulnerabilityStatus = Literal[
    "OPEN",
    "RESOLVED",
    "IGNORED",
    "UNKNOWN",
]

ReachabilityStatus = Literal[
    "REACHABLE",
    "NOT_REACHABLE",
    "UNKNOWN",
]

AttackPathStatus = Literal[
    "AVAILABLE",
    "UNAVAILABLE",
]

LicenseStatus = Literal[
    "COMPLIANT",
    "NON_COMPLIANT",
    "UNKNOWN",
]

SecurityStateStatus = Literal[
    "OK",
    "PARTIAL",
    "ERROR",
]


class DependencyPackage(BaseModel):
    package_id: str
    name: str
    version: str
    purl: str | None = None
    relationship: DependencyRelationship


class DependenciesState(BaseModel):
    total: int = 0
    direct: int = 0
    transitive: int = 0
    packages: list[DependencyPackage] = Field(default_factory=list)


class VulnerabilityFinding(BaseModel):
    vulnerability_id: str
    package_id: str
    package: str
    version: str
    severity: str
    status: VulnerabilityStatus
    known_exploited: bool = False
    evidence_ids: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    description: str | None = None
    remediation: str | None = None
    dependency_path: list[str] = Field(default_factory=list)


class VulnerabilitiesState(BaseModel):
    total: int = 0
    findings: list[VulnerabilityFinding] = Field(default_factory=list)


class ReachabilityFinding(BaseModel):
    package_id: str
    status: ReachabilityStatus
    evidence_ids: list[str] = Field(default_factory=list)


class ReachabilityState(BaseModel):
    status: ReachabilityStatus = "UNKNOWN"
    findings: list[ReachabilityFinding] = Field(default_factory=list)


class AttackPath(BaseModel):
    path_id: str
    entry_point: str | None = None
    nodes: list[str] = Field(default_factory=list)
    vulnerability_id: str | None = None
    status: str


class AttackPathsState(BaseModel):
    status: AttackPathStatus = "UNAVAILABLE"
    total: int = 0
    paths: list[AttackPath] = Field(default_factory=list)


class LicenseFinding(BaseModel):
    package_id: str
    license: str | None = None
    status: LicenseStatus


class LicensesState(BaseModel):
    status: LicenseStatus = "UNKNOWN"
    findings: list[LicenseFinding] = Field(default_factory=list)


class RiskFinding(BaseModel):
    package_id: str | None = None
    vulnerability_id: str | None = None
    severity: str | None = None
    description: str


class RiskState(BaseModel):
    status: str = "UNKNOWN"
    overall: float | None = None
    findings: list[RiskFinding] = Field(default_factory=list)


class EvidenceState(BaseModel):
    evidence_ids: list[str] = Field(default_factory=list)
    source_scan_id: str


class SecurityState(BaseModel):
    schema_version: str = "1.0"

    state_id: str
    scan_id: str
    project_id: str

    timestamp: datetime

    status: SecurityStateStatus = "OK"

    dependencies: DependenciesState
    vulnerabilities: VulnerabilitiesState
    reachability: ReachabilityState
    attack_paths: AttackPathsState
    licenses: LicensesState
    risk: RiskState
    evidence: EvidenceState
