"""Remediation Intelligence domain models and enumerations."""

from __future__ import annotations

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class RemediationStrategy(str, Enum):
    """Strategy type proposed for fixing a vulnerability."""
    UPGRADE = "upgrade"
    SAFE_PATCH = "safe_patch"
    MINOR_UPGRADE = "minor_upgrade"
    MAJOR_UPGRADE = "major_upgrade"
    REPLACEMENT = "replacement"
    REMOVAL = "removal"
    PIN = "pin"
    OVERRIDE = "override"
    MITIGATION = "mitigation"
    WORKAROUND_CONFIG = "workaround_config"


class SemVerImpact(str, Enum):
    """Semantic version jump classification."""
    PATCH = "patch"
    MINOR = "minor"
    MAJOR = "major"
    UNKNOWN = "unknown"


class RiskLevel(str, Enum):
    """Risk severity classification."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class VulnerabilityStatus(str, Enum):
    """Status of a vulnerability after simulation."""
    RESOLVED = "resolved"
    PERSISTING = "persisting"
    NEW_REGRESSION = "new_regression"


class RegressionType(str, Enum):
    """Classification of regression detected during simulation or verification."""
    NEW_VULNERABILITY = "new_vulnerability"
    LICENSE_VIOLATION = "license_violation"
    BUILD_FAILURE = "build_failure"
    NEW_ATTACK_PATH = "new_attack_path"
    INCREASED_BLAST_RADIUS = "increased_blast_radius"
    WORSE_REACHABILITY = "worse_reachability"


class VerificationStatus(str, Enum):
    """Structured verification status for applied remediations."""
    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    REGRESSION = "REGRESSION"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


class RemediationCandidate(BaseModel):
    """A proposed dependency fix candidate retaining exact canonical evidence provenance."""
    id: str = Field(description="Unique candidate ID")
    cve_id: str = Field(description="Associated CVE ID or vulnerability identifier")
    package_name: str = Field(description="Package/dependency identifier")
    ecosystem: str = Field(description="Ecosystem: npm, pip, maven, golang, cargo")
    current_version: str = Field(description="Current vulnerable version")
    target_version: str = Field(description="Proposed fixed version or UNKNOWN if no safe candidate proven")
    strategy: RemediationStrategy = Field(default=RemediationStrategy.SAFE_PATCH)
    semver_impact: SemVerImpact = Field(default=SemVerImpact.PATCH)
    breaking_change_risk_score: float = Field(
        default=0.1,
        ge=0.0,
        le=1.0,
        description="Breaking change risk score between 0.0 (no risk) and 1.0 (breaking)",
    )
    risk_factors: list[str] = Field(default_factory=list, description="Reasoning for breaking risk")
    manifest_path: str = Field(default="", description="Relative path to manifest file")
    finding_addressed: str = Field(default="", description="Description of finding addressed")
    evidence_source: str = Field(default="", description="Provenance / source establishing this candidate")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence in candidate fix")
    fix_details: dict[str, Any] = Field(default_factory=dict, description="Ecosystem specific metadata")

    # Canonical Member 1/2 provenance and tenant isolation fields
    project_id: str = Field(default="default-project", description="Originating project identifier")
    scan_id: str = Field(default="", description="Originating scan execution identifier")
    finding_id: str = Field(default="", description="Originating finding identifier")
    purl: str = Field(default="", description="Originating Package URL")
    evidence_ids: list[str] = Field(
        default_factory=list,
        description="Canonical Member 1/2 evidence record IDs",
    )


class VulnerabilityDiff(BaseModel):
    """Vulnerability comparison entry between before and after simulation."""
    cve_id: str
    package: str
    version: str
    status: VulnerabilityStatus
    severity: str = "MEDIUM"
    cvss_score: float | None = None
    description: str = ""
    reachability: str = "UNKNOWN"
    attack_paths_count: int = 0
    blast_radius_score: float = 0.0


class RegressionDetail(BaseModel):
    """Specific regression finding."""
    regression_type: RegressionType
    message: str
    severity: str = "HIGH"
    details: dict[str, Any] = Field(default_factory=dict)


class SimulationResult(BaseModel):
    """Comprehensive result of an isolated what-if dep-scan simulation."""
    simulation_id: str
    project_id: str = "default-project"
    project_path: str
    baseline_scan_id: str = ""
    simulation_scan_id: str = ""
    timestamp: str
    status: str = "SUCCESS"  # SUCCESS, REGRESSION, FAILED
    base_vulnerability_count: int = 0
    post_vulnerability_count: int = 0
    resolved_vulnerabilities: list[VulnerabilityDiff] = Field(default_factory=list)
    new_regressions: list[VulnerabilityDiff] = Field(default_factory=list)
    persisting_vulnerabilities: list[VulnerabilityDiff] = Field(default_factory=list)
    detected_regressions: list[RegressionDetail] = Field(default_factory=list)
    net_risk_reduction_score: float = Field(
        default=0.0,
        description="Risk reduction percentage (0-100%)",
    )
    applied_candidates: list[RemediationCandidate] = Field(default_factory=list)
    lockfile_status: str = "UNKNOWN"  # UPDATED, UNCHANGED, UNKNOWN, FAILED
    build_status: str = "PASS"  # PASS, FAIL, UNKNOWN
    license_status: str = "PASS"  # PASS, VIOLATION, UNKNOWN
    blast_radius_delta: float = 0.0
    attack_paths_delta: int = 0
    reachability_status: str = "STABLE"  # IMPROVED, STABLE, WORSE
    logs: list[str] = Field(default_factory=list)
    execution_duration_ms: int = 0


class PatchPreview(BaseModel):
    """Generated unified diff preview for FixPilot."""
    patch_id: str
    target_file: str
    unified_diff: str
    original_content: str
    patched_content: str
    original_hash: str = ""  # For stale patch detection
    candidates_applied: list[str] = Field(default_factory=list)


class PatchApplyResult(BaseModel):
    """Result of applying a FixPilot patch to disk with backup."""
    patch_id: str
    target_file: str
    backup_file_path: str
    applied_at: str
    verified: bool = False
    verification_summary: str = ""
    status: str = "APPLIED"


class VerificationResult(BaseModel):
    """Detailed result of post-apply verification."""
    verification_id: str
    simulation_id: str
    project_id: str
    project_path: str
    status: VerificationStatus
    timestamp: str
    resolved_cves: list[str] = Field(default_factory=list)
    unresolved_cves: list[str] = Field(default_factory=list)
    new_regressions: list[RegressionDetail] = Field(default_factory=list)
    security_risk_delta: float = 0.0
    summary: str = ""


class MinimalFixPlan(BaseModel):
    """Optimal minimal fix plan minimizing package bumps while maximizing resolved CVEs."""
    plan_id: str
    project_id: str = "default-project"
    scan_id: str = ""
    total_vulnerabilities_addressed: int = 0
    total_packages_modified: int = 0
    overall_breaking_risk_score: float = 0.0
    recommended_candidates: list[RemediationCandidate] = Field(default_factory=list)
    shared_dependencies_detected: list[str] = Field(default_factory=list)
    tradeoff_notes: list[str] = Field(default_factory=list)

    @property
    def selected_fixes(self) -> list[RemediationCandidate]:
        """Convenience alias for recommended candidates."""
        return self.recommended_candidates


class RemediationExplanation(BaseModel):
    """Evidence-grounded explanation for a proposed remediation."""
    candidate_id: str
    cve_id: str
    package_name: str
    summary: str
    why_this_fix: str
    potential_breakages: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    rollback_guidance: str
    evidence_sources: list[str] = Field(default_factory=list)
