"""Pydantic API request and response schemas for Member 3."""

from __future__ import annotations

from pydantic import BaseModel, Field
from app.models.domain import (
    MinimalFixPlan,
    PatchApplyResult,
    PatchPreview,
    RemediationCandidate,
    RemediationExplanation,
    SimulationResult,
    VerificationResult,
    VerificationStatus,
)


class CandidateGenerationRequest(BaseModel):
    """Request payload for generating remediation candidates."""
    project_path: str = Field(description="Target project directory path")
    project_id: str = Field(default="default-project", description="Project or tenant ID")
    findings: list[dict] = Field(
        default_factory=list,
        description="Optional list of scan findings or CVEs. If empty, inspects project manifests.",
    )
    max_candidates_per_finding: int = Field(default=3, ge=1, le=10)
    prefer_patch_only: bool = Field(default=False)


class CandidateGenerationResponse(BaseModel):
    """Response containing generated candidates."""
    project_path: str
    total_candidates: int
    candidates: list[RemediationCandidate]


class SimulationRequest(BaseModel):
    """Request payload to simulate applying remediation candidates."""
    project_path: str = Field(description="Target project directory path")
    project_id: str = Field(default="default-project", description="Project or tenant ID")
    candidates: list[RemediationCandidate] = Field(description="Candidates to simulate")
    run_dep_scan: bool = Field(
        default=True,
        description="Whether to run OWASP dep-scan in isolated sandbox",
    )


class MinimalFixRequest(BaseModel):
    """Request payload to calculate optimal minimal fix plan."""
    project_path: str = Field(description="Target project directory path")
    candidates: list[RemediationCandidate] = Field(description="Available pool of candidates")
    max_risk_tolerance: float = Field(default=0.7, ge=0.0, le=1.0)
    prioritize_criticals: bool = Field(default=True)


class PatchPreviewRequest(BaseModel):
    """Request payload to generate patch preview."""
    project_path: str = Field(description="Target project directory path")
    candidates: list[RemediationCandidate] = Field(description="Candidates to include in patch")


class PatchApplyRequest(BaseModel):
    """Request payload to apply patch to target project."""
    project_path: str = Field(description="Target project directory path")
    project_id: str = Field(default="default-project")
    candidates: list[RemediationCandidate] = Field(description="Candidates to apply")
    create_backup: bool = Field(default=True)
    verify_with_dep_scan: bool = Field(default=False)
    expected_hashes: dict[str, str] | None = Field(default=None, description="Expected original file hashes")


class RollbackRequest(BaseModel):
    """Request payload to rollback an applied patch."""
    project_path: str = Field(description="Target project directory path")
    backup_file_path: str = Field(description="Path to backup file created during apply")
    target_file_path: str = Field(description="Target file path to restore")


class RollbackResponse(BaseModel):
    """Response for rollback operation."""
    target_file: str
    restored_from: str
    status: str = "RESTORED"
    success: bool = True
    message: str = "Manifest successfully restored to pre-patch state"


class VerificationRequest(BaseModel):
    """Request payload to verify an applied remediation."""
    project_path: str = Field(description="Target project directory path")
    project_id: str = Field(default="default-project")
    simulation_id: str = Field(description="Reference simulation ID")
    baseline_findings: list[dict] = Field(default_factory=list, description="Original baseline findings")


class ExplainRequest(BaseModel):
    """Request payload to generate explanation for a remediation candidate."""
    candidate: RemediationCandidate
    context_notes: list[str] = Field(default_factory=list)
