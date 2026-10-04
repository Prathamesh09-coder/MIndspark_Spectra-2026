from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


VerificationStatus = Literal[
    "VERIFIED_FIXED",
    "VERIFICATION_FAILED",
    "FIX_APPLIED_NOT_VERIFIED",
    "REGRESSION_DETECTED",
]


class VerificationRequest(BaseModel):
    verification_id: str
    project_id: str
    fix_id: str
    target_vulnerability_id: str
    diff_id: str
    project_path: Path
    scenario: Literal["success", "regression"] = "success"


class ExecutionResult(BaseModel):
    status: Literal["PASS", "FAIL", "SKIPPED", "UNAVAILABLE"]
    command: str | None = None
    exit_code: int | None = None
    duration_ms: int | None = None
    logs: str | None = None
    stdout: str | None = None
    stderr: str | None = None
    timed_out: bool = False


class OWASPRescanResult(BaseModel):
    status: Literal["PASS", "FAIL", "ERROR"]
    scanner: str = "owasp-dep-scan"
    tool_version: str | None = None

    vulnerabilities_before: int = 0
    vulnerabilities_after: int = 0

    resolved: list[str] = Field(default_factory=list)
    new: list[str] = Field(default_factory=list)

    raw_result: dict | None = None


class VerificationConditions(BaseModel):
    patch_applied: bool
    build_passed: bool
    tests_passed: bool
    owasp_rescan_passed: bool
    vulnerability_resolved: bool
    no_unacceptable_regression: bool


class VerificationResult(BaseModel):
    schema_version: str = "1.0"

    verification_id: str

    project_id: str
    fix_id: str

    started_at: datetime
    completed_at: datetime

    patch_applied: bool

    build: ExecutionResult
    tests: ExecutionResult
    owasp_rescan: OWASPRescanResult

    before_state_id: str
    after_state_id: str

    diff_id: str

    conditions: VerificationConditions

    status: VerificationStatus
