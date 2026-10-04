"""Member 3 -> Member 4 Verification Adapter.

Translates Member 3 Remediation outputs (RemediationCandidate, MinimalFixPlan, PatchApplyResult)
into Member 4 Verification input contracts while strictly preserving canonical provenance:
project_id, scan_id, finding_id, vulnerability_id, package_name, version, purl, evidence_ids.
No new canonical IDs are created or replaced.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

import logging
from pydantic import BaseModel, Field

from chainguard.remediation.models import (
    MinimalFixPlan,
    PatchApplyResult,
    RemediationCandidate,
)
from chainguard.remediation.fixpilot import FixPilot

logger = logging.getLogger("verification_adapter")


class Member2FindingContract(BaseModel):
    """Authoritative contract representation of a Member 2 finding ingested by Member 3."""
    project_id: str
    scan_id: str
    finding_id: str
    vulnerability_id: str
    evidence_ids: list[str] = Field(default_factory=list)
    package_name: str
    package_version: str
    purl: str
    severity: str = "MEDIUM"
    reachability_status: str = "UNKNOWN"
    fixed_versions: list[str] = Field(default_factory=list)
    attack_paths_count: int = 0
    blast_radius_score: float = 0.0
    contextual_risk_score: float = 0.0
    is_transitive: bool = False
    dependents_count: int = 1
    source: str = ""
    ecosystem: str = ""


# ---------------------------------------------------------------------------
# Canonical Member 4 Contract Models
# ---------------------------------------------------------------------------

class FileChange(BaseModel):
    path: str
    change_type: str
    description: str | None = None


class Fix(BaseModel):
    fix_id: str
    package_id: str
    package: str
    from_version: str
    to_version: str
    files_changed: list[FileChange] = Field(default_factory=list)
    status: str


DependencyRelationship = Literal["DIRECT", "TRANSITIVE"]
VulnerabilityStatus = Literal["OPEN", "RESOLVED", "IGNORED", "UNKNOWN"]
ReachabilityStatus = Literal["REACHABLE", "NOT_REACHABLE", "UNKNOWN"]
AttackPathStatus = Literal["AVAILABLE", "UNAVAILABLE"]
LicenseStatus = Literal["COMPLIANT", "NON_COMPLIANT", "UNKNOWN"]
SecurityStateStatus = Literal["OK", "PARTIAL", "ERROR"]


class DependencyPackage(BaseModel):
    package_id: str
    name: str
    version: str
    purl: str | None = None
    relationship: DependencyRelationship = "DIRECT"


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
    severity: str = "HIGH"
    status: VulnerabilityStatus = "OPEN"
    known_exploited: bool = False
    evidence_ids: list[str] = Field(default_factory=list)
    affected_versions: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)


class VulnerabilitiesState(BaseModel):
    total: int = 0
    findings: list[VulnerabilityFinding] = Field(default_factory=list)


class ReachabilityFinding(BaseModel):
    package_id: str
    status: ReachabilityStatus = "UNKNOWN"
    evidence_ids: list[str] = Field(default_factory=list)


class ReachabilityState(BaseModel):
    status: ReachabilityStatus = "UNKNOWN"
    findings: list[ReachabilityFinding] = Field(default_factory=list)


class AttackPath(BaseModel):
    path_id: str
    entry_point: str | None = None
    nodes: list[str] = Field(default_factory=list)
    vulnerability_id: str | None = None
    status: str = "UNAVAILABLE"


class AttackPathsState(BaseModel):
    status: AttackPathStatus = "UNAVAILABLE"
    total: int = 0
    paths: list[AttackPath] = Field(default_factory=list)


class LicenseFinding(BaseModel):
    package_id: str
    license: str | None = None
    status: LicenseStatus = "UNKNOWN"


class LicensesState(BaseModel):
    status: LicenseStatus = "UNKNOWN"
    findings: list[LicenseFinding] = Field(default_factory=list)


class RiskFinding(BaseModel):
    package_id: str | None = None
    vulnerability_id: str | None = None
    severity: str | None = None
    description: str = ""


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


# ---------------------------------------------------------------------------
# Validation Functions
# ---------------------------------------------------------------------------

def validate_remediation_provenance(
    candidate: Any,
    expected_project_id: str | None = None,
    expected_scan_id: str | None = None,
) -> None:
    """Validate that a RemediationCandidate contains valid, non-empty canonical provenance."""
    if not hasattr(candidate, "cve_id") or not hasattr(candidate, "package_name") or not hasattr(candidate, "project_id"):
        raise ValueError(f"Expected RemediationCandidate instance, got {type(candidate).__name__}")

    if not getattr(candidate, "project_id", None) or not str(candidate.project_id).strip():
        raise ValueError("Candidate is missing canonical project_id")
    if expected_project_id and candidate.project_id != expected_project_id:
        raise ValueError(
            f"Inconsistent project_id: candidate has '{candidate.project_id}', expected '{expected_project_id}'"
        )

    if not getattr(candidate, "scan_id", None) or not str(candidate.scan_id).strip():
        raise ValueError("Candidate is missing canonical scan_id")
    if expected_scan_id and candidate.scan_id != expected_scan_id:
        raise ValueError(
            f"Inconsistent scan_id: candidate has '{candidate.scan_id}', expected '{expected_scan_id}'"
        )

    if not getattr(candidate, "finding_id", None) or not str(candidate.finding_id).strip():
        raise ValueError("Candidate is missing canonical finding_id")

    v_id = getattr(candidate, "cve_id", None)
    if not v_id or not str(v_id).strip():
        raise ValueError("Candidate is missing canonical vulnerability_id / cve_id")

    if not getattr(candidate, "package_name", None) or not str(candidate.package_name).strip():
        raise ValueError("Candidate is missing canonical package_name")

    if not getattr(candidate, "current_version", None) or not str(candidate.current_version).strip():
        raise ValueError("Candidate is missing current_version")

    target_v = getattr(candidate, "target_version", None)
    if not target_v or not str(target_v).strip() or str(target_v) == "UNKNOWN":
        raise ValueError(f"Candidate {getattr(candidate, 'id', '')} has invalid target_version '{target_v}'")

    if not getattr(candidate, "evidence_ids", None):
        raise ValueError(f"Evidence provenance loss: candidate {getattr(candidate, 'id', '')} has empty evidence_ids")


def validate_plan_provenance(
    plan: Any,
    expected_project_id: str | None = None,
    expected_scan_id: str | None = None,
) -> None:
    """Validate that a MinimalFixPlan maintains consistent project and scan provenance."""
    if not hasattr(plan, "plan_id") or not hasattr(plan, "recommended_candidates"):
        raise ValueError(f"Expected MinimalFixPlan instance, got {type(plan).__name__}")

    if not plan.plan_id or not plan.plan_id.strip():
        raise ValueError("MinimalFixPlan is missing plan_id")

    if not plan.project_id or not plan.project_id.strip():
        raise ValueError("MinimalFixPlan is missing canonical project_id")
    if expected_project_id and plan.project_id != expected_project_id:
        raise ValueError(
            f"Inconsistent project_id: plan has '{plan.project_id}', expected '{expected_project_id}'"
        )

    if not plan.scan_id or not plan.scan_id.strip():
        raise ValueError("MinimalFixPlan is missing canonical scan_id")
    if expected_scan_id and plan.scan_id != expected_scan_id:
        raise ValueError(
            f"Inconsistent scan_id: plan has '{plan.scan_id}', expected '{expected_scan_id}'"
        )

    if not plan.recommended_candidates:
        raise ValueError("MinimalFixPlan has no recommended candidates")

    for cand in plan.recommended_candidates:
        validate_remediation_provenance(
            cand,
            expected_project_id=plan.project_id,
            expected_scan_id=plan.scan_id,
        )


# ---------------------------------------------------------------------------
# Member3VerificationAdapter Implementation
# ---------------------------------------------------------------------------

class Member3VerificationAdapter:
    """Adapts Member 3 remediation outputs into Member 4 verification contracts."""

    def __init__(self, fixpilot: FixPilot | None = None) -> None:
        self.fixpilot = fixpilot or FixPilot()

    def candidate_to_fix(
        self,
        candidate: RemediationCandidate,
        patch_result: PatchApplyResult | None = None,
        expected_project_id: str | None = None,
        expected_scan_id: str | None = None,
    ) -> Fix:
        """Translate a single RemediationCandidate into a Member 4 Fix contract."""
        validate_remediation_provenance(
            candidate,
            expected_project_id=expected_project_id,
            expected_scan_id=expected_scan_id,
        )

        files_changed: list[FileChange] = []
        if patch_result is not None:
            if not patch_result.target_file:
                raise ValueError("PatchApplyResult is missing target_file")
            files_changed.append(
                FileChange(
                    path=patch_result.target_file,
                    change_type="MODIFIED",
                    description=f"Applied fix for {candidate.package_name} ({candidate.current_version} -> {candidate.target_version})",
                )
            )
        elif candidate.manifest_path:
            files_changed.append(
                FileChange(
                    path=candidate.manifest_path,
                    change_type="MODIFIED",
                    description=f"Candidate manifest fix for {candidate.package_name}",
                )
            )

        status = patch_result.status if patch_result else "PROPOSED"

        return Fix(
            fix_id=candidate.id,
            package_id=candidate.purl or candidate.package_name,
            package=candidate.package_name,
            from_version=candidate.current_version,
            to_version=candidate.target_version,
            files_changed=files_changed,
            status=status,
        )

    def plan_to_fixes(
        self,
        plan: MinimalFixPlan,
        patch_results: list[PatchApplyResult] | None = None,
        expected_project_id: str | None = None,
        expected_scan_id: str | None = None,
    ) -> list[Fix]:
        """Translate a MinimalFixPlan and optional PatchApplyResults into Member 4 Fix contracts."""
        validate_plan_provenance(
            plan,
            expected_project_id=expected_project_id,
            expected_scan_id=expected_scan_id,
        )

        patch_map = {pr.patch_id: pr for pr in (patch_results or [])}
        fixes: list[Fix] = []

        for cand in plan.recommended_candidates:
            pr = patch_map.get(cand.id)
            fix = self.candidate_to_fix(
                cand,
                patch_result=pr,
                expected_project_id=plan.project_id,
                expected_scan_id=plan.scan_id,
            )
            fixes.append(fix)

        return fixes

    def build_before_security_state(
        self,
        items: list[Any],
        project_id: str,
        scan_id: str,
        state_id: str | None = None,
        risk_score: float | None = None,
    ) -> SecurityState:
        """Construct canonical Member 4 SecurityState preserving exact canonical IDs and evidence."""
        if not project_id or not project_id.strip():
            raise ValueError("project_id is required and cannot be empty")
        if not scan_id or not scan_id.strip():
            raise ValueError("scan_id is required and cannot be empty")

        vuln_findings: list[VulnerabilityFinding] = []
        dep_packages: list[DependencyPackage] = []
        all_evidence_ids: set[str] = set()

        for item in items:
            if isinstance(item, RemediationCandidate):
                validate_remediation_provenance(item, expected_project_id=project_id, expected_scan_id=scan_id)
                v_id = item.cve_id
                pkg_name = item.package_name
                version = item.current_version
                purl_val = item.purl or None
                pkg_id = item.purl or item.package_name
                ev_ids = list(item.evidence_ids)
                fixed_vers = [item.target_version] if item.target_version else []
            elif isinstance(item, Member2FindingContract):
                if item.project_id != project_id or item.scan_id != scan_id:
                    raise ValueError(
                        f"Contract {item.finding_id} has mismatched project_id '{item.project_id}' or scan_id '{item.scan_id}'"
                    )
                v_id = item.vulnerability_id
                pkg_name = item.package_name
                version = item.package_version
                purl_val = item.purl or None
                pkg_id = item.purl or item.package_name
                ev_ids = list(item.evidence_ids)
                fixed_vers = list(item.fixed_versions)
            elif isinstance(item, dict):
                v_id = item.get("vulnerability_id") or item.get("cve_id")
                pkg_name = item.get("package_name") or item.get("package")
                version = item.get("package_version") or item.get("version") or item.get("current_version")
                purl_val = item.get("purl")
                pkg_id = item.get("package_id") or purl_val or pkg_name
                ev_ids = list(item.get("evidence_ids") or [])
                fixed_vers = list(item.get("fixed_versions") or [])
            else:
                v_id = getattr(item, "vulnerability_id", None) or getattr(item, "cve_id", "")
                pkg_name = getattr(item, "package_name", "") or getattr(item, "package", "")
                version = getattr(item, "package_version", "") or getattr(item, "version", "") or getattr(item, "current_version", "")
                purl_val = getattr(item, "purl", None)
                pkg_id = getattr(item, "package_id", None) or purl_val or pkg_name
                ev_ids = list(getattr(item, "evidence_ids", []))
                fixed_vers = list(getattr(item, "fixed_versions", []))

            if not v_id or not pkg_name or not version:
                raise ValueError(f"Malformed finding/candidate: missing core identifiers ({v_id}, {pkg_name}, {version})")
            if not ev_ids:
                raise ValueError(f"Evidence provenance lost: empty evidence_ids for finding {v_id}")

            all_evidence_ids.update(ev_ids)

            vuln_findings.append(
                VulnerabilityFinding(
                    vulnerability_id=v_id,
                    package_id=pkg_id,
                    package=pkg_name,
                    version=version,
                    severity="HIGH",
                    status="OPEN",
                    known_exploited=False,
                    evidence_ids=ev_ids,
                    affected_versions=[version],
                    fixed_versions=fixed_vers,
                )
            )

            dep_packages.append(
                DependencyPackage(
                    package_id=pkg_id,
                    name=pkg_name,
                    version=version,
                    purl=purl_val,
                    relationship="DIRECT",
                )
            )

        return SecurityState(
            state_id=state_id or f"state-{scan_id}",
            scan_id=scan_id,
            project_id=project_id,
            timestamp=datetime.now(timezone.utc),
            status="OK",
            dependencies=DependenciesState(
                total=len(dep_packages),
                direct=len(dep_packages),
                transitive=0,
                packages=dep_packages,
            ),
            vulnerabilities=VulnerabilitiesState(
                total=len(vuln_findings),
                findings=vuln_findings,
            ),
            reachability=ReachabilityState(status="UNKNOWN", findings=[]),
            attack_paths=AttackPathsState(status="UNAVAILABLE", total=0, paths=[]),
            licenses=LicensesState(status="UNKNOWN", findings=[]),
            risk=RiskState(status="CALCULATED" if risk_score is not None else "UNKNOWN", overall=risk_score),
            evidence=EvidenceState(
                evidence_ids=sorted(all_evidence_ids),
                source_scan_id=scan_id,
            ),
        )

    def create_fixpilot_patch_applier(
        self,
        candidates: Sequence[RemediationCandidate],
    ):
        """Create a FixPilot patch applier callable for Member 4 VerificationService."""
        cand_list = list(candidates)
        cand_map = {c.id: c for c in cand_list}

        def apply_patch_in_workspace(project: Path, fix_id: str) -> bool:
            cand = cand_map.get(fix_id)
            if cand is None:
                cand = next(
                    (c for c in cand_list if c.cve_id == fix_id or c.package_name == fix_id),
                    None,
                )
            if cand is None:
                logger.error("candidate_not_found_for_fix", fix_id=fix_id)
                return False

            try:
                results = self.fixpilot.apply(
                    project_dir=project,
                    target=cand,
                    create_backup=False,
                    verify_with_dep_scan=False,
                    project_id=cand.project_id,
                )
                return len(results) > 0 and all(r.status == "APPLIED" for r in results)
            except Exception as exc:
                logger.error("fixpilot_apply_failed for %s: %s", fix_id, exc)
                return False

        return apply_patch_in_workspace
