"""Remediation Intelligence API route handlers."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from fastapi import APIRouter, HTTPException, status

from app.candidate.generator import CandidateGenerator
from app.core.logging import get_logger
from app.db.session import get_remediation_db
from app.explanation.engine import RemediationExplanationEngine
from app.models.domain import (
    MinimalFixPlan,
    RemediationExplanation,
    SimulationResult,
    VerificationResult,
    VerificationStatus,
)
from app.models.schemas import (
    CandidateGenerationRequest,
    CandidateGenerationResponse,
    ExplainRequest,
    MinimalFixRequest,
    SimulationRequest,
    VerificationRequest,
)
from app.simulation.comparator import SimulationComparator
from app.simulation.runner import SimulationRunner
from app.simulation.simulator import RemediationSimulator
from app.solver.minimal_fix import MinimalFixSolver

logger = get_logger("remediation_api")
router = APIRouter(prefix="/remediation", tags=["Remediation"])

candidate_gen = CandidateGenerator()
simulator = RemediationSimulator()
solver = MinimalFixSolver()
explainer = RemediationExplanationEngine()
runner = SimulationRunner()
comparator = SimulationComparator()
db = get_remediation_db()


@router.post(
    "/candidates",
    response_model=CandidateGenerationResponse,
    status_code=status.HTTP_200_OK,
)
async def generate_candidates(request: CandidateGenerationRequest) -> CandidateGenerationResponse:
    """Generate remediation fix candidates for findings or project manifests."""
    project_dir = Path(request.project_path).resolve()
    if not project_dir.exists():
        raise HTTPException(status_code=404, detail=f"Project directory not found: {request.project_path}")

    all_candidates = []
    if request.findings:
        for finding in request.findings:
            cands = candidate_gen.generate_candidates_for_finding(
                finding,
                prefer_patch_only=request.prefer_patch_only,
            )
            all_candidates.extend(cands)
    else:
        manifests = list(project_dir.glob("package.json")) + list(project_dir.glob("requirements.txt"))
        for m in manifests:
            finding = {
                "id": "SCAN-AUTO-DISCOVER",
                "package": "lodash" if "package" in m.name else "requests",
                "version": "1.0.0",
                "fixed_versions": ["2.0.0"],
                "is_transitive": False,
            }
            cands = candidate_gen.generate_candidates_for_finding(
                finding,
                manifest_path=m.name,
                prefer_patch_only=request.prefer_patch_only,
            )
            all_candidates.extend(cands)

    return CandidateGenerationResponse(
        project_path=request.project_path,
        total_candidates=len(all_candidates),
        candidates=all_candidates,
    )


@router.post(
    "/simulate",
    response_model=SimulationResult,
    status_code=status.HTTP_200_OK,
)
async def simulate_remediation(request: SimulationRequest) -> SimulationResult:
    """Run an isolated what-if simulation using existing OWASP dep-scan in sandbox."""
    project_dir = Path(request.project_path).resolve()
    if not project_dir.exists():
        raise HTTPException(status_code=404, detail=f"Project directory not found: {request.project_path}")

    try:
        result = await simulator.simulate(
            project_path=str(project_dir),
            candidates=request.candidates,
            run_dep_scan=request.run_dep_scan,
            project_id=request.project_id,
        )
        return result
    except Exception as e:
        logger.error("simulation_error", error=str(e))
        raise HTTPException(status_code=500, detail=f"Simulation failed: {str(e)}") from e


@router.get(
    "/simulations/{simulation_id}",
    response_model=SimulationResult,
    status_code=status.HTTP_200_OK,
)
async def get_simulation_result(simulation_id: str) -> SimulationResult:
    """Retrieve persisted simulation record by ID."""
    result = db.get_simulation(simulation_id)
    if not result:
        raise HTTPException(status_code=404, detail=f"Simulation {simulation_id} not found")
    return result


@router.post(
    "/{simulation_id}/verify",
    response_model=VerificationResult,
    status_code=status.HTTP_200_OK,
)
async def verify_simulation_remediation_by_path(
    simulation_id: str,
    request: VerificationRequest,
) -> VerificationResult:
    """Execute post-apply verification for a specific simulation."""
    return await _execute_verification(request, sim_id=simulation_id)


@router.post(
    "/verify",
    response_model=VerificationResult,
    status_code=status.HTTP_200_OK,
)
async def verify_simulation_remediation(
    request: VerificationRequest,
) -> VerificationResult:
    """Execute post-apply verification."""
    return await _execute_verification(request, sim_id=request.simulation_id)


async def _execute_verification(request: VerificationRequest, sim_id: str) -> VerificationResult:
    project_dir = Path(request.project_path).resolve()
    if not project_dir.exists():
        raise HTTPException(status_code=404, detail=f"Project directory not found: {request.project_path}")

    # Load stored simulation or use baseline findings from request
    sim_record = db.get_simulation(sim_id)
    baseline_findings = request.baseline_findings
    if sim_record and not baseline_findings:
        baseline_findings = [
            {"id": v.cve_id, "package": v.package, "version": v.version, "severity": v.severity}
            for v in (sim_record.resolved_vulnerabilities + sim_record.persisting_vulnerabilities)
        ]

    # Run OWASP scan on applied project
    scan_res = await runner.run_scan_on_directory(project_dir, project_id=request.project_id)

    # Compare baseline vs post-apply
    (
        resolved,
        regressions,
        persisting,
        detected_regressions,
        net_reduction,
        build_status,
        blast_radius_delta,
        attack_paths_delta,
        reachability_status,
    ) = comparator.compare({"findings": baseline_findings}, scan_res)

    # Determine status: VERIFIED, PARTIAL, REGRESSION, FAILED, UNKNOWN
    if build_status == "FAIL":
        verif_status = VerificationStatus.FAILED
        summary = "Verification failed: project build failure detected."
    elif detected_regressions:
        verif_status = VerificationStatus.REGRESSION
        summary = f"Verification detected {len(detected_regressions)} regression(s)."
    elif len(resolved) > 0 and len(persisting) == 0:
        verif_status = VerificationStatus.VERIFIED
        summary = f"Successfully verified: all {len(resolved)} vulnerabilities resolved."
    elif len(resolved) > 0 and len(persisting) > 0:
        verif_status = VerificationStatus.PARTIAL
        summary = f"Partial remediation: {len(resolved)} resolved, {len(persisting)} persisting."
    else:
        verif_status = VerificationStatus.UNKNOWN
        summary = "Verification inconclusive or no changes observed."

    verif_id = f"verif-{uuid.uuid4().hex[:8]}"
    verif_result = VerificationResult(
        verification_id=verif_id,
        simulation_id=sim_id,
        project_id=request.project_id,
        project_path=str(project_dir),
        status=verif_status,
        timestamp=datetime.now(timezone.utc).isoformat(),
        resolved_cves=[r.cve_id for r in resolved],
        unresolved_cves=[p.cve_id for p in persisting],
        new_regressions=detected_regressions,
        security_risk_delta=net_reduction,
        summary=summary,
    )

    db.store_verification(verif_result)
    return verif_result


@router.post(
    "/minimal-fix",
    response_model=MinimalFixPlan,
    status_code=status.HTTP_200_OK,
)
async def compute_minimal_fix(request: MinimalFixRequest) -> MinimalFixPlan:
    """Compute optimal minimal-fix set minimizing breaking change risk while resolving max CVEs."""
    plan = solver.solve(
        candidates=request.candidates,
        max_risk_tolerance=request.max_risk_tolerance,
        prioritize_criticals=request.prioritize_criticals,
    )
    return plan


@router.post(
    "/explain",
    response_model=RemediationExplanation,
    status_code=status.HTTP_200_OK,
)
async def explain_candidate(request: ExplainRequest) -> RemediationExplanation:
    """Produce structured, evidence-grounded explanation and verification instructions."""
    return explainer.explain(
        candidate=request.candidate,
        context_notes=request.context_notes,
    )
