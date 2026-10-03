"""Required End-to-End Test demonstrating the complete ChainGuard Remediation + FixPilot lifecycle.

Workflow:
Finding
↓
Candidate Generation
↓
What-if Simulation
↓
Existing OWASP Scan
↓
Before/After Comparison
↓
Regression Detection
↓
Minimal Fix
↓
FixPilot Diff Preview
↓
Explicit Apply
↓
Existing OWASP Verification
↓
Final Result
"""

import pytest
from app.candidate.generator import CandidateGenerator
from app.fixpilot.patcher import FixPatcher
from app.models.domain import VerificationStatus
from app.simulation.comparator import SimulationComparator
from app.simulation.runner import SimulationRunner
from app.simulation.simulator import RemediationSimulator
from app.solver.minimal_fix import MinimalFixSolver


@pytest.mark.asyncio
async def test_full_required_e2e_lifecycle(temp_project_dir):
    # Step 1: Discovered Finding from OWASP Scan
    finding = {
        "id": "CVE-2023-32681",
        "package": "requests",
        "version": "2.25.0",
        "fixed_versions": ["2.31.0"],
        "ecosystem": "pip",
        "source": "OWASP dep-scan",
    }

    # Step 2: Candidate Generation
    generator = CandidateGenerator()
    candidates = generator.generate_candidates_for_finding(
        finding,
        manifest_path="requirements.txt",
    )
    assert len(candidates) >= 1
    assert candidates[0].target_version == "2.31.0"
    assert candidates[0].current_version == "2.25.0"

    # Step 3: Minimal Fix Optimization
    solver = MinimalFixSolver()
    plan = solver.solve(candidates)
    assert plan.total_vulnerabilities_addressed == 1
    assert len(plan.recommended_candidates) == 1
    recommended_candidates = plan.recommended_candidates

    # Step 4: What-If Simulation in Isolated Sandbox (executes OWASP scan)
    simulator = RemediationSimulator()
    sim_result = await simulator.simulate(
        project_path=str(temp_project_dir),
        candidates=recommended_candidates,
        run_dep_scan=True,
    )
    assert sim_result.status in ("SUCCESS", "REGRESSION")
    assert sim_result.project_path == str(temp_project_dir)

    # Verify original project file was NEVER modified during simulation
    req_content_orig = (temp_project_dir / "requirements.txt").read_text(encoding="utf-8")
    assert "requests==2.25.0" in req_content_orig

    # Step 5: FixPilot Unified Diff Preview
    patcher = FixPatcher()
    previews = patcher.preview_patch(temp_project_dir, recommended_candidates)
    assert len(previews) == 1
    assert "--- a/requirements.txt" in previews[0].unified_diff
    assert "+++ b/requirements.txt" in previews[0].unified_diff
    assert "2.31.0" in previews[0].patched_content

    # Step 6: Explicit Apply to Real Project with Backup
    apply_results = await patcher.apply_patch(
        temp_project_dir,
        recommended_candidates,
        create_backup=True,
        verify_with_dep_scan=False,
    )
    assert len(apply_results) == 1
    assert apply_results[0].status == "APPLIED"

    # Verify real project has been updated and .bak backup exists
    req_content_patched = (temp_project_dir / "requirements.txt").read_text(encoding="utf-8")
    assert "requests>=2.31.0" in req_content_patched
    assert (temp_project_dir / "requirements.txt.bak").exists()

    # Step 7: Existing OWASP Verification on Applied Project
    runner = SimulationRunner()
    scan_res = await runner.run_scan_on_directory(temp_project_dir)
    assert scan_res["success"] is True

    # Step 8: Final Verification Result Evaluation
    comparator = SimulationComparator()
    # Baseline scan findings from initial project state
    baseline_findings = [
        finding,
        {"id": "CVE-2021-33503", "package": "urllib3", "version": "1.26.4", "severity": "HIGH"},
        {"id": "CVE-2021-23337", "package": "lodash", "version": "4.17.15", "severity": "HIGH"},
        {"id": "CVE-2022-24999", "package": "express", "version": "4.16.0", "severity": "MEDIUM"},
    ]
    resolved, regs, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comparator.compare(
        {"findings": baseline_findings},
        scan_res,
    )

    assert len(resolved) == 1
    assert resolved[0].cve_id == "CVE-2023-32681"
    assert len(persisting) == 3
    assert reduction > 0.0
