"""End-to-end integration test of the remediation simulation workflow."""

import pytest
from app.candidate.generator import CandidateGenerator
from app.fixpilot.patcher import FixPatcher
from app.simulation.simulator import RemediationSimulator
from app.solver.minimal_fix import MinimalFixSolver


@pytest.mark.asyncio
async def test_full_remediation_lifecycle(temp_project_dir):
    # 1. Candidate Generation
    gen = CandidateGenerator()
    finding = {
        "id": "CVE-2021-23337",
        "package": "lodash",
        "version": "4.17.15",
        "fixed_versions": ["4.17.21"],
        "ecosystem": "npm",
    }
    candidates = gen.generate_candidates_for_finding(finding, manifest_path="package.json")
    assert len(candidates) > 0

    # 2. Minimal Fix Plan Computation
    solver = MinimalFixSolver()
    plan = solver.solve(candidates)
    assert len(plan.recommended_candidates) == 1

    # 3. Isolated What-If Simulation
    simulator = RemediationSimulator()
    sim_result = await simulator.simulate(
        str(temp_project_dir),
        plan.recommended_candidates,
        run_dep_scan=False,
    )
    assert sim_result.status == "SUCCESS"

    # 4. FixPilot Patch Preview & Apply
    patcher = FixPatcher()
    previews = patcher.preview_patch(temp_project_dir, plan.recommended_candidates)
    assert len(previews) == 1
    assert "4.17.21" in previews[0].patched_content

    apply_results = await patcher.apply_patch(temp_project_dir, plan.recommended_candidates, create_backup=True)
    assert len(apply_results) == 1
    assert "package.json" in apply_results[0].target_file
