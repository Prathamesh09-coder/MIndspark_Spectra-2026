"""Deep validation of Existing OWASP Scan Invocation Trace and Negative/Positive End-to-End Scenarios."""

import pytest
from unittest.mock import patch, MagicMock
from app.candidate.generator import CandidateGenerator
from app.fixpilot.patcher import FixPatcher
from app.models.domain import RemediationStrategy, VerificationStatus
from app.simulation.comparator import SimulationComparator
from app.simulation.runner import SimulationRunner
from app.simulation.simulator import RemediationSimulator
from app.solver.minimal_fix import MinimalFixSolver


@pytest.mark.asyncio
async def test_owasp_scan_trace_architectural_proof(temp_project_dir):
    """ARCHITECTURAL PROOF:

    Verifies that SimulationRunner explicitly reaches and invokes the existing
    OWASP/ChainGuard scan runner abstraction (`_run_chainguard_subprocess` / `run_scan.py`).
    """
    runner = SimulationRunner()

    with patch.object(runner, "_run_chainguard_subprocess", return_value={"success": True, "findings": [], "licenses": ["MIT"]}) as mock_scan:
        res = await runner.run_scan_on_directory(temp_project_dir, project_id="proof-project-01")
        assert res["success"] is True
        mock_scan.assert_called_once()
        # Verify passed arguments
        args, kwargs = mock_scan.call_args
        assert temp_project_dir in args or str(temp_project_dir) in str(args)


@pytest.mark.asyncio
async def test_negative_e2e_new_cve_regression(temp_project_dir):
    """Negative E2E 1: Original vulnerability fixed, BUT candidate introduces new CVE -> REGRESSION."""
    # 1. Baseline Finding
    finding = {"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "fixed_versions": ["3.0.0"], "ecosystem": "pip"}
    gen = CandidateGenerator()
    candidates = gen.generate_candidates_for_finding(finding, manifest_path="requirements.txt")

    # 2. Simulator runs with mock scanner returning a new CVE regression
    sim = RemediationSimulator()
    with patch.object(sim.runner, "run_scan_on_directory") as mock_scan:
        # Baseline scan has CVE-2023-01; Post scan has new CVE-2024-9999
        mock_scan.side_effect = [
            {"success": True, "findings": [finding], "licenses": ["MIT"], "build_status": "PASS"},
            {"success": True, "findings": [{"id": "CVE-2024-9999", "package": "requests", "version": "3.0.0", "severity": "CRITICAL"}], "licenses": ["MIT"], "build_status": "PASS"},
        ]
        result = await sim.simulate(str(temp_project_dir), candidates, run_dep_scan=True)

        assert result.status == "REGRESSION"
        assert len(result.new_regressions) == 1
        assert result.new_regressions[0].cve_id == "CVE-2024-9999"


@pytest.mark.asyncio
async def test_negative_e2e_build_failure_regression(temp_project_dir):
    """Negative E2E 2: Original vulnerability fixed, BUT candidate breaks build compatibility -> REGRESSION."""
    finding = {"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "fixed_versions": ["2.31.0"], "ecosystem": "pip"}
    gen = CandidateGenerator()
    candidates = gen.generate_candidates_for_finding(finding, manifest_path="requirements.txt")

    sim = RemediationSimulator()
    with patch.object(sim.runner, "run_scan_on_directory") as mock_scan:
        mock_scan.side_effect = [
            {"success": True, "findings": [finding], "licenses": ["MIT"], "build_status": "PASS"},
            {"success": True, "findings": [], "licenses": ["MIT"], "build_status": "FAIL", "build_error": "SyntaxError in dep"},
        ]
        result = await sim.simulate(str(temp_project_dir), candidates, run_dep_scan=True)

        assert result.status in ("REGRESSION", "FAILED")
        assert result.build_status == "FAIL"


@pytest.mark.asyncio
async def test_negative_e2e_license_violation_regression(temp_project_dir):
    """Negative E2E 3: Original vulnerability fixed, BUT candidate introduces AGPL copyleft license -> REGRESSION."""
    finding = {"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "fixed_versions": ["2.31.0"], "ecosystem": "pip"}
    gen = CandidateGenerator()
    candidates = gen.generate_candidates_for_finding(finding, manifest_path="requirements.txt")

    sim = RemediationSimulator()
    with patch.object(sim.runner, "run_scan_on_directory") as mock_scan:
        mock_scan.side_effect = [
            {"success": True, "findings": [finding], "licenses": ["MIT"], "build_status": "PASS"},
            {"success": True, "findings": [], "licenses": ["MIT", "AGPL-3.0"], "build_status": "PASS"},
        ]
        result = await sim.simulate(str(temp_project_dir), candidates, run_dep_scan=True)

        assert result.status == "REGRESSION"
        assert result.license_status == "VIOLATION"
