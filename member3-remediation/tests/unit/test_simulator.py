"""Unit tests for remediation simulator and comparator."""

import pytest
from app.models.domain import RemediationCandidate, RemediationStrategy, SemVerImpact, VulnerabilityStatus
from app.simulation.comparator import SimulationComparator
from app.simulation.simulator import RemediationSimulator


def test_simulation_comparator():
    comp = SimulationComparator()
    baseline = [
        {"id": "CVE-2023-0001", "package": "requests", "version": "2.25.0", "severity": "HIGH"},
        {"id": "CVE-2023-0002", "package": "urllib3", "version": "1.26.4", "severity": "MEDIUM"},
    ]
    # Post-fix: requests fixed, urllib3 persists, new regression in certifi
    post = [
        {"id": "CVE-2023-0002", "package": "urllib3", "version": "1.26.4", "severity": "MEDIUM"},
        {"id": "CVE-2023-0003", "package": "certifi", "version": "2021.5.30", "severity": "LOW"},
    ]

    (
        resolved,
        regressions,
        persisting,
        det_regs,
        reduction,
        build_status,
        blast_delta,
        paths_delta,
        reach,
    ) = comp.compare(baseline, post)
    assert len(resolved) == 1
    assert resolved[0].cve_id == "CVE-2023-0001"
    assert len(regressions) == 1
    assert regressions[0].cve_id == "CVE-2023-0003"
    assert len(persisting) == 1
    assert persisting[0].cve_id == "CVE-2023-0002"
    assert reduction > 0.0


@pytest.mark.asyncio
async def test_remediation_simulator(temp_project_dir):
    sim = RemediationSimulator()
    candidate = RemediationCandidate(
        id="cand-req",
        cve_id="CVE-2023-32681",
        package_name="requests",
        ecosystem="pip",
        current_version="2.25.0",
        target_version="2.31.0",
        strategy=RemediationStrategy.SAFE_PATCH,
        semver_impact=SemVerImpact.PATCH,
        manifest_path="requirements.txt",
    )

    res = await sim.simulate(str(temp_project_dir), [candidate], run_dep_scan=False)
    assert res.status == "SUCCESS"
    assert len(res.applied_candidates) == 1
