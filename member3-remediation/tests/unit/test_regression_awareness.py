"""Comprehensive unit tests for Regression Awareness engine covering all required cases."""

from app.models.domain import RegressionType, VulnerabilityStatus
from app.simulation.comparator import SimulationComparator


def test_regression_case_1_cve_fixed_pass():
    """Case 1: Original CVE fixed -> PASS."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests", "version": "2.25.0", "severity": "HIGH"}]}
    post = {"findings": []}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert len(resolved) == 1
    assert len(regressions) == 0
    assert len(det_regs) == 0
    assert reduction == 100.0


def test_regression_case_2_new_cve_introduced():
    """Case 2: Original CVE fixed but new CVE introduced -> REGRESSION."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests", "version": "2.25.0", "severity": "HIGH"}]}
    post = {"findings": [{"id": "CVE-2024-9999", "package": "requests", "version": "3.0.0", "severity": "CRITICAL"}]}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert len(resolved) == 1
    assert len(regressions) == 1
    assert any(r.regression_type == RegressionType.NEW_VULNERABILITY for r in det_regs)


def test_regression_case_3_license_violation_introduced():
    """Case 3: Security issue fixed but license violation introduced -> REGRESSION."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests"}], "licenses": ["MIT"]}
    post = {"findings": [], "licenses": ["MIT", "AGPL-3.0"]}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert any(r.regression_type == RegressionType.LICENSE_VIOLATION for r in det_regs)


def test_regression_case_4_build_fails():
    """Case 4: Security issue fixed but build fails -> REGRESSION."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests"}], "build_status": "PASS"}
    post = {"findings": [], "build_status": "FAIL", "build_error": "SyntaxError in dep"}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert build_status == "FAIL"
    assert any(r.regression_type == RegressionType.BUILD_FAILURE for r in det_regs)


def test_regression_case_5_new_attack_path():
    """Case 5: Security issue fixed but new attack path introduced -> REGRESSION."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests"}], "attack_paths_count": 1}
    post = {"findings": [], "attack_paths_count": 3}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert paths_delta == 2
    assert any(r.regression_type == RegressionType.NEW_ATTACK_PATH for r in det_regs)


def test_regression_case_6_blast_radius_increases():
    """Case 6: Security issue fixed but blast radius increases -> REGRESSION / risk increase."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests"}], "blast_radius_score": 0.10}
    post = {"findings": [], "blast_radius_score": 0.45}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert blast_delta > 0.15
    assert any(r.regression_type == RegressionType.INCREASED_BLAST_RADIUS for r in det_regs)


def test_regression_case_7_reachability_worse():
    """Case 7: Security issue fixed but reachability becomes worse -> REGRESSION / risk increase."""
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-0001", "package": "requests"}], "reachability": "UNREACHABLE"}
    post = {"findings": [], "reachability": "DIRECT_CALL"}

    resolved, regressions, persisting, det_regs, reduction, build_status, blast_delta, paths_delta, reach = comp.compare(baseline, post)
    assert reach == "WORSE"
    assert any(r.regression_type == RegressionType.WORSE_REACHABILITY for r in det_regs)
