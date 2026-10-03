"""Deep validation of all 7 regression awareness cases and multi-regression retention."""

from app.models.domain import RegressionType
from app.simulation.comparator import SimulationComparator


def test_case_1_cve_fixed_pass():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "severity": "HIGH"}]}
    post = {"findings": []}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert len(res) == 1
    assert len(regs) == 0
    assert len(det_regs) == 0
    assert reduction == 100.0


def test_case_2_new_cve_introduced():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "severity": "HIGH"}]}
    post = {"findings": [{"id": "CVE-2024-99", "package": "requests", "version": "3.0.0", "severity": "CRITICAL"}]}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert len(res) == 1
    assert len(regs) == 1
    assert any(r.regression_type == RegressionType.NEW_VULNERABILITY for r in det_regs)


def test_case_3_license_violation_introduced():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests"}], "licenses": ["MIT"]}
    post = {"findings": [], "licenses": ["MIT", "GPL-3.0"]}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert any(r.regression_type == RegressionType.LICENSE_VIOLATION for r in det_regs)


def test_case_4_build_failure():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests"}], "build_status": "PASS"}
    post = {"findings": [], "build_status": "FAIL", "build_error": "Compilation error"}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert build == "FAIL"
    assert any(r.regression_type == RegressionType.BUILD_FAILURE for r in det_regs)


def test_case_5_new_attack_path_introduced():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests"}], "attack_paths_count": 0}
    post = {"findings": [], "attack_paths_count": 2}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert paths == 2
    assert any(r.regression_type == RegressionType.NEW_ATTACK_PATH for r in det_regs)


def test_case_6_blast_radius_increased():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests"}], "blast_radius_score": 0.10}
    post = {"findings": [], "blast_radius_score": 0.50}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert blast > 0.15
    assert any(r.regression_type == RegressionType.INCREASED_BLAST_RADIUS for r in det_regs)


def test_case_7_reachability_worsens():
    comp = SimulationComparator()
    baseline = {"findings": [{"id": "CVE-2023-01", "package": "requests"}], "reachability": "UNREACHABLE"}
    post = {"findings": [], "reachability": "DIRECT_CALL"}
    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)
    assert reach == "WORSE"
    assert any(r.regression_type == RegressionType.WORSE_REACHABILITY for r in det_regs)


def test_multiple_simultaneous_regressions_retained():
    """Scenario: Original CVE fixed + new CVE + license violation + attack path increase + blast radius increase.

    All regressions must be retained without overwriting.
    """
    comp = SimulationComparator()
    baseline = {
        "findings": [{"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "severity": "HIGH"}],
        "licenses": ["MIT"],
        "attack_paths_count": 1,
        "blast_radius_score": 0.10,
        "build_status": "PASS",
        "reachability": "UNREACHABLE",
    }
    post = {
        "findings": [{"id": "CVE-2024-99", "package": "requests", "version": "3.0.0", "severity": "CRITICAL"}],
        "licenses": ["MIT", "AGPL-3.0"],
        "attack_paths_count": 4,
        "blast_radius_score": 0.60,
        "build_status": "FAIL",
        "reachability": "DIRECT_CALL",
    }

    res, regs, persist, det_regs, reduction, build, blast, paths, reach = comp.compare(baseline, post)

    types = {r.regression_type for r in det_regs}
    assert RegressionType.NEW_VULNERABILITY in types
    assert RegressionType.LICENSE_VIOLATION in types
    assert RegressionType.BUILD_FAILURE in types
    assert RegressionType.NEW_ATTACK_PATH in types
    assert RegressionType.INCREASED_BLAST_RADIUS in types
    assert RegressionType.WORSE_REACHABILITY in types
    assert len(det_regs) == 6
