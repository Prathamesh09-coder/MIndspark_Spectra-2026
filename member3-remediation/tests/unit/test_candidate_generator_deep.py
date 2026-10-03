"""Deep validation tests for Candidate Generator across all 6 strategies, edge cases, and determinism."""

import pytest
from app.candidate.generator import CandidateGenerator
from app.models.domain import RemediationStrategy, SemVerImpact


def test_candidate_generator_all_six_strategies():
    gen = CandidateGenerator()

    # 1. UPGRADE / SAFE_PATCH
    f1 = {"id": "CVE-2023-01", "package": "requests", "version": "2.25.0", "fixed_versions": ["2.25.1"], "ecosystem": "pip"}
    c1 = gen.generate_candidates_for_finding(f1, manifest_path="requirements.txt")
    assert any(c.strategy == RemediationStrategy.SAFE_PATCH for c in c1)
    assert c1[0].confidence >= 0.90

    # 2. MINOR_UPGRADE
    f2 = {"id": "CVE-2023-02", "package": "requests", "version": "2.25.0", "fixed_versions": ["2.31.0"], "ecosystem": "pip"}
    c2 = gen.generate_candidates_for_finding(f2, manifest_path="requirements.txt")
    assert any(c.strategy == RemediationStrategy.MINOR_UPGRADE for c in c2)

    # 3. MAJOR_UPGRADE
    f3 = {"id": "CVE-2023-03", "package": "express", "version": "3.0.0", "fixed_versions": ["4.18.2"], "ecosystem": "npm"}
    c3 = gen.generate_candidates_for_finding(f3, manifest_path="package.json")
    assert any(c.strategy == RemediationStrategy.MAJOR_UPGRADE for c in c3)
    assert c3[0].breaking_change_risk_score >= 0.70

    # 4. OVERRIDE (transitive)
    f4 = {"id": "CVE-2023-04", "package": "qs", "version": "6.5.0", "fixed_versions": ["6.5.3"], "is_transitive": True, "ecosystem": "npm"}
    c4 = gen.generate_candidates_for_finding(f4, manifest_path="package.json")
    assert any(c.strategy == RemediationStrategy.OVERRIDE for c in c4)

    # 5. PIN
    f5 = {"id": "CVE-2023-05", "package": "urllib3", "version": "1.26.0", "fixed_versions": ["1.26.5"], "ecosystem": "pip"}
    c5 = gen.generate_candidates_for_finding(f5, manifest_path="requirements.txt")
    assert any(c.strategy == RemediationStrategy.PIN for c in c5)

    # 6. REPLACEMENT
    f6 = {
        "id": "CVE-2023-06",
        "package": "deprecated-lib",
        "version": "1.0.0",
        "fixed_versions": ["1.0.1"],
        "replacement_package": "modern-lib",
        "replacement_version": "2.0.0",
        "ecosystem": "npm",
    }
    c6 = gen.generate_candidates_for_finding(f6, manifest_path="package.json")
    assert any(c.strategy == RemediationStrategy.REPLACEMENT for c in c6)

    # 7. MITIGATION (No fixed version available -> UNKNOWN)
    f7 = {"id": "CVE-2023-07", "package": "unfixable-pkg", "version": "0.1.0", "fixed_versions": [], "ecosystem": "pip"}
    c7 = gen.generate_candidates_for_finding(f7, manifest_path="requirements.txt")
    assert len(c7) == 1
    assert c7[0].strategy == RemediationStrategy.MITIGATION
    assert c7[0].target_version == "UNKNOWN"
    assert "No upstream fixed version" in c7[0].risk_factors[0]


def test_candidate_generator_determinism():
    gen = CandidateGenerator()
    finding = {
        "id": "CVE-2023-32681",
        "package": "requests",
        "version": "2.25.0",
        "fixed_versions": ["2.31.0"],
        "is_transitive": False,
        "ecosystem": "pip",
    }

    # Run 10 times and verify core candidate attributes are identical
    results = [gen.generate_candidates_for_finding(finding, manifest_path="requirements.txt") for _ in range(10)]
    for r in results[1:]:
        assert len(r) == len(results[0])
        for i in range(len(r)):
            assert r[i].package_name == results[0][i].package_name
            assert r[i].target_version == results[0][i].target_version
            assert r[i].strategy == results[0][i].strategy
            assert r[i].breaking_change_risk_score == results[0][i].breaking_change_risk_score
