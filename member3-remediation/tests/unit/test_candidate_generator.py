"""Unit tests for candidate generator and version utilities."""

from app.candidate.generator import CandidateGenerator
from app.candidate.version_utils import (
    classify_semver_jump,
    calculate_breaking_risk_score,
    parse_semver,
)
from app.models.domain import SemVerImpact, RemediationStrategy


def test_semver_parsing_and_classification():
    assert parse_semver("v1.2.3") == (1, 2, 3)
    assert parse_semver("2.25.0") == (2, 25, 0)
    assert classify_semver_jump("1.0.0", "1.0.1") == SemVerImpact.PATCH
    assert classify_semver_jump("1.0.0", "1.1.0") == SemVerImpact.MINOR
    assert classify_semver_jump("1.0.0", "2.0.0") == SemVerImpact.MAJOR


def test_candidate_generation_all_types():
    gen = CandidateGenerator()
    finding = {
        "id": "CVE-2023-32681",
        "package": "requests",
        "version": "2.25.0",
        "fixed_versions": ["2.31.0"],
        "is_transitive": True,
        "ecosystem": "pip",
        "replacement_package": "httpx",
        "replacement_version": "0.27.0",
        "source": "OWASP dep-scan",
    }

    cands = gen.generate_candidates_for_finding(finding, manifest_path="requirements.txt")
    assert len(cands) >= 3

    strategies = {c.strategy for c in cands}
    assert (
        RemediationStrategy.SAFE_PATCH in strategies
        or RemediationStrategy.MINOR_UPGRADE in strategies
        or RemediationStrategy.UPGRADE in strategies
    )
    assert RemediationStrategy.OVERRIDE in strategies
    assert RemediationStrategy.PIN in strategies
    assert RemediationStrategy.REPLACEMENT in strategies

    for c in cands:
        assert c.current_version == "2.25.0"
        assert c.finding_addressed != ""
        assert c.evidence_source == "OWASP dep-scan"
        assert 0.0 <= c.confidence <= 1.0


def test_unknown_target_version_handling():
    """When no evidence establishes a fixed version, target_version must be UNKNOWN."""
    gen = CandidateGenerator()
    finding = {
        "id": "CVE-9999-0001",
        "package": "unfixable-dep",
        "version": "1.0.0",
        "fixed_versions": [],  # No fix available
        "ecosystem": "npm",
    }

    cands = gen.generate_candidates_for_finding(finding, manifest_path="package.json")
    assert len(cands) == 1
    assert cands[0].target_version == "UNKNOWN"
    assert cands[0].strategy == RemediationStrategy.MITIGATION
