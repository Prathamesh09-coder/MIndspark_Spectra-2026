"""Semantic versioning utilities and breaking change risk scoring."""

from __future__ import annotations

import re
from packaging.version import Version, InvalidVersion
from app.models.domain import SemVerImpact


def clean_version_str(ver_str: str) -> str:
    """Strip semver range specifiers and clean version."""
    if not ver_str:
        return "0.0.0"
    cleaned = re.sub(r"^[v\^~><=\s]+", "", ver_str.strip())
    # Strip build metadata or trailing commit hashes if any
    cleaned = re.sub(r"(\.dev\d+|\+.*)$", "", cleaned)
    return cleaned or "0.0.0"


def parse_semver(ver_str: str) -> tuple[int, int, int]:
    """Parse version into (major, minor, patch) integers."""
    clean = clean_version_str(ver_str)
    try:
        pv = Version(clean)
        major = pv.major if hasattr(pv, "major") else 0
        minor = pv.minor if hasattr(pv, "minor") else 0
        patch = pv.micro if hasattr(pv, "micro") else 0
        return (major, minor, patch)
    except InvalidVersion:
        # Fallback to regex numbers
        nums = re.findall(r"\d+", clean)
        major = int(nums[0]) if len(nums) > 0 else 0
        minor = int(nums[1]) if len(nums) > 1 else 0
        patch = int(nums[2]) if len(nums) > 2 else 0
        return (major, minor, patch)


def classify_semver_jump(current: str, target: str) -> SemVerImpact:
    """Classify the version difference into PATCH, MINOR, or MAJOR."""
    c_maj, c_min, c_pat = parse_semver(current)
    t_maj, t_min, t_pat = parse_semver(target)

    if t_maj > c_maj:
        return SemVerImpact.MAJOR
    if t_min > c_min:
        return SemVerImpact.MINOR
    if t_pat > c_pat:
        return SemVerImpact.PATCH

    return SemVerImpact.PATCH


def calculate_breaking_risk_score(
    current: str,
    target: str,
    is_transitive: bool = False,
    dependents_count: int = 1,
) -> tuple[float, list[str]]:
    """Compute breaking change risk score (0.0 to 1.0) and list contributing risk factors."""
    c_maj, c_min, c_pat = parse_semver(current)
    t_maj, t_min, t_pat = parse_semver(target)
    impact = classify_semver_jump(current, target)

    factors: list[str] = []
    base_score = 0.05

    if impact == SemVerImpact.MAJOR:
        major_diff = t_maj - c_maj
        base_score = min(0.70 + (major_diff * 0.1), 0.95)
        factors.append(f"Major version bump ({c_maj}.x -> {t_maj}.x) may introduce breaking API changes")
    elif impact == SemVerImpact.MINOR:
        minor_diff = t_min - c_min
        base_score = min(0.20 + (minor_diff * 0.05), 0.50)
        factors.append(f"Minor version bump ({c_maj}.{c_min} -> {t_maj}.{t_min}) introduces new features or deprecations")
    else:
        base_score = 0.08
        factors.append("Patch level upgrade: high backwards compatibility expected")

    if is_transitive:
        base_score = min(base_score + 0.15, 1.0)
        factors.append("Transitive dependency override requires runtime verification")

    if dependents_count > 3:
        base_score = min(base_score + 0.10, 1.0)
        factors.append(f"High blast radius: package is depended on by {dependents_count} modules")

    return round(base_score, 2), factors
