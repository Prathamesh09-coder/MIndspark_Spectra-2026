"""Normalize OWASP scan JSON into the shared ChainGuard security state."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from app.schemas.security_state import (
    AttackPathsState,
    DependenciesState,
    DependencyPackage,
    EvidenceState,
    LicensesState,
    ReachabilityState,
    RiskState,
    SecurityState,
    VulnerabilitiesState,
    VulnerabilityFinding,
)


class OwaspNormalizer:
    @staticmethod
    def normalize(
        raw_result: dict[str, Any],
        *,
        project_id: str,
        scan_id: str,
        state_id: str | None = None,
        timestamp: datetime | None = None,
    ) -> SecurityState:
        if not isinstance(raw_result, dict):
            raise ValueError("OWASP scan result must be a JSON object")

        packages, package_index, incomplete = _normalize_packages(
            raw_result.get("dependencies", [])
        )
        findings, finding_incomplete = _normalize_findings(
            raw_result.get("vulnerabilities", []), package_index
        )
        incomplete = incomplete or finding_incomplete

        return SecurityState(
            state_id=state_id or str(uuid4()),
            scan_id=scan_id,
            project_id=project_id,
            timestamp=timestamp or datetime.now(timezone.utc),
            status="PARTIAL" if incomplete else "OK",
            dependencies=DependenciesState(
                total=len(packages),
                direct=sum(package.relationship == "DIRECT" for package in packages),
                transitive=sum(package.relationship == "TRANSITIVE" for package in packages),
                packages=packages,
            ),
            vulnerabilities=VulnerabilitiesState(total=len(findings), findings=findings),
            reachability=ReachabilityState(),
            attack_paths=AttackPathsState(),
            licenses=LicensesState(),
            risk=RiskState(),
            evidence=EvidenceState(source_scan_id=scan_id),
        )


def _normalize_packages(raw_packages: Any):
    if not isinstance(raw_packages, list):
        return [], {}, True
    packages: list[DependencyPackage] = []
    index: dict[tuple[str, str], str] = {}
    incomplete = False
    for item in raw_packages:
        if not isinstance(item, dict):
            incomplete = True
            continue
        name = _first(item, "name", "package", "component")
        version = _first(item, "version", "installed_version")
        if not name or not version:
            incomplete = True
            continue
        package_id = str(item.get("purl") or f"{name}@{version}")
        relationship = "DIRECT" if item.get("direct", True) else "TRANSITIVE"
        try:
            package = DependencyPackage(
                package_id=package_id,
                name=str(name),
                version=str(version),
                purl=item.get("purl"),
                relationship=relationship,
            )
        except (TypeError, ValueError):
            incomplete = True
            continue
        packages.append(package)
        index[(str(name).lower(), str(version))] = package_id
    return packages, index, incomplete


def _normalize_findings(raw_findings: Any, package_index: dict[tuple[str, str], str]):
    if not isinstance(raw_findings, list):
        return [], True
    findings: list[VulnerabilityFinding] = []
    incomplete = False
    for item in raw_findings:
        if not isinstance(item, dict):
            incomplete = True
            continue
        vulnerability_id = _first(item, "id", "vulnerability_id", "cve", "ghsa")
        package = _first(item, "package", "package_name", "component")
        version = _first(item, "version", "installed_version")
        severity = _first(item, "severity", "risk", default="UNKNOWN")
        if not vulnerability_id or not package or not version:
            incomplete = True
            continue

        package_id = str(
            item.get("purl")
            or package_index.get((str(package).lower(), str(version)))
            or f"{package}@{version}"
        )
        try:
            findings.append(
                VulnerabilityFinding(
                    vulnerability_id=str(vulnerability_id),
                    package_id=package_id,
                    package=str(package),
                    version=str(version),
                    severity=str(severity).upper(),
                    status=_normalize_status(item.get("status", item.get("state"))),
                    known_exploited=_known_exploited(item),
                    affected_versions=_string_values(
                        _first(item, "affected_versions", "affected", "vulnerable_versions")
                    ),
                    fixed_versions=_string_values(
                        _first(item, "fixed_versions", "fixed_version", "fixed")
                    ),
                )
            )
        except (TypeError, ValueError):
            incomplete = True
    return findings, incomplete


def _normalize_status(value: Any) -> str:
    normalized = str(value or "OPEN").strip().upper()
    aliases = {"ACTIVE": "OPEN", "AFFECTED": "OPEN", "FIXED": "RESOLVED"}
    normalized = aliases.get(normalized, normalized)
    return normalized if normalized in {"OPEN", "RESOLVED", "IGNORED", "UNKNOWN"} else "UNKNOWN"


def _known_exploited(item: dict[str, Any]) -> bool:
    value = item.get(
        "known_exploited",
        item.get("is_known_exploited", item.get("exploited", item.get("kev", False))),
    )
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "known_exploited"}
    return value is True or value == 1


def _first(source: dict[str, Any], *keys: str, default: Any = None) -> Any:
    for key in keys:
        value = source.get(key)
        if value is not None and value != "":
            return value
    return default


def _string_values(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float)):
        return [str(value)]
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    return []
