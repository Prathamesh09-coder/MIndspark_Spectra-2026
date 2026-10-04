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
        incomplete = incomplete or finding_incomplete or not {
            "dependencies", "vulnerabilities"
        }.issubset(raw_result)

        attack_paths, attack_paths_incomplete = _normalize_attack_paths(
            raw_result.get("attack_paths"), package_index
        )
        licenses, licenses_incomplete = _normalize_licenses(
            raw_result.get("licenses"), package_index
        )
        risk, risk_incomplete = _normalize_risk(raw_result)
        incomplete = incomplete or attack_paths_incomplete or licenses_incomplete or risk_incomplete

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
            attack_paths=attack_paths,
            licenses=licenses,
            risk=risk,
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
        relationship_value = item.get("relationship")
        if relationship_value in {"DIRECT", "TRANSITIVE"}:
            relationship = relationship_value
        elif "direct" in item:
            relationship = "DIRECT" if item["direct"] else "TRANSITIVE"
        else:
            relationship = "UNKNOWN"
            incomplete = True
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
                    description=_first(item, "description", "summary"),
                    remediation=_first(item, "remediation", "recommended_action", "fix_recommendation"),
                    dependency_path=_string_values(item.get("dependency_path")),
                )
            )
        except (TypeError, ValueError):
            incomplete = True
    return findings, incomplete


def _normalize_attack_paths(raw_paths: Any, package_index: dict[tuple[str, str], str]):
    if raw_paths is None:
        return AttackPathsState(), True
    if not isinstance(raw_paths, list):
        return AttackPathsState(), True
    paths = []
    incomplete = False
    from app.schemas.security_state import AttackPath

    for index, item in enumerate(raw_paths):
        if not isinstance(item, dict):
            incomplete = True
            continue
        nodes = _string_values(item.get("nodes", item.get("dependency_path", [])))
        vulnerability_id = _first(item, "vulnerability_id")
        path_id = _first(item, "path_id", "id")
        if not path_id:
            incomplete = True
            continue
        paths.append(
            AttackPath(
                path_id=str(path_id or f"path-{index + 1}"),
                entry_point=_first(item, "entry_point"),
                nodes=nodes,
                vulnerability_id=str(vulnerability_id) if vulnerability_id else None,
                status=str(item.get("status", "UNKNOWN")),
            )
        )
    return AttackPathsState(status="AVAILABLE", total=len(paths), paths=paths), incomplete


def _normalize_licenses(raw_licenses: Any, package_index: dict[tuple[str, str], str]):
    if raw_licenses is None:
        return LicensesState(), True
    if not isinstance(raw_licenses, list):
        return LicensesState(), True
    from app.schemas.security_state import LicenseFinding

    findings = []
    incomplete = False
    statuses = []
    for item in raw_licenses:
        if not isinstance(item, dict):
            incomplete = True
            continue
        name = _first(item, "package", "package_name", "name")
        version = _first(item, "version", "installed_version")
        package_id = item.get("package_id") or item.get("purl")
        if not package_id and name:
            package_id = package_index.get((str(name).lower(), str(version or ""))) or f"{name}@{version or 'unknown'}"
        if not package_id:
            incomplete = True
            continue
        license_name = _first(item, "license", "name")
        status = str(item.get("status", "UNKNOWN")).upper()
        if status not in {"COMPLIANT", "NON_COMPLIANT", "UNKNOWN"}:
            status = "UNKNOWN"
        statuses.append(status)
        findings.append(LicenseFinding(package_id=str(package_id), license=license_name, status=status))
    overall = "NON_COMPLIANT" if "NON_COMPLIANT" in statuses else (
        "COMPLIANT" if statuses and all(value == "COMPLIANT" for value in statuses) else "UNKNOWN"
    )
    return LicensesState(status=overall, findings=findings), incomplete


def _normalize_risk(raw_result: dict[str, Any]):
    raw_risk = raw_result.get("risk")
    if isinstance(raw_risk, dict):
        overall = raw_risk.get("overall", raw_risk.get("score", raw_result.get("risk_score")))
        status = str(raw_risk.get("status", raw_result.get("risk_level", "UNKNOWN")))
        raw_findings = raw_risk.get("findings", [])
    else:
        overall = raw_result.get("risk_score")
        status = str(raw_result.get("risk_level", "UNKNOWN"))
        raw_findings = raw_result.get("risk_findings", [])
    if overall is not None and not isinstance(overall, (int, float)):
        return RiskState(), True
    if not isinstance(raw_findings, list):
        return RiskState(), True
    from app.schemas.security_state import RiskFinding

    findings = []
    incomplete = False
    for item in raw_findings:
        if not isinstance(item, dict) or not item.get("description"):
            incomplete = True
            continue
        findings.append(
            RiskFinding(
                package_id=item.get("package_id"),
                vulnerability_id=item.get("vulnerability_id"),
                severity=item.get("severity"),
                description=str(item["description"]),
            )
        )
    if overall is None or status == "UNKNOWN":
        incomplete = True
    return RiskState(status=status, overall=overall, findings=findings), incomplete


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
