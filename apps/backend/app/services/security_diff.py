"""Before/after security-state comparison helpers."""

from app.schemas.security_diff import (
    AttackPathDiff,
    DependencyDiff,
    DependencyVersionChange,
    LicenseDiff,
    RiskDiff,
    VulnerabilityDiff,
)
from app.schemas.security_state import (
    DependencyPackage,
    SecurityState,
    VulnerabilityFinding,
)


class BeforeAfterDiffService:
    """Compute supported portions of a before/after security diff."""

    def compare_dependencies(
        self, before: SecurityState, after: SecurityState
    ) -> DependencyDiff:
        before_by_identity = {
            _package_identity(package): package
            for package in before.dependencies.packages
        }
        after_by_identity = {
            _package_identity(package): package
            for package in after.dependencies.packages
        }

        before_ids = before_by_identity.keys()
        after_ids = after_by_identity.keys()
        added = [
            _as_dict(after_by_identity[identity])
            for identity in after_ids - before_ids
        ]
        removed = [
            _as_dict(before_by_identity[identity])
            for identity in before_ids - after_ids
        ]
        version_changes = [
            DependencyVersionChange(
                package_id=after_by_identity[identity].package_id,
                package=after_by_identity[identity].name,
                before=before_by_identity[identity].version,
                after=after_by_identity[identity].version,
            )
            for identity in before_ids & after_ids
            if before_by_identity[identity].version != after_by_identity[identity].version
        ]

        return DependencyDiff(
            added=added,
            removed=removed,
            version_changes=version_changes,
        )

    def compare_vulnerabilities(
        self, before: SecurityState, after: SecurityState
    ) -> VulnerabilityDiff:
        before_by_identity = {
            _vulnerability_identity(finding): finding
            for finding in before.vulnerabilities.findings
        }
        after_by_identity = {
            _vulnerability_identity(finding): finding
            for finding in after.vulnerabilities.findings
        }

        before_ids = before_by_identity.keys()
        after_ids = after_by_identity.keys()
        resolved_ids = (before_ids - after_ids) | {
            identity
            for identity, finding in after_by_identity.items()
            if finding.status == "RESOLVED"
        }
        new_ids = {
            identity
            for identity in after_ids - before_ids
            if identity not in resolved_ids
        }
        unchanged_ids = (before_ids & after_ids) - resolved_ids

        return VulnerabilityDiff(
            resolved=[
                _as_dict(
                    after_by_identity[identity]
                    if identity in after_by_identity
                    else before_by_identity[identity]
                )
                for identity in resolved_ids
            ],
            new=[_as_dict(after_by_identity[identity]) for identity in new_ids],
            unchanged=[_as_dict(after_by_identity[identity]) for identity in unchanged_ids],
        )

    def compare_attack_paths(
        self, before: SecurityState, after: SecurityState
    ) -> AttackPathDiff:
        before_by_id = {path.path_id: path for path in before.attack_paths.paths}
        after_by_id = {path.path_id: path for path in after.attack_paths.paths}
        return AttackPathDiff(
            added=[
                _as_dict(after_by_id[path_id])
                for path_id in after_by_id.keys() - before_by_id.keys()
            ],
            removed=[
                _as_dict(before_by_id[path_id])
                for path_id in before_by_id.keys() - after_by_id.keys()
            ],
        )

    def compare_licenses(self, before: SecurityState, after: SecurityState) -> LicenseDiff:
        before_by_package = {
            finding.package_id: finding for finding in before.licenses.findings
        }
        after_by_package = {
            finding.package_id: finding for finding in after.licenses.findings
        }
        before_ids = before_by_package.keys()
        after_ids = after_by_package.keys()

        new_issues = {
            package_id
            for package_id, finding in after_by_package.items()
            if finding.status == "NON_COMPLIANT"
            and (
                package_id not in before_by_package
                or before_by_package[package_id].status != "NON_COMPLIANT"
            )
        }
        resolved_issues = {
            package_id
            for package_id, finding in before_by_package.items()
            if finding.status == "NON_COMPLIANT"
            and (
                package_id not in after_by_package
                or after_by_package[package_id].status != "NON_COMPLIANT"
            )
        }
        changed = {
            package_id
            for package_id in before_ids & after_ids
            if package_id not in new_issues | resolved_issues
            and (before_by_package[package_id].license
            != after_by_package[package_id].license
            or before_by_package[package_id].status
            != after_by_package[package_id].status)
        }

        return LicenseDiff(
            new_issues=[_as_dict(after_by_package[package_id]) for package_id in new_issues],
            resolved_issues=[
                _as_dict(
                    after_by_package[package_id]
                    if package_id in after_by_package
                    else before_by_package[package_id]
                )
                for package_id in resolved_issues
            ],
            changed=[_as_dict(after_by_package[package_id]) for package_id in changed],
        )

    def compare_risk(self, before: SecurityState, after: SecurityState) -> RiskDiff:
        before_score = before.risk.overall
        after_score = after.risk.overall
        delta = (
            after_score - before_score
            if before_score is not None and after_score is not None
            else None
        )
        return RiskDiff(
            before=before_score,
            after=after_score,
            delta=delta,
            changed=delta is not None and delta != 0,
        )


def _package_identity(package: DependencyPackage) -> str:
    if package.purl:
        return _purl_without_version(package.purl)
    if package.package_id != f"{package.name}@{package.version}":
        return package.package_id
    return package.name.casefold()


def _vulnerability_identity(finding: VulnerabilityFinding) -> tuple[str, str]:
    return finding.vulnerability_id, finding.package_id


def _purl_without_version(purl: str) -> str:
    prefix, separator, suffix = purl.partition(":")
    if not separator:
        return purl
    body = suffix
    path_end = min(
        (position for position in (body.find("?"), body.find("#")) if position >= 0),
        default=len(body),
    )
    path, tail = body[:path_end], body[path_end:]
    slash = path.rfind("/")
    version_separator = path.rfind("@")
    if version_separator > slash:
        path = path[:version_separator]
    return f"{prefix}:{path}{tail}"


def _as_dict(model) -> dict:
    if hasattr(model, "model_dump"):
        return model.model_dump()
    return model.dict()
