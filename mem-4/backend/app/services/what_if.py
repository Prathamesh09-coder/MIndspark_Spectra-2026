"""Hypothetical analysis orchestration over existing security contracts."""

from __future__ import annotations

from typing import Protocol

from app.schemas.security_diff import ReachabilityDiff, SecurityStateDiff, VerificationChecks
from app.schemas.security_state import SecurityState
from app.services.regression import RegressionRules, RegressionService
from app.services.security_diff import BeforeAfterDiffService


class WhatIfUnavailable(RuntimeError):
    pass


class HypotheticalStateProvider(Protocol):
    def analyze(self, before: SecurityState, package: str, proposed_version: str) -> SecurityState: ...


class UnavailableHypotheticalStateProvider:
    def analyze(self, before: SecurityState, package: str, proposed_version: str) -> SecurityState:
        raise WhatIfUnavailable(
            "No analyzer supports hypothetical dependency versions. Configure a provider that can analyze the proposed dependency graph."
        )


class WhatIfService:
    def __init__(self, provider: HypotheticalStateProvider):
        self.provider = provider
        self.diff_service = BeforeAfterDiffService()
        self.regression_service = RegressionService(
            RegressionRules(build_failure=False, test_failure=False, owasp_failure=False)
        )

    def simulate(self, before: SecurityState, package: str, proposed_version: str) -> dict:
        if not package.strip() or not proposed_version.strip():
            raise ValueError("Package and proposed version are required")
        after = self.provider.analyze(before, package, proposed_version)
        if after.project_id != before.project_id:
            raise ValueError("Hypothetical analyzer returned a state for a different project")
        proposed = [
            item for item in after.dependencies.packages
            if item.name.casefold() == package.casefold()
        ]
        if not proposed or not any(item.version == proposed_version for item in proposed):
            raise ValueError("Hypothetical analyzer did not return the proposed package version")
        diff = SecurityStateDiff(
            before_state_id=before.state_id,
            after_state_id=after.state_id,
            dependencies=self.diff_service.compare_dependencies(before, after),
            vulnerabilities=self.diff_service.compare_vulnerabilities(before, after),
            reachability=ReachabilityDiff(),
            attack_paths=self.diff_service.compare_attack_paths(before, after),
            licenses=self.diff_service.compare_licenses(before, after),
            risk=self.diff_service.compare_risk(before, after),
            verification=VerificationChecks(build="NOT_RUN", tests="NOT_RUN", owasp_rescan="NOT_RUN"),
        )
        regressions = self.regression_service.detect(diff)
        regression_status = (
            "UNKNOWN"
            if before.status != "OK" or after.status != "OK"
            else "DETECTED" if regressions else "NONE_DETECTED"
        )
        return {
            "hypothetical": True,
            "verified": False,
            "package": package,
            "current_version": next(
                (item.version for item in before.dependencies.packages if item.name.casefold() == package.casefold()),
                None,
            ),
            "proposed_version": proposed_version,
            "diff": diff,
            "regressions": regressions,
            "regression_status": regression_status,
            "after_security_state": after,
        }
