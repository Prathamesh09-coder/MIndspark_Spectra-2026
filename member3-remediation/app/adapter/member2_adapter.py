"""Member 2 -> Member 3 Remediation Adapter.

Consumes Member 2 findings and graph intelligence output without rebuilding
Attack Paths, Blast Radius, Choke Points, or canonical EvidenceGraph.
"""

from __future__ import annotations

from typing import Any
from app.core.logging import get_logger
from app.models.contract import Member2FindingContract, validate_member2_contract

logger = get_logger("adapter.member2")


class Member2RemediationAdapter:
    """Adapts Member 2 findings and intelligence outputs into formal Member 3 contracts."""

    def adapt_finding(
        self,
        finding: Any,
        intelligence: dict[str, Any] | None = None,
        expected_project_id: str | None = None,
        expected_scan_id: str | None = None,
    ) -> Member2FindingContract:
        """Transform a single Member 2 finding and its computed intelligence into a Member2FindingContract."""
        intelligence = intelligence or {}

        # 1. Extract finding attributes (handles Pydantic models or dicts)
        if hasattr(finding, "model_dump"):
            fdata = finding.model_dump()
        elif isinstance(finding, dict):
            fdata = dict(finding)
        else:
            fdata = {
                k: getattr(finding, k)
                for k in dir(finding)
                if not k.startswith("_") and not callable(getattr(finding, k))
            }

        project_id = fdata.get("project_id") or ""
        scan_id = fdata.get("scan_id") or ""
        finding_id = fdata.get("finding_id") or fdata.get("id") or ""
        vulnerability_id = fdata.get("vulnerability_id") or fdata.get("cve_id") or ""
        evidence_ids = list(fdata.get("evidence_ids") or [])
        package_name = fdata.get("package_name") or fdata.get("package") or ""
        package_version = fdata.get("package_version") or fdata.get("version") or ""
        purl = fdata.get("purl") or ""

        # Severity
        severity_val = fdata.get("severity", "MEDIUM")
        if hasattr(severity_val, "value"):
            severity_val = severity_val.value

        # Reachability
        reachability_val = fdata.get("reachability_status") or fdata.get("reachability", "UNKNOWN")
        if isinstance(reachability_val, dict):
            reachability_val = reachability_val.get("status", "UNKNOWN")
        elif hasattr(reachability_val, "value"):
            reachability_val = reachability_val.value

        fixed_versions = list(fdata.get("fixed_versions") or [])

        # 2. Extract Member 2 Graph Intelligence context (without recomputing)
        attack_paths = intelligence.get("attack_paths", fdata.get("attack_paths", []))
        attack_paths_count = len(attack_paths)

        blast_radius_obj = intelligence.get("blast_radius", fdata.get("blast_radius", {}))
        if isinstance(blast_radius_obj, dict):
            blast_radius_score = float(blast_radius_obj.get("score", 0.0))
        elif hasattr(blast_radius_obj, "score"):
            blast_radius_score = float(blast_radius_obj.score)
        else:
            blast_radius_score = float(fdata.get("blast_radius_score", 0.0))

        contextual_risk_obj = intelligence.get("contextual_risk", fdata.get("contextual_risk", {}))
        if isinstance(contextual_risk_obj, dict):
            contextual_risk_score = float(contextual_risk_obj.get("risk_score", 0.0))
        elif hasattr(contextual_risk_obj, "risk_score"):
            contextual_risk_score = float(contextual_risk_obj.risk_score)
        else:
            contextual_risk_score = float(fdata.get("contextual_risk_score", 0.0))

        is_transitive = bool(fdata.get("is_transitive", False))
        dependents_count = int(fdata.get("dependents_count", 1))
        source = str(fdata.get("source") or "Member2-Intelligence")
        ecosystem = str(fdata.get("ecosystem") or "")

        contract = Member2FindingContract(
            project_id=project_id,
            scan_id=scan_id,
            finding_id=finding_id,
            vulnerability_id=vulnerability_id,
            evidence_ids=evidence_ids,
            package_name=package_name,
            package_version=package_version,
            purl=purl,
            severity=str(severity_val),
            reachability_status=str(reachability_val),
            fixed_versions=fixed_versions,
            attack_paths_count=attack_paths_count,
            blast_radius_score=blast_radius_score,
            contextual_risk_score=contextual_risk_score,
            is_transitive=is_transitive,
            dependents_count=dependents_count,
            source=source,
            ecosystem=ecosystem,
        )

        return validate_member2_contract(
            contract,
            expected_project_id=expected_project_id,
            expected_scan_id=expected_scan_id,
        )

    def adapt_batch(
        self,
        findings: list[Any],
        intelligence_map: dict[str, Any] | None = None,
        expected_project_id: str | None = None,
        expected_scan_id: str | None = None,
    ) -> list[Member2FindingContract]:
        """Adapt a batch of Member 2 findings while strictly enforcing project and scan boundaries."""
        intelligence_map = intelligence_map or {}
        adapted_contracts: list[Member2FindingContract] = []

        for f in findings:
            fid = getattr(f, "finding_id", None) or (f.get("finding_id") or f.get("id") if isinstance(f, dict) else None)
            intel = intelligence_map.get(fid, {}) if fid else {}
            contract = self.adapt_finding(
                finding=f,
                intelligence=intel,
                expected_project_id=expected_project_id,
                expected_scan_id=expected_scan_id,
            )
            adapted_contracts.append(contract)

        return adapted_contracts
