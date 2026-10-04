"""Remediation Simulator orchestrating isolated sandbox execution and comparison."""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.core.exceptions import SimulationExecutionError
from app.core.logging import get_logger
from app.db.session import get_remediation_db
from app.manifest.cargo import CargoManifestModifier
from app.manifest.golang import GoManifestModifier
from app.manifest.maven import MavenManifestModifier
from app.manifest.npm import NpmManifestModifier
from app.manifest.python import PythonManifestModifier
from app.models.domain import (
    RemediationCandidate,
    RemediationStrategy,
    SimulationResult,
)
from app.simulation.comparator import SimulationComparator
from app.simulation.runner import SimulationRunner
from app.workspace.manager import IsolatedWorkspaceManager

logger = get_logger("remediation_simulator")


class RemediationSimulator:
    """Orchestrates what-if remediation simulations in isolated sandboxes."""

    def __init__(self) -> None:
        self.workspace_mgr = IsolatedWorkspaceManager()
        self.runner = SimulationRunner()
        self.comparator = SimulationComparator()
        self.db = get_remediation_db()
        self.modifiers = [
            NpmManifestModifier(),
            PythonManifestModifier(),
            MavenManifestModifier(),
            GoManifestModifier(),
            CargoManifestModifier(),
        ]

    async def simulate(
        self,
        project_path: str,
        candidates: list[RemediationCandidate],
        run_dep_scan: bool = True,
        project_id: str = "default-project",
    ) -> SimulationResult:
        """Run full what-if simulation on an isolated clone of project_path."""
        sim_id = f"sim-{uuid.uuid4().hex[:8]}"
        base_scan_id = f"scan-base-{uuid.uuid4().hex[:6]}"
        sim_scan_id = f"scan-sim-{uuid.uuid4().hex[:6]}"
        start_time = time.monotonic()
        logs: list[str] = [f"Starting simulation {sim_id} for project {project_path}"]

        with self.workspace_mgr.create_sandbox(project_path) as ws:
            logs.append(f"Created isolated sandbox at {ws.temp_path}")

            # 1. Baseline scan with OWASP dep-scan
            if run_dep_scan:
                baseline_result = await self.runner.run_scan_on_directory(ws.temp_path, project_id=base_scan_id)
            else:
                baseline_result = {"success": True, "findings": [], "licenses": ["MIT"], "build_status": "PASS"}
            baseline_findings = baseline_result.get("findings", [])
            logs.append(f"Baseline scan found {len(baseline_findings)} vulnerabilities")

            # 2. Apply candidate modifications to manifest files
            applied: list[RemediationCandidate] = []
            for cand in candidates:
                success = self._apply_candidate_to_workspace(ws, cand, logs)
                if success:
                    applied.append(cand)

            logs.append(f"Successfully applied {len(applied)} of {len(candidates)} candidates in sandbox")

            # 3. Lockfile status determination
            lockfile_status = "UNKNOWN"
            if any(cand.ecosystem == "npm" for cand in applied):
                # If npm lockfile was updated or can be updated
                lockfile_status = "UNKNOWN"  # Package manager not executed in test sandbox

            # 4. Post-remediation scan with OWASP dep-scan
            if run_dep_scan:
                post_result = await self.runner.run_scan_on_directory(ws.temp_path, project_id=sim_scan_id)
            else:
                post_result = {"success": True, "findings": [], "licenses": ["MIT"], "build_status": "PASS"}
            post_findings = post_result.get("findings", [])
            logs.append(f"Post-remediation scan found {len(post_findings)} vulnerabilities")

            # 5. Compare results across vulnerabilities, licenses, attack paths, blast radius
            (
                resolved,
                regressions,
                persisting,
                detected_regressions,
                net_reduction,
                build_status,
                blast_radius_delta,
                attack_paths_delta,
                reachability_status,
            ) = self.comparator.compare(baseline_result, post_result)

            status = "SUCCESS"
            if detected_regressions:
                status = "REGRESSION"
                logs.append(f"Detected {len(detected_regressions)} regression(s) during simulation")
            elif build_status == "FAIL":
                status = "FAILED"

            logs.append(
                f"Delta: {len(resolved)} resolved, {len(regressions)} CVE regressions, "
                f"{len(persisting)} persisting. Net risk reduction: {net_reduction}%"
            )

        duration_ms = int((time.monotonic() - start_time) * 1000)

        result = SimulationResult(
            simulation_id=sim_id,
            project_id=project_id,
            project_path=project_path,
            baseline_scan_id=base_scan_id,
            simulation_scan_id=sim_scan_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            status=status,
            base_vulnerability_count=len(baseline_findings),
            post_vulnerability_count=len(post_findings),
            resolved_vulnerabilities=resolved,
            new_regressions=regressions,
            persisting_vulnerabilities=persisting,
            detected_regressions=detected_regressions,
            net_risk_reduction_score=net_reduction,
            applied_candidates=applied,
            lockfile_status=lockfile_status,
            build_status=build_status,
            license_status="VIOLATION" if any(r.regression_type.value == "license_violation" for r in detected_regressions) else "PASS",
            blast_radius_delta=blast_radius_delta,
            attack_paths_delta=attack_paths_delta,
            reachability_status=reachability_status,
            logs=logs,
            execution_duration_ms=duration_ms,
        )

        # Store simulation in SQLite
        self.db.store_simulation(result)
        return result

    def _apply_candidate_to_workspace(
        self,
        ws,
        cand: RemediationCandidate,
        logs: list[str],
    ) -> bool:
        """Find appropriate manifest modifier and update file inside workspace."""
        target_file_name = cand.manifest_path or self._default_manifest_for_ecosystem(cand.ecosystem)
        target_path = ws.get_file(target_file_name)

        if not target_path.exists():
            found = False
            for cand_path in ws.temp_path.rglob("*"):
                if cand_path.is_file() and any(m.can_handle(cand_path) for m in self.modifiers):
                    target_path = cand_path
                    target_file_name = str(cand_path.relative_to(ws.temp_path))
                    found = True
                    break
            if not found:
                logs.append(f"No manifest file found to apply {cand.package_name}")
                return False

        modifier = next((m for m in self.modifiers if m.can_handle(target_path)), None)
        if not modifier:
            logs.append(f"No manifest modifier found for {target_file_name}")
            return False

        try:
            content = target_path.read_text(encoding="utf-8")
            is_transitive = cand.strategy in (RemediationStrategy.OVERRIDE, RemediationStrategy.WORKAROUND_CONFIG)
            edit_res = modifier.apply_fix(
                content,
                cand.package_name,
                cand.target_version,
                is_transitive=is_transitive,
            )
            if edit_res.modified:
                ws.write_file(target_file_name, edit_res.updated_content)
                logs.extend(edit_res.changes)
                return True
        except Exception as e:
            logs.append(f"Failed to edit {target_file_name}: {str(e)}")

        return False

    def _default_manifest_for_ecosystem(self, ecosystem: str) -> str:
        eco = (ecosystem or "").lower()
        if "npm" in eco or "node" in eco:
            return "package.json"
        if "pip" in eco or "python" in eco:
            return "requirements.txt"
        if "maven" in eco or "java" in eco:
            return "pom.xml"
        if "go" in eco:
            return "go.mod"
        if "cargo" in eco or "rust" in eco:
            return "Cargo.toml"
        return "requirements.txt"
