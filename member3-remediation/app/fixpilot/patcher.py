"""FixPilot safe patch applicator with automatic backup, stale patch detection, and verification."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.core.exceptions import PatchApplicationError
from app.core.logging import get_logger
from app.db.session import get_remediation_db
from app.fixpilot.diff_engine import DiffEngine
from app.fixpilot.rollback import RollbackManager
from app.manifest.cargo import CargoManifestModifier
from app.manifest.golang import GoManifestModifier
from app.manifest.maven import MavenManifestModifier
from app.manifest.npm import NpmManifestModifier
from app.manifest.python import PythonManifestModifier
from app.models.domain import (
    PatchApplyResult,
    PatchPreview,
    RemediationCandidate,
    RemediationStrategy,
)
from app.simulation.runner import SimulationRunner

logger = get_logger("fixpilot_patcher")


class FixPatcher:
    """Safely applies candidate fixes to project manifests."""

    def __init__(self) -> None:
        self.diff_engine = DiffEngine()
        self.rollback_mgr = RollbackManager()
        self.runner = SimulationRunner()
        self.db = get_remediation_db()
        self.modifiers = [
            NpmManifestModifier(),
            PythonManifestModifier(),
            MavenManifestModifier(),
            GoManifestModifier(),
            CargoManifestModifier(),
        ]

    def preview_patch(
        self,
        project_dir: Path,
        candidates: list[RemediationCandidate],
    ) -> list[PatchPreview]:
        """Generate unified diff previews without modifying files on disk."""
        project_dir = Path(project_dir).resolve()
        previews: list[PatchPreview] = []
        files_to_candidates: dict[Path, list[RemediationCandidate]] = {}

        for cand in candidates:
            target_path = self._resolve_target_path(project_dir, cand)
            if target_path:
                files_to_candidates.setdefault(target_path, []).append(cand)

        for target_path, cands in files_to_candidates.items():
            modifier = next((m for m in self.modifiers if m.can_handle(target_path)), None)
            if not modifier:
                continue

            current_content = target_path.read_text(encoding="utf-8")
            working_content = current_content
            applied_ids: list[str] = []

            for cand in cands:
                is_transitive = cand.strategy in (RemediationStrategy.OVERRIDE, RemediationStrategy.WORKAROUND_CONFIG)
                res = modifier.apply_fix(
                    working_content,
                    cand.package_name,
                    cand.target_version,
                    is_transitive=is_transitive,
                )
                if res.modified:
                    working_content = res.updated_content
                    applied_ids.append(cand.id)

            if working_content != current_content:
                rel_name = str(target_path.relative_to(project_dir))
                preview = self.diff_engine.generate_preview(
                    target_file_path=rel_name,
                    original_content=current_content,
                    patched_content=working_content,
                    applied_candidate_ids=applied_ids,
                )
                previews.append(preview)

        return previews

    async def apply_patch(
        self,
        project_dir: Path,
        candidates: list[RemediationCandidate],
        create_backup: bool = True,
        verify_with_dep_scan: bool = False,
        expected_hashes: dict[str, str] | None = None,
        project_id: str = "default-project",
    ) -> list[PatchApplyResult]:
        """Apply patch to disk with backup creation, stale patch check, and optional verification."""
        project_dir = Path(project_dir).resolve()
        results: list[PatchApplyResult] = []
        previews = self.preview_patch(project_dir, candidates)

        for preview in previews:
            target_file = (project_dir / preview.target_file).resolve()
            if not target_file.exists():
                raise PatchApplicationError(f"Target manifest file does not exist: {target_file}")

            # 1. Stale Patch Protection Check
            current_raw = target_file.read_text(encoding="utf-8")
            current_hash = hashlib.sha256(current_raw.encode("utf-8")).hexdigest()

            if expected_hashes and preview.target_file in expected_hashes:
                exp_hash = expected_hashes[preview.target_file]
                if current_hash != exp_hash:
                    raise PatchApplicationError(
                        f"Stale patch detected for {preview.target_file}: file has been modified on disk since preview was generated."
                    )
            elif preview.original_hash and current_hash != preview.original_hash:
                raise PatchApplicationError(
                    f"Stale patch detected for {preview.target_file}: file on disk modified."
                )

            # 2. Backup
            backup_path_str = ""
            if create_backup:
                backup_path = self.rollback_mgr.create_backup(target_file)
                backup_path_str = str(backup_path)

            # 3. Write patch
            try:
                target_file.write_text(preview.patched_content, encoding="utf-8")
                logger.info("patch_applied", file=str(target_file))

                verified = False
                summary = "Patch written to disk."

                if verify_with_dep_scan:
                    scan_res = await self.runner.run_scan_on_directory(project_dir, project_id=f"verif-{project_id}")
                    verified = scan_res.get("success", False)
                    summary = "Verification completed with OWASP dep-scan."

                apply_record = PatchApplyResult(
                    patch_id=preview.patch_id,
                    target_file=preview.target_file,
                    backup_file_path=backup_path_str,
                    applied_at=datetime.now(timezone.utc).isoformat(),
                    verified=verified,
                    verification_summary=summary,
                    status="APPLIED",
                )
                self.db.store_patch(apply_record, project_id=project_id)
                results.append(apply_record)
            except Exception as e:
                logger.error("failed_to_apply_patch", error=str(e))
                if backup_path_str and Path(backup_path_str).exists():
                    self.rollback_mgr.restore_backup(Path(backup_path_str), target_file)
                raise PatchApplicationError(f"Failed to apply patch: {str(e)}") from e

        return results

    def _resolve_target_path(self, project_dir: Path, cand: RemediationCandidate) -> Path | None:
        """Find matching manifest file in project."""
        if cand.manifest_path:
            p = (project_dir / cand.manifest_path).resolve()
            if p.exists():
                return p

        for p in project_dir.rglob("*"):
            if p.is_file() and any(m.can_handle(p) for m in self.modifiers):
                return p

        return None
