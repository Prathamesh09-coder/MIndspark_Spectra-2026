"""FixPilot adapter wrapper that verifies reported patch effects on disk."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from app.schemas.scan import FixResult


class FixPilotService:
    def __init__(self, patch_provider, fix_details_provider, *, provider_name: str = "configured FixPilot adapter"):
        self.patch_provider = patch_provider
        self.fix_details_provider = fix_details_provider
        self.provider_name = provider_name

    def apply(self, project: Path, fix_id: str, vulnerability_id: str | None = None) -> FixResult:
        if not project.is_dir():
            raise ValueError("Project path must be an existing directory")
        try:
            fix = self.fix_details_provider.get(fix_id)
        except Exception as exc:
            return FixResult(
                fix_id=fix_id,
                adapter=self.provider_name,
                target_vulnerability_id=vulnerability_id,
                status="UNAVAILABLE",
                patch_applied=False,
                patch_summary="No FixPilot fix details are available for this fix ID.",
                error=str(exc),
            )
        before = _snapshot(project)
        try:
            adapter_claim = bool(self.patch_provider(project, fix_id))
            after = _snapshot(project)
        except Exception as exc:
            try:
                after = _snapshot(project)
                changed = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
            except OSError:
                changed = []
            return FixResult(
                fix_id=fix_id,
                adapter=self.provider_name,
                target_vulnerability_id=vulnerability_id,
                package=fix.package,
                original_version=fix.from_version,
                recommended_version=fix.to_version,
                status="ERROR",
                patch_applied=False,
                changed_files=changed,
                patch_summary="FixPilot adapter failed; any listed file changes are unverified and the fix is not marked applied.",
                error=str(exc),
            )
        changed = sorted(
            path for path in before.keys() | after.keys() if before.get(path) != after.get(path)
        )
        applied = adapter_claim and bool(changed)
        if applied:
            summary = f"FixPilot changed {len(changed)} file(s). Run chainguard verify to validate the remediation."
            status = "APPLIED"
        elif adapter_claim:
            summary = "The adapter reported success, but no project files changed; the fix is not marked applied."
            status = "NOT_APPLIED"
        else:
            summary = "FixPilot did not apply a patch. Run chainguard verify only after applying a fix."
            status = "NOT_APPLIED"
        return FixResult(
            fix_id=fix_id,
            adapter=self.provider_name,
            target_vulnerability_id=vulnerability_id,
            package=fix.package,
            original_version=fix.from_version,
            recommended_version=fix.to_version,
            status=status,
            patch_applied=applied,
            changed_files=changed,
            patch_summary=summary,
        )


def _snapshot(project: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for current, directories, files in os.walk(project, followlinks=False):
        directories[:] = [name for name in directories if not Path(current, name).is_symlink()]
        for name in files:
            path = Path(current, name)
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(project).as_posix()
            digest = hashlib.sha256()
            with path.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            result[relative] = digest.hexdigest()
    return result
