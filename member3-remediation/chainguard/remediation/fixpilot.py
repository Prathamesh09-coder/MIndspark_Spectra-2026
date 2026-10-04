"""FixPilot patch application interface."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Sequence
from uuid import uuid4

from chainguard.remediation.models import (
    MinimalFixPlan,
    PatchApplyResult,
    PatchPreview,
    RemediationCandidate,
)


class FixPilot:
    """Canonical FixPilot patch application mechanism for Member 3 remediation."""

    def __init__(self, patcher=None) -> None:
        self.patcher = patcher

    def preview(
        self,
        project_dir: Path,
        target: RemediationCandidate | MinimalFixPlan | Sequence[RemediationCandidate],
    ) -> list[PatchPreview]:
        """Generate diff previews for candidate(s) or plan."""
        candidates = self._extract_candidates(target)
        project_path = Path(project_dir).resolve()
        previews: list[PatchPreview] = []

        for cand in candidates:
            target_files = self._find_target_manifests(project_path, cand)
            for tf in target_files:
                original_text = tf.read_text(encoding="utf-8")
                patched_text = self._apply_candidate_to_content(original_text, cand)
                if patched_text != original_text:
                    rel_path = str(tf.relative_to(project_path))
                    diff_lines = list(
                        difflib.unified_diff(
                            original_text.splitlines(keepends=True),
                            patched_text.splitlines(keepends=True),
                            fromfile=f"a/{rel_path}",
                            tofile=f"b/{rel_path}",
                        )
                    )
                    previews.append(
                        PatchPreview(
                            patch_id=f"patch-{cand.id}",
                            target_file=rel_path,
                            unified_diff="".join(diff_lines),
                            original_content=original_text,
                            patched_content=patched_text,
                            candidates_applied=[cand.id],
                        )
                    )

        return previews

    def apply(
        self,
        project_dir: Path,
        target: RemediationCandidate | MinimalFixPlan | Sequence[RemediationCandidate],
        create_backup: bool = True,
        verify_with_dep_scan: bool = False,
        expected_hashes: dict[str, str] | None = None,
        project_id: str = "default-project",
    ) -> list[PatchApplyResult]:
        """Apply candidate patches to workspace with optional backup."""
        candidates = self._extract_candidates(target)
        project_path = Path(project_dir).resolve()
        previews = self.preview(project_path, candidates)
        results: list[PatchApplyResult] = []

        for prev in previews:
            tf = (project_path / prev.target_file).resolve()
            if not tf.exists():
                continue

            backup_path_str = ""
            if create_backup:
                backup_file = tf.with_suffix(tf.suffix + f".bak-{uuid4().hex[:8]}")
                backup_file.write_text(prev.original_content, encoding="utf-8")
                backup_path_str = str(backup_file)

            tf.write_text(prev.patched_content, encoding="utf-8")
            results.append(
                PatchApplyResult(
                    patch_id=prev.patch_id,
                    target_file=prev.target_file,
                    backup_file_path=backup_path_str,
                    applied_at="",
                    verified=False,
                    verification_summary="Patch applied by FixPilot",
                    status="APPLIED",
                )
            )

        return results

    def _apply_candidate_to_content(self, content: str, cand: RemediationCandidate) -> str:
        pkg = re.escape(cand.package_name)
        old_v = re.escape(cand.current_version)
        new_v = cand.target_version

        # 1. pyproject.toml / requirements.txt / Pipfile style: package==old_version -> package==new_version
        pattern_eq = rf'({pkg}\s*(?:==|>=|<=|~=|\^)\s*["\']?){old_v}(["\']?)'
        if re.search(pattern_eq, content, flags=re.IGNORECASE):
            return re.sub(pattern_eq, rf'\g<1>{new_v}\g<2>', content, flags=re.IGNORECASE)

        # 2. package.json style: "package": "^old_version" -> "package": "^new_version"
        pattern_json = rf'("{pkg}"\s*:\s*"[\^~=]?){old_v}(")'
        if re.search(pattern_json, content, flags=re.IGNORECASE):
            return re.sub(pattern_json, rf'\g<1>{new_v}\g<2>', content, flags=re.IGNORECASE)

        # 3. Generic fallback replacement if old_version is isolated in same line as pkg
        lines = content.splitlines(keepends=True)
        updated_lines = []
        for line in lines:
            if cand.package_name.lower() in line.lower() and cand.current_version in line:
                line = line.replace(cand.current_version, cand.target_version)
            updated_lines.append(line)
        return "".join(updated_lines)

    def _find_target_manifests(self, project_path: Path, cand: RemediationCandidate) -> list[Path]:
        if cand.manifest_path:
            p = (project_path / cand.manifest_path).resolve()
            if p.is_file():
                return [p]

        candidates = [
            project_path / "pyproject.toml",
            project_path / "requirements.txt",
            project_path / "package.json",
            project_path / "pom.xml",
            project_path / "go.mod",
            project_path / "Cargo.toml",
        ]
        found = [p for p in candidates if p.is_file()]
        if not found:
            for p in project_path.rglob("*"):
                if p.is_file() and p.name in (
                    "pyproject.toml",
                    "requirements.txt",
                    "package.json",
                    "pom.xml",
                    "go.mod",
                    "Cargo.toml",
                ):
                    found.append(p)
        return found

    @staticmethod
    def _extract_candidates(
        target: RemediationCandidate | MinimalFixPlan | Sequence[RemediationCandidate],
    ) -> list[RemediationCandidate]:
        if isinstance(target, MinimalFixPlan):
            return list(target.recommended_candidates)
        if isinstance(target, RemediationCandidate):
            return [target]
        return list(target)
