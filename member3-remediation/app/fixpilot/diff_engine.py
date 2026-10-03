"""Unified diff and patch generator for FixPilot with content hashing."""

from __future__ import annotations

import difflib
import hashlib
import uuid
from pathlib import Path
from app.models.domain import PatchPreview


class DiffEngine:
    """Computes unified diffs and previews between original and patched contents."""

    def generate_preview(
        self,
        target_file_path: str,
        original_content: str,
        patched_content: str,
        applied_candidate_ids: list[str] | None = None,
    ) -> PatchPreview:
        """Generate unified diff string and content hash formatted for FixPilot review."""
        orig_lines = original_content.splitlines(keepends=True)
        patched_lines = patched_content.splitlines(keepends=True)

        diff_generator = difflib.unified_diff(
            orig_lines,
            patched_lines,
            fromfile=f"a/{target_file_path}",
            tofile=f"b/{target_file_path}",
            lineterm="",
        )
        unified_diff_str = "\n".join(diff_generator)
        orig_hash = hashlib.sha256(original_content.encode("utf-8")).hexdigest()

        return PatchPreview(
            patch_id=f"patch-{uuid.uuid4().hex[:8]}",
            target_file=target_file_path,
            unified_diff=unified_diff_str,
            original_content=original_content,
            patched_content=patched_content,
            original_hash=orig_hash,
            candidates_applied=applied_candidate_ids or [],
        )
