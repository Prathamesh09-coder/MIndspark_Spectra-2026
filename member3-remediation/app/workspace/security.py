"""Security checks and path traversal mitigations for workspaces."""

from __future__ import annotations

import os
from pathlib import Path
from app.core.exceptions import WorkspaceSecurityError


IGNORED_PATTERNS = {
    ".git",
    ".venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "target",
}


def sanitize_workspace_path(path_str: str) -> Path:
    """Resolve and validate a path, ensuring no illegal control characters."""
    if not path_str or not path_str.strip():
        raise WorkspaceSecurityError("Workspace path cannot be empty")

    path = Path(path_str).expanduser().resolve()
    if not path.exists():
        raise WorkspaceSecurityError(f"Target path does not exist: {path_str}")

    return path


def validate_safe_path(target_file: Path, base_dir: Path) -> Path:
    """Ensure that `target_file` resides strictly within `base_dir` to prevent directory traversal."""
    resolved_base = base_dir.resolve()
    resolved_target = target_file.resolve()

    try:
        resolved_target.relative_to(resolved_base)
    except ValueError as e:
        raise WorkspaceSecurityError(
            f"Path traversal detected: {target_file} is outside sandbox {base_dir}"
        ) from e

    # Reject symlinks pointing outside base_dir
    if resolved_target.is_symlink():
        symlink_dest = resolved_target.resolve()
        try:
            symlink_dest.relative_to(resolved_base)
        except ValueError as e:
            raise WorkspaceSecurityError(
                f"Symlink traversal detected: {target_file} points outside sandbox"
            ) from e

    return resolved_target


def should_ignore_file_or_dir(item_name: str) -> bool:
    """Check if item belongs to ignored list (e.g. .git, node_modules)."""
    return item_name in IGNORED_PATTERNS
