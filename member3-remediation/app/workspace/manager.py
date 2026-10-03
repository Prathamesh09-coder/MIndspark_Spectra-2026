"""Isolated Temporary Workspace Manager for Remediation Simulation."""

from __future__ import annotations

import os
import shutil
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Generator

from app.core.config import get_settings
from app.core.exceptions import WorkspaceSecurityError
from app.core.logging import get_logger
from app.workspace.security import (
    sanitize_workspace_path,
    validate_safe_path,
    should_ignore_file_or_dir,
)

logger = get_logger("workspace_manager")


class WorkspaceContext:
    """Represents an active isolated temporary workspace."""

    def __init__(self, workspace_id: str, original_path: Path, temp_path: Path) -> None:
        self.workspace_id = workspace_id
        self.original_path = original_path
        self.temp_path = temp_path

    def get_file(self, relative_path: str) -> Path:
        """Get validated safe path within the temporary workspace."""
        target = (self.temp_path / relative_path).resolve()
        return validate_safe_path(target, self.temp_path)

    def write_file(self, relative_path: str, content: str) -> Path:
        """Write content safely inside isolated workspace."""
        target = self.get_file(relative_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def read_file(self, relative_path: str) -> str:
        """Read content safely from isolated workspace."""
        target = self.get_file(relative_path)
        if not target.exists():
            raise FileNotFoundError(f"File not found in isolated workspace: {relative_path}")
        return target.read_text(encoding="utf-8")


class IsolatedWorkspaceManager:
    """Creates, monitors, and cleans up isolated project environments for what-if simulations."""

    def __init__(self, base_temp_dir: Path | None = None) -> None:
        settings = get_settings()
        self.base_temp_dir = base_temp_dir or settings.temp_workspace_base_dir
        self.base_temp_dir.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def create_sandbox(self, project_path_str: str) -> Generator[WorkspaceContext, None, None]:
        """Context manager: creates an isolated copy of project, yields context, and guarantees cleanup."""
        original_path = sanitize_workspace_path(project_path_str)
        workspace_id = f"sim-{uuid.uuid4().hex[:12]}"
        temp_dir = self.base_temp_dir / workspace_id

        logger.info(
            "creating_isolated_workspace",
            workspace_id=workspace_id,
            original_path=str(original_path),
            temp_path=str(temp_dir),
        )

        try:
            self._copy_project_tree(original_path, temp_dir)
            ctx = WorkspaceContext(
                workspace_id=workspace_id,
                original_path=original_path,
                temp_path=temp_dir,
            )
            yield ctx
        finally:
            logger.info("cleaning_up_isolated_workspace", workspace_id=workspace_id)
            if temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)

    def _copy_project_tree(self, src: Path, dst: Path) -> None:
        """Safely copy project files while skipping heavy build artifacts."""
        dst.mkdir(parents=True, exist_ok=True)

        if src.is_file():
            shutil.copy2(src, dst / src.name)
            return

        for root, dirs, files in os.walk(src):
            # Prune ignored directories in-place
            dirs[:] = [d for d in dirs if not should_ignore_file_or_dir(d)]

            rel_path = Path(root).relative_to(src)
            target_root = dst / rel_path
            target_root.mkdir(parents=True, exist_ok=True)

            for file_name in files:
                if should_ignore_file_or_dir(file_name):
                    continue
                src_file = Path(root) / file_name
                dst_file = target_root / file_name

                # Don't follow symlinks pointing outside src
                if src_file.is_symlink():
                    continue

                shutil.copy2(src_file, dst_file)
