"""Rollback and backup management for FixPilot."""

from __future__ import annotations

import shutil
from pathlib import Path
from app.core.exceptions import RollbackError
from app.core.logging import get_logger

logger = get_logger("fixpilot_rollback")


class RollbackManager:
    """Manages creation and restoration of atomic manifest backups."""

    def create_backup(self, target_file: Path) -> Path:
        """Create timestamped .bak copy of target file."""
        if not target_file.exists():
            raise FileNotFoundError(f"Target file {target_file} does not exist for backup")

        backup_path = target_file.with_name(f"{target_file.name}.bak")
        shutil.copy2(target_file, backup_path)
        logger.info("backup_created", target=str(target_file), backup=str(backup_path))
        return backup_path

    def restore_backup(self, backup_file: Path, target_file: Path) -> bool:
        """Restore file from backup copy."""
        if not backup_file.exists():
            raise RollbackError(f"Backup file {backup_file} not found")

        try:
            shutil.copy2(backup_file, target_file)
            logger.info("backup_restored", target=str(target_file), backup=str(backup_file))
            return True
        except Exception as e:
            logger.error("rollback_failed", error=str(e))
            raise RollbackError(f"Failed to restore backup: {str(e)}") from e
