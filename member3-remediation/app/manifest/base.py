"""Base interface for ecosystem-aware manifest modifications."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from pydantic import BaseModel


class ManifestEditResult(BaseModel):
    """Outcome of modifying a manifest file."""
    file_path: str
    modified: bool
    original_content: str
    updated_content: str
    changes: list[str]


class BaseManifestModifier(ABC):
    """Abstract base class for modifying manifest files in different ecosystems."""

    @abstractmethod
    def can_handle(self, file_path: Path) -> bool:
        """Return True if this modifier supports the given file name or extension."""
        pass

    @abstractmethod
    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        """Apply candidate fix to manifest content and return edit result."""
        pass
