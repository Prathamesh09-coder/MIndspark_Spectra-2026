"""Python manifest modifier (requirements.txt, pyproject.toml)."""

from __future__ import annotations

import re
from pathlib import Path
from app.manifest.base import BaseManifestModifier, ManifestEditResult


class PythonManifestModifier(BaseManifestModifier):
    """Handles requirements.txt and pyproject.toml dependency upgrades."""

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name in ("requirements.txt", "pyproject.toml", "Pipfile") or file_path.name.endswith(".txt")

    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        changes: list[str] = []
        lines = content.splitlines(keepends=True)
        new_lines: list[str] = []
        modified = False

        # Regex for requirements.txt: e.g. "requests==2.25.1", "requests>=2.25.1", "requests~=2.25.0; sys_platform == 'win32'"
        # Normalized package name matching (dashes/underscores)
        norm_target_pkg = package_name.lower().replace("_", "-")
        pkg_pattern = re.compile(
            r"^([ \t]*)"
            r"([a-zA-Z0-9_\-\.]+)"
            r"([ \t]*(?:==|>=|<=|~=|>|<|!=)[ \t]*[^;#\n]+)?"
            r"([ \t]*;[ \t]*[^#\n]+)?"
            r"([ \t]*#.*)?$",
            re.IGNORECASE,
        )

        for line in lines:
            # Skip comments or empty lines
            if line.strip().startswith("#") or not line.strip():
                new_lines.append(line)
                continue

            match = pkg_pattern.match(line.rstrip("\r\n"))
            if match:
                prefix_ws, pkg, version_spec, marker, comment = match.groups()
                if pkg.lower().replace("_", "-") == norm_target_pkg:
                    marker_str = marker or ""
                    comment_str = comment or ""
                    new_spec = f">={target_version}"
                    new_line = f"{prefix_ws}{pkg}{new_spec}{marker_str}{comment_str}\n"
                    new_lines.append(new_line)
                    changes.append(f"Updated {pkg}: {version_spec or 'unpinned'} -> {new_spec}")
                    modified = True
                    continue

            new_lines.append(line)

        # If transitive or package was not found in requirements.txt, append constraint
        if not modified:
            entry = f"{package_name}>={target_version}  # remediated via ChainGuard\n"
            new_lines.append(entry)
            changes.append(f"Appended dependency constraint: {entry.strip()}")
            modified = True

        updated_content = "".join(new_lines)
        return ManifestEditResult(
            file_path="requirements.txt",
            modified=modified,
            original_content=content,
            updated_content=updated_content,
            changes=changes,
        )
