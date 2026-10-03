"""Go module manifest modifier (go.mod)."""

from __future__ import annotations

import re
from pathlib import Path
from app.manifest.base import BaseManifestModifier, ManifestEditResult


class GoManifestModifier(BaseManifestModifier):
    """Handles go.mod version upgrades and replace directives."""

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name == "go.mod"

    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        changes: list[str] = []
        modified = False

        # Normalize target version for Go (e.g. v1.2.3)
        v_target = target_version if target_version.startswith("v") else f"v{target_version}"

        # Match single-line require or inside require block
        req_pattern = re.compile(
            rf"^(\s*{re.escape(package_name)}\s+)(v[0-9A-Za-z\.\-\+]+)(.*)$",
            re.MULTILINE,
        )

        if req_pattern.search(content):
            def repl(m):
                old_ver = m.group(2)
                changes.append(f"Updated go.mod {package_name}: {old_ver} -> {v_target}")
                return f"{m.group(1)}{v_target}{m.group(3)}"

            new_content = req_pattern.sub(repl, content)
            modified = True
        else:
            # Append to require or replace block
            directive = f"\nreplace {package_name} => {package_name} {v_target}\n"
            new_content = content + directive
            changes.append(f"Added replace directive: {directive.strip()}")
            modified = True

        return ManifestEditResult(
            file_path="go.mod",
            modified=modified,
            original_content=content,
            updated_content=new_content,
            changes=changes,
        )
