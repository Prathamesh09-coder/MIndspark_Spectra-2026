"""Rust / Cargo manifest modifier (Cargo.toml)."""

from __future__ import annotations

import re
from pathlib import Path
from app.manifest.base import BaseManifestModifier, ManifestEditResult


class CargoManifestModifier(BaseManifestModifier):
    """Handles Cargo.toml dependency version updates."""

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name == "Cargo.toml"

    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        changes: list[str] = []
        modified = False

        # Pattern 1: foo = "1.0.0"
        simple_pattern = re.compile(
            rf'^(\s*{re.escape(package_name)}\s*=\s*")[^"]+(")',
            re.MULTILINE,
        )
        # Pattern 2: foo = { version = "1.0.0", features = [...] }
        inline_table_pattern = re.compile(
            rf'^(\s*{re.escape(package_name)}\s*=\s*\{{.*?\bversion\s*=\s*")[^"]+(".*?\}})',
            re.MULTILINE,
        )

        if inline_table_pattern.search(content):
            new_content = inline_table_pattern.sub(rf'\g<1>{target_version}\g<2>', content)
            changes.append(f"Updated Cargo.toml {package_name} inline version to {target_version}")
            modified = True
        elif simple_pattern.search(content):
            new_content = simple_pattern.sub(rf'\g<1>{target_version}\g<2>', content)
            changes.append(f"Updated Cargo.toml {package_name} simple version to {target_version}")
            modified = True
        else:
            # Append under [dependencies]
            entry = f'{package_name} = "{target_version}"\n'
            if "[dependencies]" in content:
                new_content = content.replace("[dependencies]", f"[dependencies]\n{entry}", 1)
            else:
                new_content = content + f"\n[dependencies]\n{entry}"
            changes.append(f"Appended {package_name} to Cargo.toml dependencies")
            modified = True

        return ManifestEditResult(
            file_path="Cargo.toml",
            modified=modified,
            original_content=content,
            updated_content=new_content,
            changes=changes,
        )
