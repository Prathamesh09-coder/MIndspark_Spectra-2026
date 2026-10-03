"""Node / NPM manifest modifier (package.json)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from app.manifest.base import BaseManifestModifier, ManifestEditResult


class NpmManifestModifier(BaseManifestModifier):
    """Handles package.json updates and overrides."""

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name in ("package.json", "package-lock.json")

    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        changes: list[str] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            # Fallback to regex replacement if invalid JSON or comments present
            return self._regex_replace(content, package_name, target_version)

        modified = False

        if not is_transitive:
            # Check dependencies, devDependencies, peerDependencies
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                if section in data and isinstance(data[section], dict):
                    if package_name in data[section]:
                        old_val = data[section][package_name]
                        # Preserve semver prefix (^ or ~ or >=) if present
                        prefix = ""
                        if old_val.startswith(("^", "~", ">=", "<=")):
                            prefix = re.match(r"^[\^~><=]+", old_val).group(0)
                        
                        new_val = f"{prefix}{target_version}"
                        data[section][package_name] = new_val
                        changes.append(f"Updated {section}.{package_name}: {old_val} -> {new_val}")
                        modified = True

        if is_transitive or not modified:
            # Add or update npm overrides
            if "overrides" not in data:
                data["overrides"] = {}
            
            old_override = data["overrides"].get(package_name)
            data["overrides"][package_name] = target_version
            changes.append(f"Set overrides.{package_name}: {old_override or 'none'} -> {target_version}")
            modified = True

        updated_content = json.dumps(data, indent=2) + "\n"
        return ManifestEditResult(
            file_path="package.json",
            modified=modified,
            original_content=content,
            updated_content=updated_content,
            changes=changes,
        )

    def _regex_replace(self, content: str, package_name: str, target_version: str) -> ManifestEditResult:
        pattern = re.compile(rf'("{re.escape(package_name)}"\s*:\s*")[^"]+(")')
        if pattern.search(content):
            new_content = pattern.sub(rf'\g<1>^{target_version}\g<2>', content)
            return ManifestEditResult(
                file_path="package.json",
                modified=True,
                original_content=content,
                updated_content=new_content,
                changes=[f"Regex replaced {package_name} -> {target_version}"],
            )
        return ManifestEditResult(
            file_path="package.json",
            modified=False,
            original_content=content,
            updated_content=content,
            changes=[],
        )
