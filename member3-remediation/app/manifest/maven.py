"""Java / Maven manifest modifier (pom.xml)."""

from __future__ import annotations

import re
from pathlib import Path
from app.manifest.base import BaseManifestModifier, ManifestEditResult


class MavenManifestModifier(BaseManifestModifier):
    """Handles pom.xml version updates and dependencyManagement additions."""

    def can_handle(self, file_path: Path) -> bool:
        return file_path.name == "pom.xml"

    def apply_fix(
        self,
        content: str,
        package_name: str,
        target_version: str,
        is_transitive: bool = False,
    ) -> ManifestEditResult:
        changes: list[str] = []
        modified = False

        # Support package_name as "groupId:artifactId" or just "artifactId"
        if ":" in package_name:
            group_id, artifact_id = package_name.split(":", 1)
        else:
            group_id = None
            artifact_id = package_name

        # Match <dependency> block with artifactId
        if group_id:
            dep_pattern = re.compile(
                rf"(<dependency>[\s\S]*?<groupId>\s*{re.escape(group_id)}\s*</groupId>[\s\S]*?<artifactId>\s*{re.escape(artifact_id)}\s*</artifactId>[\s\S]*?<version>)(.*?)(</version>[\s\S]*?</dependency>)",
                re.MULTILINE,
            )
        else:
            dep_pattern = re.compile(
                rf"(<dependency>[\s\S]*?<artifactId>\s*{re.escape(artifact_id)}\s*</artifactId>[\s\S]*?<version>)(.*?)(</version>[\s\S]*?</dependency>)",
                re.MULTILINE,
            )

        if dep_pattern.search(content):
            def repl(m):
                old_ver = m.group(2).strip()
                changes.append(f"Updated pom.xml {package_name}: {old_ver} -> {target_version}")
                return f"{m.group(1)}{target_version}{m.group(3)}"

            new_content = dep_pattern.sub(repl, content)
            modified = True
            return ManifestEditResult(
                file_path="pom.xml",
                modified=modified,
                original_content=content,
                updated_content=new_content,
                changes=changes,
            )

        # If not found directly or transitive, add dependencyManagement or direct dependency
        grp = group_id or "org.example"
        insert_block = f"""
    <dependency>
      <groupId>{grp}</groupId>
      <artifactId>{artifact_id}</artifactId>
      <version>{target_version}</version>
    </dependency>"""

        if "</dependencies>" in content:
            new_content = content.replace("</dependencies>", f"{insert_block}\n  </dependencies>", 1)
            changes.append(f"Injected dependency {package_name}:{target_version} into pom.xml")
            modified = True
        elif "</project>" in content:
            new_content = content.replace("</project>", f"  <dependencies>{insert_block}\n  </dependencies>\n</project>", 1)
            changes.append(f"Created dependencies block with {package_name}:{target_version} in pom.xml")
            modified = True
        else:
            new_content = content

        return ManifestEditResult(
            file_path="pom.xml",
            modified=modified,
            original_content=content,
            updated_content=new_content,
            changes=changes,
        )
