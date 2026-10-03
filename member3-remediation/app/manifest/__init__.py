"""Ecosystem manifest file modifiers."""

from app.manifest.base import BaseManifestModifier, ManifestEditResult
from app.manifest.npm import NpmManifestModifier
from app.manifest.python import PythonManifestModifier
from app.manifest.maven import MavenManifestModifier
from app.manifest.golang import GoManifestModifier
from app.manifest.cargo import CargoManifestModifier

__all__ = [
    "BaseManifestModifier",
    "ManifestEditResult",
    "NpmManifestModifier",
    "PythonManifestModifier",
    "MavenManifestModifier",
    "GoManifestModifier",
    "CargoManifestModifier",
]
