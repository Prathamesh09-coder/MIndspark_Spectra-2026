import os
import hashlib
from typing import List, Tuple
from chainguard.models import ProjectMetadata

IGNORED_DIRS = {
    ".git",
    ".svn",
    ".hg",
    "node_modules",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "build",
    "dist",
    "target",
    "out",
    "bin",
    "obj",
    ".idea",
    ".vscode",
    "coverage",
}

ECOSYSTEM_MAPPINGS = {
    "python": {
        "manifests": ["requirements.txt", "Pipfile", "pyproject.toml", "setup.py"],
        "lockfiles": ["Pipfile.lock", "poetry.lock"],
        "extensions": [".py"],
    },
    "npm": {
        "manifests": ["package.json"],
        "lockfiles": ["package-lock.json", "yarn.lock", "pnpm-lock.yaml"],
        "extensions": [".js", ".ts", ".jsx", ".tsx"],
    },
    "java": {
        "manifests": ["pom.xml", "build.gradle", "build.gradle.kts"],
        "lockfiles": [],
        "extensions": [".java", ".kt", ".scala"],
    },
    "go": {
        "manifests": ["go.mod"],
        "lockfiles": ["go.sum"],
        "extensions": [".go"],
    },
    "ruby": {
        "manifests": ["Gemfile"],
        "lockfiles": ["Gemfile.lock"],
        "extensions": [".rb"],
    },
    "rust": {
        "manifests": ["Cargo.toml"],
        "lockfiles": ["Cargo.lock"],
        "extensions": [".rs"],
    },
    "php": {
        "manifests": ["composer.json"],
        "lockfiles": ["composer.lock"],
        "extensions": [".php"],
    },
    "dotnet": {
        "manifests": ["packages.config"],
        "lockfiles": ["packages.lock.json"],
        "extensions": [".cs", ".csproj", ".fsproj"],
    }
}

def generate_identifier(path: str) -> str:
    """Generate a stable identifier for a project path."""
    return hashlib.sha256(os.path.realpath(path).encode('utf-8')).hexdigest()[:12]

def ingest_project(project_path: str) -> ProjectMetadata:
    """
    Recursively inspects the project safely.
    Detects ecosystems, manifests, lockfiles, and source files.
    """
    if not os.path.isdir(project_path):
        raise ValueError(f"Invalid project path: {project_path}")

    # Use realpath to resolve symlinks and establish strict boundaries
    abs_project_path = os.path.realpath(project_path)
    
    # Identify ChainGuard installation directory to prevent self-scanning
    chainguard_install_dir = os.path.dirname(os.path.realpath(__file__))
    
    found_manifests = []
    found_lockfiles = []
    found_sources = []
    ecosystems_found = set()
    
    # Track extensions globally mapped to ecosystems
    ext_to_ecosystem = {}
    manifest_to_ecosystem = {}
    lockfile_to_ecosystem = {}
    
    for eco, data in ECOSYSTEM_MAPPINGS.items():
        for ext in data["extensions"]:
            ext_to_ecosystem[ext] = eco
        for m in data["manifests"]:
            manifest_to_ecosystem[m] = eco
        for l in data["lockfiles"]:
            lockfile_to_ecosystem[l] = eco
            
    # Include csproj dynamically for dotnet
    def is_dotnet_manifest(filename):
        return filename.endswith(".csproj") or filename.endswith(".fsproj")
    
    for root, dirs, files in os.walk(abs_project_path):
        abs_root = os.path.realpath(root)
        
        # Enforce strict boundary: do not traverse outside the explicit project root
        if not abs_root.startswith(abs_project_path):
            dirs[:] = []
            continue

        # Modify dirs in-place to prune ignored directories and self-scan
        filtered_dirs = []
        for d in dirs:
            if d in IGNORED_DIRS or d.startswith('.'):
                continue
                
            abs_d = os.path.realpath(os.path.join(abs_root, d))
            # Never scan ChainGuard installation directory
            if abs_d == chainguard_install_dir:
                continue
                
            filtered_dirs.append(d)
            
        dirs[:] = filtered_dirs
        
        rel_root = os.path.relpath(root, abs_project_path)
        if rel_root == ".":
            rel_root = ""
            
        for file in files:
            # Avoid hidden files, but maybe allow some if needed (.env shouldn't be included)
            if file.startswith('.') and file not in ECOSYSTEM_MAPPINGS.get("npm", {}).get("manifests", []):
                continue
                
            rel_path = os.path.join(rel_root, file).replace("\\", "/")
            
            # Check manifests
            if file in manifest_to_ecosystem:
                found_manifests.append(rel_path)
                ecosystems_found.add(manifest_to_ecosystem[file])
            elif is_dotnet_manifest(file):
                found_manifests.append(rel_path)
                ecosystems_found.add("dotnet")
                
            # Check lockfiles
            elif file in lockfile_to_ecosystem:
                found_lockfiles.append(rel_path)
                ecosystems_found.add(lockfile_to_ecosystem[file])
                
            # Check sources
            else:
                _, ext = os.path.splitext(file)
                if ext in ext_to_ecosystem:
                    found_sources.append(rel_path)
                    ecosystems_found.add(ext_to_ecosystem[ext])

    from chainguard.status import AnalysisStatus, StatusCode
    
    # Project detection is OK since we got this far
    project_status = AnalysisStatus(StatusCode.OK, reason="Project path validated and traversed")
    
    # Ecosystem detection status
    if ecosystems_found:
        eco_status = AnalysisStatus(StatusCode.OK, reason=f"Detected {len(ecosystems_found)} ecosystem(s)")
    else:
        eco_status = AnalysisStatus(StatusCode.UNAVAILABLE, reason="No known ecosystems detected in source files")
        
    # Manifest status
    if found_manifests:
        manifest_status = AnalysisStatus(StatusCode.OK, reason=f"Found {len(found_manifests)} manifest(s)")
    else:
        manifest_status = AnalysisStatus(StatusCode.UNAVAILABLE, reason="No manifests found")
        
    # Lockfile status
    if found_lockfiles:
        lockfile_status = AnalysisStatus(StatusCode.OK, reason=f"Found {len(found_lockfiles)} lockfile(s)")
    else:
        lockfile_status = AnalysisStatus(StatusCode.UNAVAILABLE, reason="no lockfile discovered")

    return ProjectMetadata(
        identifier=generate_identifier(abs_project_path),
        path=abs_project_path,
        ecosystems=sorted(list(ecosystems_found)),
        manifests=sorted(found_manifests),
        lockfiles=sorted(found_lockfiles),
        source_files=sorted(found_sources),
        project_detection_status=project_status,
        ecosystem_detection_status=eco_status,
        manifest_discovery_status=manifest_status,
        lockfile_discovery_status=lockfile_status,
    )
