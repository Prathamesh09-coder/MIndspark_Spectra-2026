import sys
from pathlib import Path

# Ensure workspace root (for chainguard package) and member directory are in sys.path
_repo_root = str(Path(__file__).resolve().parent.parent.parent)
_member_root = str(Path(__file__).resolve().parent.parent)
for _p in (_repo_root, _member_root):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from app.runtime import ChainGuardRuntimePipeline, execute_runtime_pipeline

__all__ = [
    "ChainGuardRuntimePipeline",
    "execute_runtime_pipeline",
]
