import sys
from pathlib import Path

# Ensure workspace root is in sys.path when running pytest directly inside chainguard/
parent_dir = str(Path(__file__).resolve().parent.parent)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)
