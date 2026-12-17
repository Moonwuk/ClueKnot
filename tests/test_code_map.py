"""Run the same read-only inventory check as a contributor in a source checkout."""

import subprocess
import sys
from pathlib import Path


def test_code_map_matches_checkout():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-I", "scripts/code_map.py", "--check"],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
