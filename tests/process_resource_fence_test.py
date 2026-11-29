"""Run the shared real-TCP fixture for every process resource plus original Dump."""
from pathlib import Path
import subprocess
import sys

raise SystemExit(subprocess.run([
    sys.executable, "-B", str(Path(__file__).with_name("dump_source_fence_test.py")),
    "--resources",
]).returncode)
