"""Read the actual separately compiled capability sources for extraction fixtures.

This concatenation is test-only, never an Agent compilation strategy. Existing
fixtures still extract and execute exact production function bodies; assertions,
inputs and platform prerequisites are unchanged.
"""
from pathlib import Path


def capability_source_paths(root: Path):
    domains = root / "src/core/capabilities"
    return [domains / "dh_capability_common.h", root / "src/core/dh_capability_dispatch.m",
            *sorted(domains.glob("*.m"))]


def read_capability_source(root: Path):
    return "\n\n".join(path.read_text(encoding="utf-8") for path in capability_source_paths(root))
