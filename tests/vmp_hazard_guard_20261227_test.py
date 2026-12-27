#!/usr/bin/env python3
"""Source-level contract tests for IDH VMP x30-dispatcher hazard pre-flight guard (2026-12-27)."""
from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VmpHazardGuardTests(unittest.TestCase):
    def test_analysis_implements_x30_dispatcher_hazard_check(self) -> None:
        hdr = (ROOT / "src/core/analysis.h").read_text(encoding="utf-8")
        src = (ROOT / "src/core/analysis.m").read_text(encoding="utf-8")
        self.assertIn("analysis_check_vmp_dispatcher_hazard(", hdr)
        self.assertIn("analysis_check_vmp_dispatcher_hazard(", src)
        self.assertIn("0x8B2043DEU", src)
        self.assertIn("0xB8605BC0U", src)
        self.assertIn("0xD65F03C0U", src)

    def test_hooks_and_catalog_wire_allow_vmp_hazard_guard(self) -> None:
        hooks = (ROOT / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
        cat = (ROOT / "src/core/capabilities/dh_capability_catalog.m").read_text(encoding="utf-8")
        self.assertGreaterEqual(hooks.count("analysis_check_vmp_dispatcher_hazard("), 3)
        self.assertGreaterEqual(hooks.count('@"allow_vmp_hazard"'), 3)
        self.assertGreaterEqual(cat.count('@"allow_vmp_hazard"'), 3)


if __name__ == "__main__":
    unittest.main()
