#!/usr/bin/env python3
"""Source-level regression checks for IDH Batch 2 VMP & describe_args fixes (2026-12-25)."""
from __future__ import annotations

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VmpBatch2SourceTests(unittest.TestCase):
    def test_dh_thunk_raises_collection_describe_caps(self) -> None:
        src = (ROOT / "src/core/dh_thunk.m").read_text(encoding="utf-8")
        self.assertIn("MIN(count, (NSUInteger)64)", src)
        self.assertIn("if (shown >= 64) break;", src)
        self.assertIn("MAX((NSUInteger)8192, MIN((NSUInteger)cap * 4, (NSUInteger)16384))", src)
        self.assertNotIn("if (joined.length > 2000)", src)

    def test_qbdi_live_supports_record_mem_and_only_at_pcs_preserving_entry_offset(self) -> None:
        hdr = (ROOT / "src/trace/qbdi_live.h").read_text(encoding="utf-8")
        src = (ROOT / "src/trace/qbdi_live.m").read_text(encoding="utf-8")
        self.assertIn("DHLiveArmVmp(", hdr)
        self.assertIn("DHLiveControlArmVmp(", hdr)
        self.assertIn('_Static_assert(offsetof(DHLiveSession,entry)==16,"assembly fallback entry layout");', src)
        self.assertIn("qbdi_recordMemoryAccess(s->vm, QBDI_MEMORY_READ_WRITE)", src)
        self.assertIn("qbdi_addCodeCB(s->vm, QBDI_POSTINST, live_instruction_post, s, 0)", src)
        self.assertIn("qbdi_getInstMemoryAccess(vm, &n)", src)
        self.assertIn("free(ma);", src)
        self.assertIn("s->onlyPcCount > 0", src)
        self.assertIn('row[@"mem"] = marr;', src)

    def test_qbdi_trace_supports_record_mem_and_only_at_pcs(self) -> None:
        hdr = (ROOT / "src/trace/qbdi_trace.h").read_text(encoding="utf-8")
        src = (ROOT / "src/trace/qbdi_trace.m").read_text(encoding="utf-8")
        self.assertIn("DHQBDITraceFunctionVmp(", hdr)
        self.assertIn("qbdi_recordMemoryAccess(vm, QBDI_MEMORY_READ_WRITE)", src)
        self.assertIn("qbdi_addCodeCB(vm, QBDI_POSTINST, dh_trace_post_cb, &ctx, 0)", src)
        self.assertIn("qbdi_getInstMemoryAccess(vm, &n)", src)
        self.assertIn("c->onlyPcCount > 0", src)
        self.assertIn("skipInsns > 5000000ULL", src)

    def test_capability_hooks_and_catalog_wire_record_mem_and_only_at_pcs(self) -> None:
        hooks = (ROOT / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
        cat = (ROOT / "src/core/capabilities/dh_capability_catalog.m").read_text(encoding="utf-8")
        self.assertIn('args[@"only_at_pcs"]', hooks)
        self.assertIn('args[@"record_mem"]', hooks)
        self.assertIn("DHLiveArmVmp(", hooks)
        self.assertIn("DHLiveControlArmVmp(", hooks)
        self.assertIn("DHQBDITraceFunctionVmp(", hooks)
        self.assertGreaterEqual(cat.count('@"only_at_pcs"'), 3)
        self.assertGreaterEqual(cat.count('@"record_mem"'), 3)


if __name__ == "__main__":
    unittest.main()
