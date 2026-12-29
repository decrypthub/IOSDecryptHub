#!/usr/bin/env python3
"""Source-level & cross-language contract tests for 2026-12-29 IDH audit & architecture upgrades:
1. dh_objc_ext.m <-> dh_capability_catalog.m <-> cli/src/idh/application.py: exact 3-way SSOT parity
   on allowed objc_call typed-arg kinds, plus safe C-string/Class/raw-pointer marshalling.
2. dh_files.m: strips current App sandbox container prefix (/var/... and /private/var/...).
3. analysis.m: detects inline UDF/data words and PC-relative literal loads inside the 16-byte patch
   window as well as broadened x30 inline dispatchers (sxtw/ldrsw/xN).
4. dh_event.m + dh_thunk.{h,m} + dh_capability_{hooks,events,catalog}.m: stamps threadId,
   isMainThread, threadName, and dispatchQueue safely; evaluates hit-time thread/GCD-queue pool
   filters BEFORE libunwind; supports query_events thread_pools grouping.
"""
from __future__ import annotations

import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


class AuditFixes20261229Tests(unittest.TestCase):
    def test_objc_ext_unifies_typed_args_and_guards_plain_string_pointers(self) -> None:
        src = (ROOT / "src/core/dh_objc_ext.m").read_text(encoding="utf-8")
        for token in (
            '@"nsstring"',
            '@"cstr"',
            '@"nsdata"',
            '@"nsdata_b64"',
            '@"ptr"',
            '@"class"',
            "dh_cstr_buffer_for_string(",
            "dh_parse_strict_i64(",
            "dh_parse_strict_u64(",
            "dh_parse_strict_double(",
            "dh_parse_strict_bool(",
            "dh_parse_strict_hex_data(",
            "compare:@0",
            "refusing to marshal plain string to raw pointer parameter",
            "refusing to pass %@ to raw pointer parameter",
            "cannot pass typed cstr to Objective-C object parameter",
        ):
            self.assertIn(token, src, f"missing {token!r} in dh_objc_ext.m")
        self.assertIn("if (tc == '*')", src)
        self.assertIn("if (tc == '#')", src)
        self.assertIn("if (tc == '^')", src)

    def test_objc_typed_arg_kinds_three_way_ssot_parity(self) -> None:
        objc_src = (ROOT / "src/core/dh_objc_ext.m").read_text(encoding="utf-8")
        objc_kinds = set(re.findall(r'\[argType\s+isEqualToString:@"([a-z0-9_]+)"\]', objc_src))
        self.assertTrue(objc_kinds, "failed to extract argType literals from dh_objc_ext.m")

        app_py = (ROOT / "cli/src/idh/application.py").read_text(encoding="utf-8")
        tree = ast.parse(app_py)
        py_kinds: set[str] | None = None
        for node in tree.body:
            target_names: list[str] = []
            value_node: ast.AST | None = None
            if isinstance(node, ast.Assign):
                target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target_names = [node.target.id]
                value_node = node.value
            if "_OBJC_ALLOWED_TYPED_ARG_KINDS" in target_names and value_node is not None:
                if isinstance(value_node, ast.Call) and value_node.args:
                    value_node = value_node.args[0]
                py_kinds = set(ast.literal_eval(value_node))
                break
        self.assertIsNotNone(py_kinds, "_OBJC_ALLOWED_TYPED_ARG_KINDS not found in application.py")
        self.assertEqual(objc_kinds, py_kinds, "ObjC dh_objc_ext.m and Python CLI typed-arg kinds drifted")

        cat_src = (ROOT / "src/core/capabilities/dh_capability_catalog.m").read_text(encoding="utf-8")
        cat_match = re.search(r"typed descriptor \{type:'([a-z0-9_|]+)'", cat_src)
        self.assertIsNotNone(cat_match, "failed to extract objc_call typed descriptor enum from dh_capability_catalog.m")
        cat_kinds = set(cat_match.group(1).split("|"))
        self.assertEqual(objc_kinds, cat_kinds, "ObjC dh_objc_ext.m and dh_capability_catalog.m typed-arg kinds drifted")

    def test_dh_files_strips_current_container_prefix(self) -> None:
        src = (ROOT / "src/core/dh_files.m").read_text(encoding="utf-8")
        self.assertIn("dh_files_strip_container_prefix(", src)
        self.assertIn('@"/private"', src)
        self.assertIn("stringByResolvingSymlinksInPath", src)
        self.assertIn('[abs isEqualToString:root] && ![abs hasPrefix:rootSlash]', src)

    def test_analysis_vmp_hazard_catches_inline_udf_literal_and_x30_variants(self) -> None:
        src = (ROOT / "src/core/analysis.m").read_text(encoding="utf-8")
        for token in (
            "0x8B2043DEU",
            "0x8B20C3DEU",
            "0x8B0003DEU",
            "0xB8605BC0U",
            "0xB8A05BC0U",
            "0xD65F03C0U",
            "arm64_literal_ldr_target(",
            "inline UDF/data word",
            "PC-relative literal load",
            "inline UDF/offset-table words",
        ):
            self.assertIn(token, src, f"missing {token!r} in analysis.m")

    def test_event_stamping_and_hit_time_thread_pool_filtering(self) -> None:
        evt_src = (ROOT / "src/core/dh_event.m").read_text(encoding="utf-8")
        for token in (
            "dh_safe_utf8_cstr(",
            '@"threadId": @(tid)',
            '@"isMainThread": @(isMain)',
            '@"threadName": dh_safe_utf8_cstr(tname)',
            '@"dispatchQueue": dh_safe_utf8_cstr(qlabel)',
            "DISPATCH_CURRENT_QUEUE_LABEL",
        ):
            self.assertIn(token, evt_src, f"missing {token!r} in dh_event.m")

        thunk_src = (ROOT / "src/core/dh_thunk.m").read_text(encoding="utf-8")
        handler_slice = thunk_src[thunk_src.index("uint64_t dh_thunk_handler(") :]
        filter_pos = handler_slice.index("dh_hit_passes_thread_filter(")
        unwind_pos = handler_slice.index("dh_unwind_capture(")
        self.assertLess(
            filter_pos,
            unwind_pos,
            "hit-time thread/GCD-queue filter must execute BEFORE dh_unwind_capture to avoid VMP/UI unwind overhead",
        )
        self.assertIn("filtered_hits", thunk_src)

        events_src = (ROOT / "src/core/capabilities/dh_capability_events.m").read_text(encoding="utf-8")
        for token in (
            '@"exclude_main_thread"',
            '@"thread_name"',
            '@"dispatch_queue"',
            '@"group_by_thread"',
            '@"thread_pools"',
            "dh_summarize_event_thread_pools(",
        ):
            self.assertIn(token, events_src, f"missing {token!r} in dh_capability_events.m")

    def test_hooks_file_stays_within_domain_line_budget(self) -> None:
        hooks = (ROOT / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
        self.assertLessEqual(len(hooks.splitlines()), 900)

    def test_qbdi_live_frees_cancelled_buffers_and_evicts_old_sessions(self) -> None:
        live = (ROOT / "src/trace/qbdi_live.m").read_text(encoding="utf-8")
        for token in (
            "free_session_buffers(",
            "_Atomic unsigned readers;",
            "static uint64_t nextSessionId;",
            "retiredSessions[64]",
            "disarm_if_matches(",
            "cand->control.vmAbandoned",
            "atomic_fetch_add_explicit(&s->readers,1",
            "atomic_fetch_sub_explicit(&s->readers,1",
            "evictIdx",
        ):
            self.assertIn(token, live, f"missing {token!r} in qbdi_live.m")
        self.assertNotIn("free(evicted);", live, "evicted DHLiveSession header must use deferred retirement to avoid claim UAF")

    def test_inline_prologue_hazard_and_thread_filter_hot_update(self) -> None:
        analysis_h = (ROOT / "src/core/analysis.h").read_text(encoding="utf-8")
        analysis_m = (ROOT / "src/core/analysis.m").read_text(encoding="utf-8")
        hooks_m = (ROOT / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
        thunk_h = (ROOT / "src/core/dh_thunk.h").read_text(encoding="utf-8")
        thunk_m = (ROOT / "src/core/dh_thunk.m").read_text(encoding="utf-8")
        self.assertIn("analysis_check_inline_prologue_hazard(", analysis_h)
        self.assertIn("arm64_is_branch_island_veneer(", analysis_m)
        self.assertIn("arm64_is_adjacent_prologue(", analysis_m)
        self.assertIn("0xFFC07FFFU) == 0xA9807BFDU", analysis_m)
        self.assertIn("0xFFE003E0U) == 0xA9A003E0U", analysis_m)
        self.assertIn("0xD61F081FU", analysis_m)  # BRAAZ
        self.assertIn("0xD61F0C1FU", analysis_m)  # BRABZ
        self.assertIn("analysis_check_inline_prologue_hazard(", hooks_m)
        self.assertIn("has_exclude_main_thread", thunk_h)
        self.assertIn("has_thread_name", thunk_h)
        self.assertIn("has_exclude_thread_name", thunk_h)
        self.assertIn("thread_filter_seq", thunk_m)
        self.assertIn("DHFlowHasActiveScope(", thunk_m)
        self.assertIn("dh_thunk_early_post_guard(", thunk_m)
        self.assertIn("upd.has_exclude_main_thread", hooks_m)

    def test_daemon_workers_exceed_domain_request_budget(self) -> None:
        idhjd = (ROOT / "daemon/idhjd.m").read_text(encoding="utf-8")
        http_inc = (ROOT / "daemon/idh_http_listener.inc.m").read_text(encoding="utf-8")
        service = (ROOT / "daemon/idh_session_service.m").read_text(encoding="utf-8")
        self.assertIn("_domainRequests = dispatch_semaphore_create(8);", service)
        self.assertEqual(idhjd.count("dispatch_semaphore_create(16)"), 2, "serveMach and serve must reserve 16 workers for 8 domain calls + Agent heartbeats/results")
        self.assertIn("_workers = dispatch_semaphore_create(16);", http_inc)


if __name__ == "__main__":
    unittest.main()
