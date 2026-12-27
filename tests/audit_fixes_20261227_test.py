#!/usr/bin/env python3
"""Source-level contract tests for 2026-12-27 IDH native audit fixes."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent


class TestIdhNativeAuditFixes20261227(unittest.TestCase):
    def test_dh_thunk_fixes(self):
        src = (ROOT / "src/core/dh_thunk.m").read_text(encoding="utf-8")
        self.assertIn("__attribute__((constructor))", src)
        self.assertIn("static void dh_self_image_init(void)", src)
        self.assertIn("static inline IMP dh_slot_imp(int i)", src)
        self.assertIn("method_setImplementation(m, dh_slot_imp(slot))", src)
        self.assertIn("ptrauth_strip((void *)method_getImplementation(m), ptrauth_key_function_pointer)", src)
        self.assertIn("dh_thunk_install_method_labeled", src)
        self.assertIn("atomic_load_explicit(&s->describe_max_bytes, memory_order_relaxed)", src)

    def test_dh_objc_ext_fixes(self):
        src = (ROOT / "src/core/dh_objc_ext.m").read_text(encoding="utf-8")
        self.assertIn("tc == '{' || tc == '(' || tc == '['", src)
        self.assertIn("BOOL isObjectReturn = (rc == '@' || rc == '#');", src)
        self.assertIn("if (isInit && receiver)", src)

    def test_dh_session_agent_fixes(self):
        src = (ROOT / "src/core/dh_session_agent.m").read_text(encoding="utf-8")
        self.assertIn("if (drained + 1 >= 6) break;", src)
        self.assertIn("BOOL isRequiredPG", src)
        self.assertIn("os_unfair_lock timerBurstLock", src)

    def test_analysis_and_qbdi_and_hooks_fixes(self):
        analysis = (ROOT / "src/core/analysis.m").read_text(encoding="utf-8")
        self.assertEqual(analysis.count("scan.result_limit_reached = 1;\n            scan.has_more = 1;") +
                         analysis.count("scan.result_limit_reached = 1;\n                scan.has_more = 1;") +
                         analysis.count("scan.result_limit_reached = 1;\n                    scan.has_more = 1;"), 5)

        hooks = (ROOT / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
        self.assertIn("dh_parse_thread_id_arg", hooks)
        self.assertIn("strtoull(c, &end, 0)", hooks)

        qbdi = (ROOT / "src/trace/qbdi_trace.m").read_text(encoding="utf-8")
        self.assertIn("@(ctx.skipped + ctx.count)", qbdi)
        self.assertIn("460u : 112u", qbdi)

    def test_behavior_hooks_and_daemon_and_http_fixes(self):
        hf = (ROOT / "src/hooks/behavior/hook_file.m").read_text(encoding="utf-8")
        self.assertIn("file_state_init();", hf)
        self.assertIn("int saved = errno;", hf)

        hn = (ROOT / "src/hooks/behavior/hook_network.m").read_text(encoding="utf-8")
        self.assertIn("if (i + 35 > n) return nil;", hn)

        hk = (ROOT / "src/hooks/behavior/hook_keychain.m").read_text(encoding="utf-8")
        self.assertIn("static _Thread_local int g_kc_internal;", hk)
        self.assertIn("CFGetTypeID(result) == CFArrayGetTypeID()", hk)

        apps = (ROOT / "daemon/idh_device_apps.m").read_text(encoding="utf-8")
        self.assertIn("NSISOLatin1StringEncoding", apps)
        self.assertIn("char tool[PATH_MAX];", apps)

        store = (ROOT / "daemon/idh_session_store.m").read_text(encoding="utf-8")
        self.assertIn("NSMutableOrderedSet", store)
        self.assertIn("useAgentSeq ? @0 : summary[@\"lastSeq\"]", store)

        health = (ROOT / "src/core/dh_health.c").read_text(encoding="utf-8")
        self.assertIn("char *dh_diag_dump_copy(int board)", health)

        http = (ROOT / "src/server/http_server.m").read_text(encoding="utf-8")
        self.assertIn("invalid content-length", http)


if __name__ == "__main__":
    unittest.main()
