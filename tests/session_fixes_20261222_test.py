"""Source/contract regression checks for 2026-12-22 real-session native fixes."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
failures = []
checks = 0


def check(label: str, cond: bool) -> None:
    global checks
    checks += 1
    print(("PASS: " if cond else "FAIL: ") + label)
    if not cond:
        failures.append(label)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


unwind_h = read("src/core/dh_unwind.h")
unwind_m = read("src/core/dh_unwind.m")
thunk_h = read("src/core/dh_thunk.h")
thunk_m = read("src/core/dh_thunk.m")
objc_ext_m = read("src/core/dh_objc_ext.m")
cap_objc_m = read("src/core/capabilities/dh_capability_objc.m")
cap_hooks_m = read("src/core/capabilities/dh_capability_hooks.m")
cap_events_m = read("src/core/capabilities/dh_capability_events.m")
catalog_m = read("src/core/capabilities/dh_capability_catalog.m")
qbdi_live_m = read("src/trace/qbdi_live.m")
qbdi_trace_m = read("src/trace/qbdi_trace.m")
agent_m = read("src/core/dh_session_agent.m")
cli_py = read("cli/src/idh/cli.py")

# P0-1: libunwind frame safety guard + enabled-before-unwind + capture_callstack:false
check("P0-1: dh_unwind defines unsafe-frame and skipped stop reasons",
      "DH_UNWIND_UNSAFE_FRAME" in unwind_h and "DH_UNWIND_SKIPPED" in unwind_h
      and "unsafe-frame-pointer-or-stack" in unwind_m and "skipped-by-option" in unwind_m)
guard_pos = unwind_m.find("arm64_step_frame_safe(&info")
step_pos = unwind_m.find("int step=stepCursor(cursor);")
check("P0-1: walk_cursor runs arm64_step_frame_safe before stepCursor",
      0 < guard_pos < step_pos)

handler_body = thunk_m[thunk_m.find("uint64_t dh_thunk_handler("):thunk_m.find("void dh_thunk_post_handler(")]
enabled_pos = handler_body.find("if (!atomic_load_explicit(&s->enabled")
unwind_pos = handler_body.find("dh_unwind_capture(")
check("P0-1: dh_thunk_handler checks s->enabled BEFORE calling dh_unwind_capture",
      0 < enabled_pos < unwind_pos)
check("P0-1: capture_callstack:false option wired through thunk, hooks, live trace, and catalog",
      "disable_callstack" in thunk_h
      and "capture_callstack" in cap_hooks_m
      and "captureCallstack" in qbdi_live_m
      and '@"capture_callstack"' in catalog_m)

# P0-2: Zero runtime objc_copyClassList() calls anywhere under src/
copy_class_hits = []
for src_file in (ROOT / "src").rglob("*.m"):
    text = src_file.read_text(encoding="utf-8", errors="replace")
    # Strip single-line comments before checking calls
    code_only = re.sub(r"//.*", "", text)
    if "objc_copyClassList(" in code_only:
        copy_class_hits.append(str(src_file.relative_to(ROOT)))
check(f"P0-2: zero runtime objc_copyClassList() calls under src/ (found={copy_class_hits})",
      len(copy_class_hits) == 0)
check("P0-2: find_objc_methods enumerates via objc_copyClassNamesForImage",
      "objc_copyClassNamesForImage" in cap_objc_m)

# P0-3 / P1: CLI stdin UTF-8 + export _print_json
check("P0-3: cli.py reconfigures stdin/stdout/stderr to UTF-8 and uses _print_json in export",
      "for stream in (sys.stdin, sys.stdout, sys.stderr):" in cli_py
      and "print(json.dumps(result, ensure_ascii=False, indent=2))" not in cli_py)

# P0-4: Archive payload limit raised from 256 to 4096
check("P0-4: dh_session_agent archive inputHex/outputHex cap raised to 4096",
      "MIN(entry.input.length, 4096)" in agent_m
      and "MIN(entry.output.length, 4096)" in agent_m)

# P0-5: QBDI Trace limits, skip_insns, record_simd, sret_size/x8, record_regs, limit 1024
check("P0-5: qbdi_live supports 65536 max_insns, skip_insns, record_simd, and 1024 page limit",
      "#define DH_LIVE_MAX_INSNS 65536u" in qbdi_live_m
      and "s->skipInsns" in qbdi_live_m
      and "s->simdRecords" in qbdi_live_m
      and "MIN(MAX(limit,1),1024)" in qbdi_live_m)
check("P0-5: qbdi_trace supports 65536 max_insns, sret_size (x8), skip_insns, and record_regs",
      "if (maxInsns > 65536) maxInsns = 65536;" in qbdi_trace_m
      and "gpr->x8 = (rword)(uintptr_t)sretBuf.mutableBytes;" in qbdi_trace_m
      and '"sretHex"' in qbdi_trace_m
      and "x0_x15" in qbdi_trace_m)

# P1-1: objc_call 24 args + extend_handle + handle_expires_at_ms; wait_events event_passes_context; alias normalization
check("P1-1: objc_call supports up to 24 arguments, extend_handle, and handle_expires_at_ms",
      "#define DH_OBJC_CALL_MAX_ARGS 24" in objc_ext_m
      and "extend_handle" in objc_ext_m
      and "handle_expires_at_ms" in objc_ext_m
      and "belongs to an old process generation" in objc_ext_m)
wait_body = cap_events_m[cap_events_m.find("tool_wait_events("):cap_events_m.find("tool_correlate_request(")]
check("P1-1: wait_events applies event_passes_context and get_event hints stored archive",
      "event_passes_context(e, args)" in wait_body
      and "category_from_value" in cap_events_m
      and "read_app_events or idh_export_events" in cap_events_m)
check("P1-1: dh_session_agent normalizes traceId, integer category, and extra process_generation",
      'filled[@"trace_id"] = args[@"traceId"]' in agent_m
      and 'removeObjectForKey:@"process_generation"' in agent_m)

# P1-2 & P2: hot libc guard, self-image filter, hot-update options, hook_method label
check("P1-2: dh_thunk guards hot libc imports and filters decrypt_helper self-calls",
      "dh_hot_libc_symbol" in thunk_m
      and "dh_caller_in_self_image" in thunk_m
      and "allow_hot_libc" in cap_hooks_m)
check("P2: dh_thunk_hot_update + hook_method label + inline conflict slot guidance",
      "dh_thunk_hot_update" in thunk_h
      and "dh_thunk_hot_update" in thunk_m
      and 'args[@"label"]' in cap_hooks_m[cap_hooks_m.find("tool_hook_method("):cap_hooks_m.find("tool_list_hooks(")]
      and "use update_slot=%d" in thunk_m)

# Round 2 completions: Daemon relaunch/aliases/agentSeq, QBDI start_pc/pc_ranges, single-image import, list_imports paging
device_apps_m = read("daemon/idh_device_apps.m")
device_api_m = read("daemon/idh_device_api.m")
session_store_m = read("daemon/idh_session_store.m")
session_service_m = read("daemon/idh_session_service.m")
cap_symbols_m = read("src/core/capabilities/dh_capability_symbols.m")
symtab_c = read("src/core/dh_symtab.c")
app_py = read("cli/src/idh/application.py")

check("R2-1: daemon relaunch_app verifies post-launch liveness and reports launchedPids",
      "post-launch liveness confirmation" in device_apps_m
      and '@"launchedPids"' in device_apps_m)
check("R2-2: daemon normalizes bundle_id/process_generation aliases and supports read_app_events seq_field=agent",
      "normalizeDeviceArguments" in session_service_m
      and '@"seq_field"' in device_api_m
      and "useAgentSeq" in session_store_m)
check("R2-3: QBDI live and replay support start_pc and pc_ranges filtering",
      "s->startPc" in qbdi_live_m
      and "s->pcRangeCount" in qbdi_live_m
      and "c->startPc" in qbdi_trace_m
      and "c->pcRangeCount" in qbdi_trace_m
      and "dh_parse_pc_filter" in cap_hooks_m
      and '@"pc_ranges"' in catalog_m)
check("R2-4: hook_import supports single-image rebind_symbols_image via image option",
      "target_image" in thunk_h
      and "rebind_symbols_image(" in thunk_m
      and "mach-o/dyld.h" in thunk_m
      and "options.target_image" in cap_hooks_m)
check("R2-5: list_imports supports image name filter and offset/limit paging",
      "dh_symtab_imports_paged" in symtab_c
      and "dh_symtab_imports_paged" in cap_symbols_m
      and '@"next_offset"' in cap_symbols_m
      and '@"offset"' in catalog_m[catalog_m.find('@"list_imports"'):catalog_m.find('@"get_macho_info"')])
check("R2-6: CLI implements pull_image command and ApplicationService.pull_image",
      "def pull_image(" in app_py
      and '"pull-image"' in cli_py)

print(f"2026-12-22 session fixes source checks: checks={checks} failures={len(failures)}")
sys.exit(bool(failures))
