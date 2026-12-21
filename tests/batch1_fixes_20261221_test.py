"""Source/contract regression checks for 2026-12-21 Batch 1 (#1, #2, #3, #5, #9)."""
from pathlib import Path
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


hooks_m = read("src/core/capabilities/dh_capability_hooks.m")
dispatch_m = read("src/core/dh_capability_dispatch.m")
agent_m = read("src/core/dh_session_agent.m")
service_m = read("daemon/idh_session_service.m")
thunk_h = read("src/core/dh_thunk.h")
thunk_m = read("src/core/dh_thunk.m")
analysis_h = read("src/core/analysis.h")
analysis_m = read("src/core/analysis.m")
catalog_m = read("src/core/capabilities/dh_capability_catalog.m")

# #1: stub inline hard refusal BEFORE dh_install_hook_ex, echoing stub_target + symbol + hook_import
stub_check_pos = hooks_m.find("refusing to inline-hook Mach-O stub")
install_call_pos = hooks_m.find("return dh_install_hook_ex(args, DH_HOOK_INLINE")
check("#1: stub hard refusal happens before slot allocation and guides hook_import/stub_target",
      0 < stub_check_pos < install_call_pos
      and "ai.stub_target" in hooks_m
      and "use hook_import(symbol=" in hooks_m)
check("#1: hook_inline install response notes soft unhook does not restore 16B patch",
      "soft unhook stops recording only and does NOT restore the 16-byte inline patch" in hooks_m)

# #2: process_generation auto-fill in Agent + clear error for unknown $.process_generation
check("#2: dh_session_agent auto-fills required process_generation from verified processGeneration",
      "normalizeForwardedArguments" in agent_m and 'filled[@"process_generation"] = generation' in agent_m)
check("#2: dh_capability_dispatch clarifies unknown $.process_generation error",
      "use processGeneration (camelCase)" in dispatch_m)

# #3: capture_memory logical_len + truncated visibility + 64KB cap + hot-adjust max_bytes
check("#3: DH_THUNK_CAPTURE_MAX raised to 65536 and hot-update API declared/implemented",
      "#define DH_THUNK_CAPTURE_MAX 65536" in thunk_h
      and "dh_thunk_update_capture_max_bytes" in thunk_h
      and "dh_thunk_update_capture_max_bytes" in thunk_m)
check("#3: capture_memory writes captureLogicalLength/captureTruncated to eventContext and detail",
      all(k in thunk_m for k in ("captureLogicalLength", "captureCapturedLength", "captureTruncated", "logical_len=%lluB", "TRUNCATED")))
check("#3: hook_* supports update_slot hot-adjust in hooks domain and catalog",
      "dh_try_hot_update_capture_max_bytes" in hooks_m and '@"update_slot"' in catalog_m)

# #5: mid-function Capstone 16B + incoming intra-function branch precheck
check("#5: analysis_check_mid_function_patch checks PC-relative/branch insns and intra-function branch targets",
      "analysis_check_mid_function_patch" in analysis_h
      and all(k in analysis_m for k in ("is_unsafe_mid_patch_insn", "direct_branch_target", "ARM64_INS_CBNZ", "ARM64_INS_ADRP", "intra-function branch"))
      and "analysis_check_mid_function_patch" in hooks_m)

# #9: fast_read lane + concurrency limit 8 + queue_depth/retry_after_ms busy details
check("#9: daemon and agent implement isolated fast_read lane and rich busy metadata",
      all(k in service_m for k in ("dispatch_semaphore_create(8)", "isFastReadTool", '"fast_read"', '"queue_depth"', '"retry_after_ms"'))
      and all(k in agent_m for k in ("isFastReadOperation", "fastReadQueue", "fastReadInFlight", '"fast_read"', '"queue_depth"')))

print(f"2026-12-21 Batch 1 source checks: checks={checks} failures={len(failures)}")
sys.exit(bool(failures))
