"""Source/contract regression checks for 2026-12-25 IDH real-session fixes.

These are host-side static source checks (no iOS binary execution is claimed here).
"""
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


analysis_h = read("src/core/analysis.h")
analysis_m = read("src/core/analysis.m")
cap_memory = read("src/core/capabilities/dh_capability_memory.m")
cap_state = read("src/core/capabilities/dh_capability_state.m")
cap_catalog = read("src/core/capabilities/dh_capability_catalog.m")
service_m = read("daemon/idh_session_service.m")
agent_m = read("src/core/dh_session_agent.m")
qbdi_m = read("src/trace/qbdi_trace.m")
files_m = read("src/core/dh_files.m")
objc_m = read("src/core/dh_objc_ext.m")

# #1: search_memory masks pattern with XOR and excludes scan/input buffers to eliminate self-hits
check("#1: analysis_search_memory_masked declared and auto-excludes buf + pattern + caller ranges",
      "AnalysisExcludeRange" in analysis_h
      and "analysis_search_memory_masked" in analysis_h
      and "range_overlaps_excluded" in analysis_m
      and "(uint64_t)(uintptr_t)buf + CHUNK" in analysis_m
      and "masked_pattern[k] ^ xor_key" in analysis_m)
check("#1: tool_search_memory builds XOR-masked pattern without creating unmasked NSData heap copy",
      "analysis_search_memory_masked" in cap_memory
      and "CFStringGetCStringPtr" in cap_memory
      and "DHDataFromHex(args[@\"pattern\"])" not in cap_memory)

# #2: capabilities.list belongs to fast_read in both daemon and agent, and forwardTool uses dynamic timeout
check("#2: capabilities.list added to fast_read lane in both daemon and agent",
      '@"capabilities.list"' in service_m[service_m.find("isFastReadTool"):service_m.find("isFastReadTool") + 500]
      and '@"capabilities.list"' in agent_m[agent_m.find("isFastReadOperation"):agent_m.find("isFastReadOperation") + 500])
check("#2: forwardTool uses dynamic forwardTimeoutSeconds up to 45s instead of hardcoded 15s",
      "forwardTimeoutSeconds(name, arguments)" in service_m
      and "45ULL" in service_m
      and "15 * NSEC_PER_SEC" not in service_m)

# #3: projectEvent preserves up to 4096-byte (8192 hex chars) inputHex/outputHex and 1024-char detail/preview
check("#3: projectEvent aligns inputHex/outputHex cap (8192) with agent 4096B export",
      'stringValue(input[key], 8192)' in service_m
      and 'stringValue(input[key], 1024)' in service_m
      and 'stringValue(input[@"keyHex"], 1024)' in service_m)

# #4: liveTrace capability metadata matches 65536/1024 implementation; trace_function enforces response-budget
check("#4: get_capabilities liveTrace advertises 65536 instructions and 1024 page limit",
      '@"maxInstructions":@65536,@"maxPage":@1024' in cap_state)
check("#4: qbdi_trace stops cleanly with response-budget and next_skip_insns before 4 MiB too_large",
      "DH_TRACE_MAX_JSON_BYTES" in qbdi_m
      and '"response-budget"' in qbdi_m
      and '@"next_skip_insns"' in qbdi_m)

# #5: read_file supports 1 MiB base64 chunks + daemon hasPending wake + agent burst polling
check("#5: dh_files allows 1 MiB base64 chunks and catalog reflects 1048576",
      "(1024 * 1024)" in files_m
      and "@1048576" in cap_catalog)
check("#5: daemon reports hasPending on agent_result and agent wakes/burst-polls to remove 500ms chunk stalls",
      "hasPendingCallForGeneration" in service_m
      and '@"hasPending"' in service_m
      and "presenceWake" in agent_m
      and "setTimerBurstMode" in agent_m)

# #6: objc_call raises return string preview cap to 16384 and exposes result_truncated/result_length
check("#6: objc_call exposes result_truncated and result_length with 16384-char cap",
      "fullLen > 16384" in objc_m
      and '@"result_length"' in objc_m
      and '@"result_truncated"' in objc_m)

print(f"2026-12-25 IDH session fixes source checks: checks={checks} failures={len(failures)}")
sys.exit(bool(failures))
