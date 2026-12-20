"""Source/schema contract regression checks for 2026-12-20 P1-6/7 & P2-8/9/11/12 fixes.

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


sections = read("src/core/dh_macho_sections.h")
analysis_h = read("src/core/analysis.h")
analysis_m = read("src/core/analysis.m")
cap_analysis = read("src/core/capabilities/dh_capability_analysis.m")
cap_symbols = read("src/core/capabilities/dh_capability_symbols.m")
cap_memory = read("src/core/capabilities/dh_capability_memory.m")
cap_events = read("src/core/capabilities/dh_capability_events.m")
cap_resources = read("src/core/capabilities/dh_capability_resources.m")
cap_catalog = read("src/core/capabilities/dh_capability_catalog.m")
device_api = read("daemon/idh_device_api.m")

# P1-6: disassemble_function recognizes Mach-O stubs, stops at br/braa, rejects data sections
check("P1-6: dh_macho_sections defines stub/section lookup helpers",
      all(k in sections for k in ("dh_macho_is_stub_section", "dh_macho_is_code_section", "dh_macho_find_address_section")))
check("P1-6: analysis_disassemble_stub and br/braa/retaa stop present",
      all(k in analysis_m for k in ("analysis_disassemble_stub", "is_indirect_branch_mnemonic", "is_ret_mnemonic", "retaa", "braa")))
check("P1-6: tool_disassemble_function handles stub & rejects non-executable data",
      all(k in cap_analysis for k in ("info.is_stub", "macho_stub", "stub_target", "use read_memory instead of disassemble_function", "stub_heuristic")))

# P1-7: symbolicate returns kind/segment/section and rejects non-exact dladdr_nearest on data sections
check("P1-7: AnalysisAddressInfo carries segment/section/address_kind/is_stub/is_code",
      all(k in analysis_h for k in ("address_kind[16]", "segment[32]", "section[32]", "stub_target", "is_stub", "is_code")))
check("P1-7: data sections return data_section with confidence=none instead of dladdr_nearest",
      all(k in analysis_m for k in ('"data_section"', 'saddr == normalized', '"data"')))
check("P1-7: tool_symbolicate exposes kind/segment/section/stub metadata",
      all(k in cap_symbols for k in ('@"kind"', '@"segment"', '@"section"', '@"stub_target"')))

# P2-8: list_loaded_images scope/path filtering + has_more/next_offset paging
check("P2-8: list_loaded_images supports scope/path filters and next_offset paging",
      all(k in cap_symbols for k in ('args[@"scope"]', 'args[@"path"]', '@"has_more"', '@"next_offset"'))
      and all(k in cap_catalog for k in ('@"scope": @{@"type": @"string"', '@"path": @{@"type": @"string"')))

# P2-9: read_memory 256KB + base64 + optional hexdump, read_file offset + base64
check("P2-9: read_memory raises cap to 256KB with base64 and optional hexdump",
      "ANALYSIS_MAX_MEM_READ  (256 * 1024)" in analysis_m
      and all(k in cap_memory for k in ("256 * 1024", '@"base64"', '@"include_hexdump"', '@"encoding"'))
      and "@262144" in cap_catalog)
check("P2-9: read_file supports offset and base64/hex chunked reads",
      all(k in cap_resources for k in ('args[@"offset"]', 'args[@"encoding"]', "dh_files_read_dict")))

# P2-11: correlate_request limit/only_matched/dedupe/group_by/fields + summary
check("P2-11: correlate_request supports summary, limit, only_matched, dedupe, group_by, fields",
      all(k in cap_events for k in ('args[@"only_matched"]', 'args[@"dedupe"]', 'args[@"group_by"]', '@"summary"', '@"total_events"', '@"returned_events"')))

# P2-12: query_events fields projection and detail_max_bytes
check("P2-12: query_events supports fields projection and detail_max_bytes truncation",
      all(k in cap_events for k in ("project_event_dict", 'args[@"fields"]', 'args[@"detail_max_bytes"]', '@"detailTruncated"')))

# P3-14: read_app_events categories mapping & get_stats byCategory semantics
check("P3-14: read_app_events documents 0=digest..8=other categories mapping",
      "0=digest, 1=hmac, 2=sym, 3=asym, 4=file, 5=sys, 6=net, 7=keychain, 8=other" in device_api)
check("P3-14: get_stats description clarifies byCategory vs list_hooks",
      "byCategory" in cap_catalog and "list_hooks" in cap_catalog)

print(f"2026-12-20 fixes source checks: checks={checks} failures={len(failures)}")
sys.exit(bool(failures))
