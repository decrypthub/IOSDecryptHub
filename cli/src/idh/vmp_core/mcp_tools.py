"""MCP Tool Definitions & Dispatcher for the IDH PC-side VMP Workbench (`vmp_*`).

Exposed through IDH `idh mcp` (`DeviceMCPServer` in `idh/device_mcp.py`) and `idh.vmp_core.stdio_server`.

All 9 tools work cleanly offline on local ARM64/ARM64e Mach-O (and ELF) binaries, traces, and `emu_bundle/`
snapshots, and seamlessly upgrade to live-assisted mode (`vmp_snapshot_for_emu`,
Lazy Live-Fetch during `vmp_emu_run`, and live secondary Oracle in `vmp_verify_oracle`)
when an IDH `LiveBridge` is provided.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .binary_vmp import analyze_binary_vmp, inspect_binary_vmp
from .emu_bundle import snapshot_bundle_via_reader
from .emu_workbench import Arm64EmuWorkbench
from .oracle_verifier import (
    generate_test_vectors,
    load_python_candidate,
    verify_oracle_parity,
)
from .trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    export_tracedb,
    lift_trace_slice,
    load_trace_file,
    merge_tracedbs,
    profile_vm_architecture,
    slice_trace_rows,
)


@dataclass
class LiveBridge:
    """Live iOS device callbacks injected by IDH MCP host."""
    platform: str = "ios"
    read_mem: Callable[[int, int], bytes | None] | None = None
    live_oracle: Callable[[bytes, int, int, str], bytes] | None = None


VMP_TOOL_NAMES: tuple[str, ...] = (
    "vmp_analyze_binary",
    "vmp_disasm",
    "vmp_snapshot_for_emu",
    "vmp_emu_run",
    "vmp_emu_dispatch",
    "vmp_emu_diff",
    "vmp_analyze_trace",
    "vmp_probe_crypto",
    "vmp_verify_oracle",
)


def vmp_tool_definitions() -> list[dict[str, Any]]:
    """Return MCP tool definitions for all 9 shared PC-side VMP analysis & emulation tools."""
    return [
        {
            "name": "vmp_analyze_binary",
            "description": (
                "PC-side high-speed ARM64 ELF/Mach-O VMP static analyzer with optional SQLite index cache. "
                "Lists sections & exported symbols, detects x30-relative inline jump-table dispatchers (+ BFS devirtualization), "
                "indirect `br`/`braa` dispatchers, direct `svc #0/#0x80` syscalls (with syscall names), ARM64e PAC usage, "
                "ARMv8 crypto clusters, crypto constants, 8KB-512KB white-box LUT entropy spans, Mach-O __cfstring, "
                "and multi-program interpreter callsites."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary on PC"},
                    "use_cache": {"type": "boolean", "description": "Persist/reuse <binary>.dhidx.sqlite cache (default true)"},
                    "cluster_interpreter": {"type": ["string", "integer"], "description": "Optional interpreter symbol or hex VA to cluster all bl callsites"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_disasm",
            "description": (
                "Static ARM64 ELF/Mach-O binary inspector & disassembler. Supports four modes: "
                "`disasm` (annotated ARM64 disassembly resolving symbols, PLT stubs, adrp+add/ldr data/strings, and syscall names; "
                "auto-normalizes Unicorn runtime VAs like 0x100029464 to file VAs), "
                "`bytes` (hex + ASCII + u32/u64 word dump of rodata/tables/bytecode blobs), "
                "`symbols` (search/list defined symbols), and `strings` (search printable ASCII strings in data sections)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Local path to ELF (.so) or Mach-O binary"},
                    "mode": {"type": "string", "enum": ["disasm", "bytes", "symbols", "strings"], "description": "Inspection mode (default 'disasm')"},
                    "target": {"type": ["string", "integer"], "description": "Symbol name or VA (file VA or 0x100000000+ runtime VA); required for mode='disasm' or 'bytes'"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 400, "description": "Instruction count for mode='disasm' (default 80)"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Byte length for mode='bytes' (default 256)"},
                    "filter": {"type": "string", "description": "Optional case-insensitive substring filter for mode='symbols' or 'strings'"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Max items returned for mode='symbols' or 'strings' (default 200)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_snapshot_for_emu",
            "description": (
                "Freeze/capture live target registers, stack, register-pointed heap windows, and optional extra "
                "ranges from the connected device into a portable `emu_bundle/` directory for offline Unicorn emulation "
                "and Lazy Live-Fetch."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["output_dir", "regs"],
                "properties": {
                    "output_dir": {"type": "string", "description": "Local directory path to create the emu_bundle/"},
                    "regs": {"type": "object", "description": "Register map (x0..x30, sp, pc, tpidr_el0) as hex strings or ints"},
                    "image_path": {"type": "string", "description": "Optional local pulled .so / Mach-O image path"},
                    "image_base": {"type": ["string", "integer"], "description": "Runtime base VA of image (default 0x100000000)"},
                    "stack_bytes": {"type": "integer", "minimum": 4096, "maximum": 262144, "description": "Stack window bytes to snapshot (default 32768)"},
                    "pointer_window_bytes": {"type": "integer", "minimum": 4096, "maximum": 65536, "description": "Bytes around each pointer-like x0..x28 register (default 4096)"},
                    "extra_ranges": {
                        "type": "array",
                        "maxItems": 32,
                        "items": {
                            "type": "object",
                            "required": ["va", "size"],
                            "properties": {
                                "va": {"type": ["string", "integer"]},
                                "size": {"type": "integer", "minimum": 1, "maximum": 1048576},
                                "label": {"type": "string"},
                            },
                        },
                        "description": "Extra memory ranges to include (e.g., anonymous mmap VM bytecode or white-box table)",
                    },
                    "bundleId": {"type": "string", "description": "Optional IDH bundleId"},
                    "processGeneration": {"type": "string", "description": "Optional IDH processGeneration"},
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True},
        },
        {
            "name": "vmp_emu_run",
            "description": (
                "Run an ARM64 function inside the built-in Unicorn emulation workbench over a local ELF/Mach-O "
                "binary and/or `emu_bundle/` snapshot. Supports configurable libc/JNI/syscall stubs, Lazy Live-Fetch "
                "(pulling unmapped pages from the live device on demand), instruction+memory trace export (JSONL), "
                "and automatic live heap+stack+pre-zeroize FIPS AES-128/256 key-schedule extraction."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["symbol"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O path (optional if bundle provides imagePath)"},
                    "bundle": {"type": "string", "description": "Optional emu_bundle/ directory captured via vmp_snapshot_for_emu"},
                    "symbol": {"type": ["string", "integer"], "description": "Export symbol name or hex VA to invoke"},
                    "args": {
                        "type": "array",
                        "maxItems": 8,
                        "description": (
                            "Up to 8 call arguments. Each item may be an integer/hex int OR a typed object: "
                            "{type:'bytes', hex:'...'} | {type:'cstr', value:'...'} | {type:'outbuf', size:32} | {type:'jni_env'}"
                        ),
                    },
                    "tracer_pid": {"type": "integer", "minimum": 0, "description": "Simulated /proc/self/status TracerPid (default 0)"},
                    "fixed_time_sec": {"type": "integer", "description": "Deterministic unix timestamp for gettimeofday/clock_gettime"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 100000000, "description": "Instruction budget (default 25000000, max 100000000)"},
                    "record_trace": {"type": "boolean", "description": "Record ARM64 trace (default false; auto-enabled when trace_mode is 'edge' or 'dispatcher')"},
                    "trace_mode": {
                        "type": "string",
                        "enum": ["full", "edge", "dispatcher"],
                        "description": (
                            "Tracing strategy: 'full' (per-insn disasm + optional record_mem), "
                            "'edge' (10x-30x faster UC_HOOK_BLOCK non-sequential edges covering millions of ARM64 insns), "
                            "or 'dispatcher' (targeted zero-overhead hooks at dispatcher_pcs capturing full x0..x30+sp+handlerPc per VM cycle)."
                        ),
                    },
                    "dispatcher_pcs": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {"type": ["string", "integer"]},
                        "description": "Optional dispatcher VA(s) for trace_mode='dispatcher' (auto-discovered from indirect `br` / `x30`-ret dispatchers when omitted!)",
                    },
                    "vpc_reg": {"type": "string", "description": "Optional explicit VPC register (e.g. 'x23') to capture live bytecode bytes on dispatch (auto-inferred when omitted)"},
                    "record_mem": {"type": "boolean", "description": "Include per-instruction memory reads/writes when trace_mode='full' and record_trace=true"},
                    "record_boundaries": {"type": "boolean", "description": "Record external libc/JNI/syscall boundaries (`xdec`-style ExternalBoundary log with outMemWrites)"},
                    "replay_boundaries": {
                        "type": ["boolean", "string"],
                        "description": "Deterministically replay recorded external boundaries (true -> load from bundle/boundaries.json, or pass explicit path to a boundaries JSON file)",
                    },
                    "scan_aes_schedules": {"type": "boolean", "description": "Scan live heap/stack for FIPS-197 AES-128/256 key schedules after run (default true)"},
                    "max_trace_rows": {"type": "integer", "minimum": 1, "maximum": 2000000, "description": "Max recorded trace rows (default 262144, max 2000000)"},
                    "skip_insns": {"type": "integer", "minimum": 0, "description": "Skip initial N instructions before recording trace rows (default 0)"},
                    "trace_out": {"type": "string", "description": "Optional local JSONL path to write recorded trace"},
                    "export_tracedb_dir": {"type": "string", "description": "Optional directory to directly export an xdec-compatible TraceDB (trace.row, flow.row, callgraph.row, manifest.json)"},
                    "lazy_live_fetch": {"type": "boolean", "description": "Fetch unmapped 4KB pages from connected live device on demand (default false)"},
                    "jni_callbacks": {"type": "object", "description": "Optional map of 'Class.method' / 'Class.field' / 'method' -> constant string/int/bytes return values for JNIEnv stub"},
                    "external_stubs": {
                        "type": "object",
                        "description": (
                            "Optional map of external `.so` symbol name -> stub spec (`{return, returnCstr, returnBytesHex, outMemWrites, builtin}`), "
                            "patching GOT targets in-place and participating in `record_boundaries` / `replay_boundaries`."
                        ),
                    },
                    "patch_hex": {
                        "type": "object",
                        "properties": {
                            "target": {"type": ["string", "integer"]},
                            "hex": {"type": "string"},
                        },
                        "description": "Optional byte patch applied before execution (e.g., testing anti-tamper CRC trap)",
                    },
                    "hook_pcs": {
                        "type": "array",
                        "maxItems": 8,
                        "description": (
                            "Optional exact-PC breakpoints (zero slowdown elsewhere!) capturing registers and dereferenced "
                            "memory buffers on hit — ideal for dumping decrypted VM bytecode in heap or tracing host-bridge calls. "
                            "NOTE: Hooks fire BEFORE the instruction at `pc` executes (to inspect an instruction's output register, hook `pc + 4`)."
                        ),
                        "items": {
                            "type": "object",
                            "required": ["pc"],
                            "properties": {
                                "pc": {"type": ["string", "integer"], "description": "Symbol name, file VA, or runtime VA"},
                                "label": {"type": "string"},
                                "max_hits": {"type": "integer", "minimum": 1, "maximum": 128, "description": "Default 16"},
                                "regs": {"type": "array", "items": {"type": "string"}, "description": "Register names to log (default x0..x7,sp,lr)"},
                                "deref": {
                                    "type": "array",
                                    "maxItems": 6,
                                    "items": {
                                        "type": "object",
                                        "required": ["reg"],
                                        "properties": {
                                            "reg": {"type": "string", "description": "Pointer register to dereference (e.g. 'x0', 'x23')"},
                                            "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes to read (default 64)"},
                                            "offset": {"type": "integer", "description": "Signed byte offset added to register (default 0)"},
                                        },
                                    },
                                },
                            },
                        },
                    },
                },
            },
            "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_dispatch",
            "description": (
                "Trace a VMP indirect dispatcher inside Unicorn (`dispatch_pc`) to capture executed handler frequencies, "
                "observed opcode->handler mappings, and optionally snapshot state at first hit to actively probe "
                "opcodes 0..255 (productized DroidGuard `sim_dispatch.py`)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "dispatch_pc"],
                "properties": {
                    "binary": {"type": "string"},
                    "bundle": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "dispatch_pc": {"type": ["string", "integer"], "description": "Dispatcher VA (file VA or runtime VA)"},
                    "args": {"type": "array", "maxItems": 8},
                    "opcode_reg": {"type": "string", "description": "Register holding opcode/state index at dispatch_pc (e.g. 'x0', 'x8')"},
                    "target_reg": {"type": "string", "description": "Optional branch target register at dispatch_pc (e.g. 'x13')"},
                    "probe_opcodes": {"type": "boolean", "description": "Actively snapshot at first hit and probe opcodes 0..probe_range-1 (default false)"},
                    "probe_range": {"type": "integer", "minimum": 1, "maximum": 256},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 20000000},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_emu_diff",
            "description": (
                "Differential Unicorn execution on two inputs (args_a vs args_b): finds exact first PC divergence, "
                "first memory access divergence, and byte-level output diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "args_a", "args_b"],
                "properties": {
                    "binary": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "args_a": {"type": "array", "maxItems": 8},
                    "args_b": {"type": "array", "maxItems": 8},
                    "out_arg_index": {"type": "integer", "minimum": 0, "maximum": 7, "description": "Index of {type:'outbuf'} arg to compare (auto-detected if omitted)"},
                    "max_insns": {"type": "integer", "minimum": 1, "maximum": 10000000},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_analyze_trace",
            "description": (
                "Pure PC-side million-scale VMP trace analyzer over full/compact/edge/dispatcher JSONL traces. Supports "
                "mode='vmp' (x30-ret-table/br/edge/dispatcher folding + compact logical vmStream, 512KB white-box LUT "
                "detection, VM state regions, crypto hotspots), mode='profile' (xdec-inspired automated VMP skeleton profiler: "
                "VPC & VM-context register candidates, per-handler dynamic register deltas, Virtual Basic-Block CFG, "
                "automatic opcode-field correlation, Virtual Program Disassembly, and semantic ISA table with static binary disasm), "
                "mode='lift' (trace-to-SSA expression lifter with constant folding and linear-MBA algebraic simplification), "
                "mode='export_tracedb' (export xdec-compatible trace.row/flow.row/callgraph.row/manifest.json + IDA/Ghidra XREF scripts), "
                "mode='merge_tracedb' (merge multiple TraceDB directories for multi-run coverage union + differentialEdges + IDA/Ghidra scripts), "
                "mode='slice' (memory+SIMD+flag backward taint slicing), and mode='diff' (dual-trace PC/data divergence)."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["path"],
                "properties": {
                    "path": {"type": "string"},
                    "mode": {"type": "string", "enum": ["vmp", "profile", "lift", "export_tracedb", "merge_tracedb", "slice", "diff"]},
                    "other_path": {"type": "string"},
                    "other_paths": {"type": "array", "items": {"type": "string"}, "description": "Additional TraceDB directories to merge with `path` when mode='merge_tracedb'"},
                    "binary": {"type": "string", "description": "Optional local ELF/Mach-O binary for handler disassembly in mode='profile'"},
                    "image_base": {"type": ["string", "integer"], "description": "Optional runtime image base slide for mode='profile'"},
                    "max_handlers": {"type": "integer", "minimum": 1, "maximum": 256, "description": "Max handlers in mode='profile' ISA table (default 64)"},
                    "out_dir": {"type": "string", "description": "Output directory for mode='export_tracedb'"},
                    "module_base": {"type": ["string", "integer"], "description": "Optional module base for TraceDB address rebasing"},
                    "module_end": {"type": ["string", "integer"], "description": "Optional module end for TraceDB external-call classification"},
                    "register": {"type": "string"},
                    "mem_addr": {"type": "string"},
                    "mem_size": {"type": "integer", "minimum": 1, "maximum": 64},
                    "before_seq": {"type": "integer", "minimum": 0},
                    "max_scan": {"type": "integer", "minimum": 1, "maximum": 2000000},
                    "max_preview": {"type": "integer", "minimum": 8, "maximum": 256, "description": "Max entries in vmStream (default 64; sequencePreview capped at 32)"},
                    "include_address_deps": {"type": "boolean"},
                    "track_simd": {"type": "boolean", "description": "Track ARMv8 crypto/NEON v0..v31/q0..q31 taint (default false)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_probe_crypto",
            "description": (
                "Differential black-box/white-box crypto probe inside Unicorn: flips individual payload bytes to measure "
                "output avalanche/dependency matrix, classifies cipher structure (hash/block/stream), and captures all "
                "live AES-128/256 key schedules."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "payload_hex"],
                "properties": {
                    "binary": {"type": "string"},
                    "symbol": {"type": ["string", "integer"]},
                    "payload_hex": {"type": "string", "description": "Base payload bytes as hex"},
                    "ts": {"type": "integer", "description": "Timestamp argument (default 1798300000)"},
                    "nonce": {"type": "integer", "description": "Nonce argument (default 0x11223344)"},
                    "device_id": {"type": "string", "description": "Device ID string argument (default 'probe_dev')"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Output buffer length in bytes (default 32)"},
                    "max_probe_bytes": {"type": "integer", "minimum": 1, "maximum": 64, "description": "How many payload bytes to flip (default 16)"},
                    "probe_extra_args": {"type": "boolean", "description": "Also perturb ts (+1), nonce (^1), device_id, and tracer_pid (0 vs 4242) to detect silent anti-tamper (default true)"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
        {
            "name": "vmp_verify_oracle",
            "description": (
                "Closed-loop Stage-4 algorithm verifier: tests a candidate Python implementation file+function against "
                "N random vectors (default 100) comparing byte-for-byte against the local Unicorn ARM64 binary oracle "
                "(and optionally a live device RPC oracle), reporting exact parityRate and first diff."
            ),
            "inputSchema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["binary", "symbol", "candidate_script", "candidate_func"],
                "properties": {
                    "binary": {"type": "string", "description": "Local ELF/Mach-O target binary"},
                    "symbol": {"type": ["string", "integer"], "description": "Target sign function symbol/VA taking (payload, len, ts, nonce, dev_cstr, out_buf)"},
                    "candidate_script": {"type": "string", "description": "Path to candidate Python re-implementation .py file"},
                    "candidate_func": {"type": "string", "description": "Callable name in candidate_script with signature (payload: bytes, ts: int, nonce: int, device_id: str) -> bytes|hex"},
                    "out_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Expected output length in bytes (default 32)"},
                    "count": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Number of test vectors (default 100)"},
                    "seed": {"type": "integer", "description": "Deterministic PRNG seed (default 20261227)"},
                    "use_live_oracle": {"type": "boolean", "description": "Also compare against connected live device oracle if configured"},
                },
            },
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        },
    ]


def _materialize_args(
    wb: Arm64EmuWorkbench,
    raw_args: list[Any] | None,
) -> tuple[list[int], list[tuple[int, int, int]]]:
    """Convert typed MCP argument specs into emulator GPR values and track outbufs `(arg_idx, ptr, size)`."""
    vals: list[int] = []
    outbufs: list[tuple[int, int, int]] = []
    for idx, item in enumerate(raw_args or []):
        if isinstance(item, int):
            vals.append(item)
        elif isinstance(item, str):
            vals.append(int(item, 0))
        elif isinstance(item, dict):
            kind = str(item.get("type") or "").lower()
            if kind == "bytes":
                raw = bytes.fromhex(str(item.get("hex") or ""))
                vals.append(wb.alloc_bytes(raw))
            elif kind == "cstr":
                vals.append(wb.alloc_cstr(str(item.get("value") or "")))
            elif kind == "outbuf":
                sz = max(1, min(int(item.get("size", 32)), 1048576))
                ptr = wb.alloc_bytes(b"\x00" * sz)
                vals.append(ptr)
                outbufs.append((idx, ptr, sz))
            elif kind == "jni_env":
                vals.append(wb.setup_jni_env())
            elif kind == "jstring":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(str(item.get("value") or "")))
            elif kind == "jbytearray":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(bytearray(bytes.fromhex(str(item.get("hex") or "")))))
            elif kind == "jobject":
                wb.setup_jni_env()
                vals.append(wb.jni_register_object(dict(item.get("fields") or {})))
            elif kind == "int":
                v = item.get("value", 0)
                vals.append(int(v, 0) if isinstance(v, str) else int(v))
            else:
                raise ValueError(f"unsupported arg[{idx}] type: {kind!r}")
        else:
            raise ValueError(f"unsupported arg[{idx}] value: {item!r}")
    return vals, outbufs


def _standard_sign_call(
    wb: Arm64EmuWorkbench,
    payload: bytes,
    ts: int,
    nonce: int,
    device_id: str,
    out_size: int,
) -> tuple[list[int], Callable[[Arm64EmuWorkbench], bytes]]:
    p_ptr = wb.alloc_bytes(payload)
    d_ptr = wb.alloc_cstr(device_id)
    o_ptr = wb.alloc_bytes(b"\x00" * out_size)
    return [p_ptr, len(payload), ts, nonce, d_ptr, o_ptr], (lambda w: bytes(w.uc.mem_read(o_ptr, out_size)))


def dispatch_vmp_tool(
    name: str,
    arguments: dict[str, Any],
    *,
    bridge: LiveBridge | None = None,
) -> dict[str, Any]:
    """Execute one `vmp_*` tool and return a structured JSON-serializable dict."""
    args = dict(arguments or {})

    if name == "vmp_analyze_binary":
        return {
            "ok": True,
            **analyze_binary_vmp(
                args["path"],
                use_cache=bool(args.get("use_cache", True)),
                cluster_interpreter=args.get("cluster_interpreter"),
            ),
        }

    if name == "vmp_disasm":
        return {
            "ok": True,
            **inspect_binary_vmp(
                args["path"],
                mode=str(args.get("mode") or "disasm"),
                target=args.get("target"),
                count=int(args.get("count", 80)),
                size=int(args.get("size", 256)),
                filter_text=args.get("filter"),
                limit=int(args.get("limit", 200)),
            ),
        }

    if name == "vmp_snapshot_for_emu":
        if bridge is None or bridge.read_mem is None:
            raise RuntimeError("vmp_snapshot_for_emu requires an online IDH live device bridge")
        raw_regs = args.get("regs") or {}
        norm_regs = {str(k).lower(): (int(v, 0) if isinstance(v, str) else int(v)) for k, v in raw_regs.items()}
        img_base_raw = args.get("image_base", 0x1_0000_0000)
        img_base = int(img_base_raw, 0) if isinstance(img_base_raw, str) else int(img_base_raw)
        extras: list[tuple[int, int, str]] = []
        for item in args.get("extra_ranges") or []:
            va = int(item["va"], 0) if isinstance(item["va"], str) else int(item["va"])
            extras.append((va, int(item["size"]), str(item.get("label") or "extra")))
        res = snapshot_bundle_via_reader(
            args["output_dir"],
            platform=bridge.platform,
            regs=norm_regs,
            read_mem=bridge.read_mem,
            image_path=args.get("image_path"),
            image_base=img_base,
            stack_bytes=int(args.get("stack_bytes", 32768)),
            pointer_window_bytes=int(args.get("pointer_window_bytes", 4096)),
            extra_ranges=extras,
            meta={"source": f"{bridge.platform}-mcp-snapshot"},
        )
        return {"ok": True, **res}

    if name == "vmp_emu_run":
        binary = args.get("binary")
        bundle = args.get("bundle")
        if not binary and not bundle:
            raise ValueError("vmp_emu_run requires at least one of `binary` or `bundle`")
        use_lazy = bool(args.get("lazy_live_fetch", False))
        fetcher = bridge.read_mem if (use_lazy and bridge is not None) else None
        wb = Arm64EmuWorkbench(
            binary,
            tracer_pid=int(args.get("tracer_pid", 0)),
            fixed_time_sec=int(args.get("fixed_time_sec", 1798300000)),
            page_fetcher=fetcher,
        )
        if bundle:
            wb.load_snapshot_bundle(bundle)
        if args.get("jni_callbacks"):
            wb.setup_jni_env(args["jni_callbacks"])
        if isinstance(args.get("external_stubs"), dict):
            for sname, sspec in args["external_stubs"].items():
                if isinstance(sspec, dict):
                    wb.register_external_stub(str(sname), sspec)
        patch = args.get("patch_hex")
        if isinstance(patch, dict) and patch.get("target") is not None and patch.get("hex"):
            wb.patch_bytes(patch["target"], bytes.fromhex(str(patch["hex"])))
        call_vals, outbufs = _materialize_args(wb, args.get("args"))
        replay_spec = args.get("replay_boundaries")
        replay_list: list[dict[str, Any]] | None = None
        if replay_spec is True:
            if wb.bundle is None:
                raise ValueError("replay_boundaries=true requires `bundle` with saved boundaries.json")
            replay_list = wb.bundle.load_boundaries()
        elif isinstance(replay_spec, str) and replay_spec.strip():
            raw_b = json.loads(Path(replay_spec).expanduser().read_text(encoding="utf-8"))
            replay_list = raw_b.get("boundaries", []) if isinstance(raw_b, dict) else list(raw_b)

        trace_mode = str(args.get("trace_mode") or "full")
        want_trace = bool(args.get("record_trace", False)) or trace_mode in {"edge", "dispatcher"} or bool(args.get("export_tracedb_dir"))
        res = wb.run_call(
            args["symbol"],
            call_vals,
            max_insns=int(args.get("max_insns", 25_000_000)),
            record_trace=want_trace,
            record_mem=bool(args.get("record_mem", False)),
            trace_mode=trace_mode,
            dispatcher_pcs=args.get("dispatcher_pcs"),
            vpc_reg=args.get("vpc_reg"),
            record_boundaries=bool(args.get("record_boundaries", False)),
            replay_boundaries=replay_list,
            scan_aes_schedules=bool(args.get("scan_aes_schedules", True)),
            max_trace_rows=int(args.get("max_trace_rows", 262144)),
            skip_insns=int(args.get("skip_insns", 0)),
            count_insns=True,
            hook_pcs=args.get("hook_pcs"),
        )
        trace_rows = res.pop("traceRows", [])
        if args.get("record_boundaries") and wb.bundle is not None and res.get("boundaries"):
            wb.bundle.save_boundaries(res["boundaries"])
        if args.get("trace_out") and trace_rows:
            out_p = Path(args["trace_out"]).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            with out_p.open("w", encoding="utf-8") as fh:
                for row in trace_rows:
                    fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            res["traceOut"] = str(out_p)
            res["traceRowCount"] = len(trace_rows)
        elif trace_rows:
            res["traceRowCount"] = len(trace_rows)
            res["tracePreview"] = trace_rows[:24]
            res["traceHint"] = "Pass trace_out='/path/to/trace.jsonl' to persist all rows for vmp_analyze_trace."
        if args.get("export_tracedb_dir") and trace_rows:
            mod_lo = wb.image_base if wb.img is not None else 0
            mod_hi = (
                max((s.vaddr + s.memsz + wb.image_slide for s in wb.img.segments), default=0)
                if wb.img is not None
                else 0
            )
            res["traceDb"] = export_tracedb(
                trace_rows,
                args["export_tracedb_dir"],
                module_base=mod_lo,
                module_end=mod_hi,
            )
        if outbufs:
            res["outbufs"] = [
                {"argIndex": idx, "size": sz, "hex": bytes(wb.uc.mem_read(ptr, sz)).hex()}
                for idx, ptr, sz in outbufs
            ]
        return {"ok": True, **res}

    if name == "vmp_emu_dispatch":
        wb = Arm64EmuWorkbench(args["binary"])
        if args.get("bundle"):
            wb.load_snapshot_bundle(args["bundle"])
        call_vals, _ = _materialize_args(wb, args.get("args"))
        res = wb.trace_dispatch(
            args["symbol"],
            call_vals,
            dispatch_pc=args["dispatch_pc"],
            target_reg=args.get("target_reg"),
            opcode_reg=args.get("opcode_reg"),
            probe_opcodes=bool(args.get("probe_opcodes", False)),
            probe_range=int(args.get("probe_range", 256)),
            max_insns=int(args.get("max_insns", 25_000_000)),
        )
        return {"ok": True, **res}

    if name == "vmp_emu_diff":
        out_idx_opt = args.get("out_arg_index")

        def _make_setup(raw_spec: list[Any]):
            def _setup(wb: Arm64EmuWorkbench):
                vals, outbufs = _materialize_args(wb, raw_spec)
                chosen = None
                if out_idx_opt is not None:
                    chosen = next((b for b in outbufs if b[0] == int(out_idx_opt)), None)
                elif outbufs:
                    chosen = outbufs[-1]
                if chosen is not None:
                    _, ptr, sz = chosen
                    return vals, (lambda w, p=ptr, s=sz: bytes(w.uc.mem_read(p, s)))
                return vals, (lambda _w: b"")
            return _setup

        res = Arm64EmuWorkbench.diff_calls(
            args["binary"],
            args["symbol"],
            _make_setup(args["args_a"]),
            _make_setup(args["args_b"]),
            max_insns=int(args.get("max_insns", 2_000_000)),
        )
        return {"ok": True, **res}

    if name == "vmp_analyze_trace":
        mode = str(args.get("mode") or "vmp")
        max_scan = int(args.get("max_scan", 2_000_000 if mode in {"vmp", "profile", "export_tracedb"} else 16384))
        if mode == "profile":
            out = profile_vm_architecture(
                args["path"],
                binary_path=args.get("binary"),
                image_base=args.get("image_base", 0),
                max_handlers=int(args.get("max_handlers", 64)),
                max_rows=max_scan,
            )
            return {"ok": True, "mode": mode, **out}
        if mode == "export_tracedb":
            if not args.get("out_dir"):
                raise ValueError("mode='export_tracedb' requires out_dir")
            out = export_tracedb(
                args["path"],
                args["out_dir"],
                module_base=args.get("module_base", 0),
                module_end=args.get("module_end", 0),
                max_rows=max_scan,
            )
            return {"ok": True, "mode": mode, **out}
        if mode == "merge_tracedb":
            if not args.get("out_dir"):
                raise ValueError("mode='merge_tracedb' requires out_dir")
            extra_dirs = list(args.get("other_paths") or [])
            if args.get("other_path"):
                extra_dirs.append(args["other_path"])
            out = merge_tracedbs([args["path"], *extra_dirs], args["out_dir"])
            return {"ok": True, "mode": mode, **out}
        rows = load_trace_file(args["path"], max_rows=max_scan)
        if mode == "vmp":
            out = analyze_vmp_rows(rows, max_preview=int(args.get("max_preview", 64)))
        elif mode == "lift":
            out = lift_trace_slice(
                rows,
                register=args.get("register"),
                mem_addr=args.get("mem_addr"),
                mem_size=int(args.get("mem_size", 8)),
                before_seq=args.get("before_seq"),
                max_scan=max_scan,
                include_address_deps=bool(args.get("include_address_deps", False)),
            )
        elif mode == "slice":
            out = slice_trace_rows(
                rows,
                register=args.get("register"),
                mem_addr=args.get("mem_addr"),
                mem_size=int(args.get("mem_size", 8)),
                before_seq=args.get("before_seq"),
                max_scan=max_scan,
                include_address_deps=bool(args.get("include_address_deps", False)),
                track_simd=bool(args.get("track_simd", False)),
            )
        elif mode == "diff":
            if not args.get("other_path"):
                raise ValueError("mode='diff' requires other_path")
            other_rows = load_trace_file(args["other_path"], max_rows=max_scan)
            out = diff_trace_rows(rows, other_rows)
        else:
            raise ValueError(f"unknown trace analysis mode: {mode!r}")
        return {"ok": True, "mode": mode, **out}

    if name == "vmp_probe_crypto":
        payload = bytes.fromhex(str(args["payload_hex"]))
        ts = int(args.get("ts", 1798300000))
        nonce = int(args.get("nonce", 0x11223344))
        dev = str(args.get("device_id") or "probe_dev")
        out_sz = int(args.get("out_size", 32))
        res = Arm64EmuWorkbench.probe_crypto_oracle(
            args["binary"],
            args["symbol"],
            payload,
            lambda wb, p: _standard_sign_call(wb, p, ts, nonce, dev, out_sz),
            max_probe_bytes=int(args.get("max_probe_bytes", 16)),
        )
        if bool(args.get("probe_extra_args", True)):
            base_out = bytes.fromhex(res["baseOutputHex"])
            extra: dict[str, Any] = {}
            mut_dev = (("X" if not dev.startswith("X") else "Y") + dev[1:]) if dev else "X"
            cases = [
                ("ts_plus_1", ts + 1, nonce, dev, 0),
                ("nonce_xor_1", ts, nonce ^ 1, dev, 0),
                ("device_id_flip", ts, nonce, mut_dev, 0),
                ("tracer_pid_4242", ts, nonce, dev, 4242),
            ]
            for label, c_ts, c_nonce, c_dev, c_tpid in cases:
                wb_e = Arm64EmuWorkbench(args["binary"], tracer_pid=c_tpid)
                c_args, c_read = _standard_sign_call(wb_e, payload, c_ts, c_nonce, c_dev, out_sz)
                wb_e.run_call(args["symbol"], c_args, max_insns=3_000_000)
                c_out = c_read(wb_e)
                diff_pos = [j for j in range(min(len(base_out), len(c_out))) if base_out[j] != c_out[j]]
                bit_flips = sum((base_out[j] ^ c_out[j]).bit_count() for j in diff_pos)
                extra[label] = {
                    "changedOutBytes": len(diff_pos),
                    "changedBitFlips": bit_flips,
                    "outputHex": c_out.hex(),
                }
            res["extraArgSensitivity"] = extra
            res["silentAntiTamperDetected"] = extra["tracer_pid_4242"]["changedOutBytes"] > 0
        return {"ok": True, **res}

    if name == "vmp_verify_oracle":
        binary = args["binary"]
        symbol = args["symbol"]
        out_sz = int(args.get("out_size", 32))
        count = int(args.get("count", 100))
        seed = int(args.get("seed", 20261227))
        candidate = load_python_candidate(args["candidate_script"], args["candidate_func"])
        vectors = generate_test_vectors(count, seed=seed)

        # Reusable Unicorn instance across vectors for high speed
        wb = Arm64EmuWorkbench(binary)

        def _emu_oracle(payload: bytes, ts: int, nonce: int, dev: str) -> bytes:
            call_args, reader = _standard_sign_call(wb, payload, ts, nonce, dev, out_sz)
            wb.run_call(symbol, call_args, max_insns=5_000_000)
            out = reader(wb)
            # Free temporary buffers to keep heap bounded across 100+ vectors
            wb.free(call_args[0])
            wb.free(call_args[4])
            wb.free(call_args[5])
            return out

        sec_oracle = bridge.live_oracle if (args.get("use_live_oracle") and bridge is not None) else None
        res = verify_oracle_parity(
            candidate,
            _emu_oracle,
            vectors,
            secondary_oracle_fn=sec_oracle,
            secondary_label=f"{bridge.platform}-live" if bridge else "live",
        )
        return res

    raise ValueError(f"unknown vmp tool: {name!r}")
