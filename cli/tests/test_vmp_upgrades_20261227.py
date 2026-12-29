"""Regression tests for 2026-12-27 VMP capability upgrades:
- PC-side ELF/Mach-O binary VMP indexer (x30 inline jump-table devirt, indirect br, direct svc, white-box LUT)
- Upgraded trace_analysis (x30-ret-table dispatcher, >64KB white-box LUT, track_simd=True ARMv8 crypto/NEON slicing)
- Snapshot-to-Unicorn Arm64EmuWorkbench (L1/L2/L3 ground-truth execution, live AES-128 schedule capture, tamper probe)
- objc_call bare-handle string guard preventing NSString* mis-marshalling crashes
- CLI `idh analyze-binary` command
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from idh import cli
from idh.application import ApplicationService, _guard_objc_call_args
from idh.binary_vmp import analyze_binary_vmp
from idh.device_api import DeviceError
from idh.emu_workbench import Arm64EmuWorkbench
from idh.trace_analysis import analyze_vmp_rows, slice_trace_rows

REPO_ROOT = Path(__file__).resolve().parents[2]
_ENSURE_PATH = REPO_ROOT / "tests" / "vmp_benchmark" / "tools" / "ensure_bench_binary.py"


def _resolve_bench_bin() -> Path | None:
    spec = importlib.util.spec_from_file_location("ensure_bench_binary", _ENSURE_PATH)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ensure_bench_binary()


BENCH_BIN = _resolve_bench_bin()


def test_objc_call_bare_handle_guard_blocks_crash_footgun():
    with pytest.raises(DeviceError) as exc:
        _guard_objc_call_args({"class": "SAKGuardCommon", "selector": "encrypt:", "args": ["h_1_a1b2c3d4"]})
    assert exc.value.code == "invalid_arguments"
    assert '"type":"handle"' in exc.value.message

    # Properly wrapped handle passes
    _guard_objc_call_args({
        "class": "SAKGuardCommon",
        "selector": "encrypt:",
        "args": [{"type": "handle", "value": "h_1_a1b2c3d4"}],
    })
    # Ordinary strings pass
    _guard_objc_call_args({"class": "NSString", "selector": "stringWithString:", "args": ["hello_world"]})
    # Explicit override passes
    _guard_objc_call_args({
        "class": "NSString",
        "selector": "stringWithString:",
        "args": ["h_1_a1b2c3d4"],
        "allow_bare_handle_string": True,
    })


def test_trace_analysis_detects_x30_ret_dispatcher_and_simd_slicing():
    # Meituan-style x30-relative dispatcher trace
    rows = []
    targets = ["0x10001000", "0x10001040", "0x10001080", "0x100010c0"]
    seq = 0
    for idx, tgt in enumerate(targets):
        rows.append({"seq": seq, "addr": "0x1000058c0", "text": "ldr w0, [x30, w0, uxtw #2]"}); seq += 1
        rows.append({"seq": seq, "addr": "0x1000058c4", "text": "add x30, x30, w0, uxtw"}); seq += 1
        rows.append({"seq": seq, "addr": "0x1000058cc", "text": "ret"}); seq += 1
        rows.append({"seq": seq, "addr": tgt, "text": f"mov x1, #{idx}"}); seq += 1
    rep = analyze_vmp_rows(rows)
    assert any(d["pc"] == "0x1000058cc" and d["kind"] == "x30-ret-table" and d["uniqueTargets"] == 4 for d in rep["likelyVmpDispatchers"])

    # ARMv8 crypto + NEON backward slicing with track_simd=True
    simd_trace = [
        {"seq": 0, "addr": "0x1000", "text": "ldp q0, q1, [x0]", "mem": [
            {"op": "r", "addr": "0x5000", "size": 16, "val": "0x11"},
            {"op": "r", "addr": "0x5010", "size": 16, "val": "0x22"},
        ]},
        {"seq": 1, "addr": "0x1004", "text": "aese v0.16b, v1.16b"},
        {"seq": 2, "addr": "0x1008", "text": "aesmc v0.16b, v0.16b"},
        {"seq": 3, "addr": "0x100c", "text": "stp q0, q1, [x2]", "mem": [
            {"op": "w", "addr": "0x6000", "size": 16, "val": "0x33"},
            {"op": "w", "addr": "0x6010", "size": 16, "val": "0x44"},
        ]},
        {"seq": 4, "addr": "0x1010", "text": "ldr x3, [x2]", "mem": [{"op": "r", "addr": "0x6000", "size": 8, "val": "0x33"}]},
    ]
    sliced = slice_trace_rows(simd_trace, register="x3", track_simd=True)
    assert sliced["barrier"] is None
    assert [r["seq"] for r in sliced["selected"]] == [0, 1, 2, 3, 4]


@pytest.mark.skipif(BENCH_BIN is None or not BENCH_BIN.is_file(), reason="compiled in-repo ARM64 VMP benchmark binary not available")
def test_binary_vmp_and_emu_workbench_on_compiled_vmp_benchmark(capsys):
    rep = analyze_binary_vmp(BENCH_BIN)
    assert rep["format"] in {"elf", "macho"}
    assert len(rep["x30InlineDispatchers"]) >= 1
    assert rep["x30InlineDispatchers"][0]["callSites"][0]["stateCount"] == 4
    assert len(rep["indirectBranches"]) >= 1
    assert any(c["sizeBytes"] >= 140000 for c in rep["whiteboxLutCandidates"])

    rc = cli.main(["analyze-binary", str(BENCH_BIN)])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True
    assert len(cli_out["x30InlineDispatchers"]) >= 1

    emu = Arm64EmuWorkbench(BENCH_BIN)
    p = emu.alloc_bytes(b"order_id=1000&sku=vmp_0&qty=1")
    d = emu.alloc_cstr("DEV_BENCH_0000")
    o = emu.malloc(64)
    r2 = emu.run_call("vmp_l2_sign", [p, 29, 1798300000, 0x1A2B3C4D, d, o], record_trace=True, record_mem=True, max_trace_rows=10000)
    assert r2["returnX0"] == 32
    a2 = analyze_vmp_rows(r2["traceRows"])
    assert any(x["kind"] == "x30-ret-table" for x in a2["likelyVmpDispatchers"])
    assert any(x["spanBytes"] > 65536 for x in a2["lookupTableCandidates"])

    r3 = emu.run_call("vmp_l3_sign", [p, 29, 1798300000, 0x1A2B3C4D, d, o])
    assert r3["returnX0"] == 32
    keys = {k["keyHex"] for k in r3["aesSchedules"]}
    assert "7a448dc9e02e7927cfb027c11fb5607d" in keys
    assert "9e217c4ba8035fd147c62e89b10fa36c" in keys
