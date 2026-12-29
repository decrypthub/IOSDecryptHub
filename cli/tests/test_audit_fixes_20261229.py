"""Regression tests for 2026-12-29 IDH audit fixes (from real iOS reverse-engineering sessions):
- Unified objc_call typed-arg schema across CLI validator and native dh_objc_ext.m
- Large (>64 MiB) Mach-O pull_image / dump_memory_to_file streaming + --offset support
- `idh status --target`, `idh call --timeout` & auto-raised RPC timeout with `--wait-timeout`,
  and `IDHSession.list_processes()` convenience helper.
"""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import threading
import pytest

from idh import cli
from idh.application import ApplicationService, _MAX_DUMP_MEMORY_BYTES, _guard_objc_call_args
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceError, IDHSession, PROTOCOL
from idh.models import AppEndpoint


def test_objc_call_validator_accepts_unified_native_and_cli_typed_kinds():
    """Both native dh_objc_ext.m kinds (string/data/pointer/object/float/sel/i32/i64/u32/u64/noop_block)
    and CLI alias kinds (nsstring/cstr/nsdata_b64/nsdata/ptr/selector/class) must validate cleanly."""
    _guard_objc_call_args({
        "args": [
            {"type": "string", "value": "hello"},
            {"type": "nsstring", "value": "world"},
            {"type": "cstr", "value": "raw-cstr"},
            {"type": "data", "hex": "deadbeef"},
            {"type": "data", "base64": base64.b64encode(b"abc").decode("ascii")},
            {"type": "data", "value": "utf8-bytes"},
            {"type": "nsdata", "value": base64.b64encode(b"abc").decode("ascii")},
            {"type": "nsdata_b64", "value": base64.b64encode(b"xyz").decode("ascii")},
            {"type": "pointer", "value": "0x100004000"},
            {"type": "ptr", "value": 4096},
            {"type": "object", "value": "h_1_deadbeef"},
            {"type": "object", "value": "0x123456789"},
            {"type": "handle", "value": "h_2_cafebabe"},
            {"type": "int", "value": -1},
            {"type": "i32", "value": "-42"},
            {"type": "i64", "value": "0x7fffffffffffffff"},
            {"type": "uint", "value": 100},
            {"type": "u32", "value": "42"},
            {"type": "u64", "value": "0x100"},
            {"type": "float", "value": 1.5},
            {"type": "double", "value": "3.14159"},
            {"type": "bool", "value": False},
            {"type": "sel", "value": "description"},
            {"type": "selector", "value": "length"},
            {"type": "class", "value": "NSData"},
            {"type": "block", "arity": 2, "record_callback": True},
            {"type": "noop_block", "arity": 1},
            {"type": "null"},
            {"type": "nil"},
        ]
    })

    # Invalid hex in data rejected
    with pytest.raises(DeviceError) as exc:
        _guard_objc_call_args({"args": [{"type": "data", "hex": "zzzz"}]})
    assert exc.value.code == "invalid_arguments"

    # NaN / inf in float/double rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "double", "value": float("nan")}]})
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "float", "value": "inf"}]})

    # Negative u64 string rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "u64", "value": "-5"}]})

    # Invalid object address rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "object", "value": "not_an_addr"}]})


def test_pull_image_supports_large_cap_and_offset_slice(tmp_path: Path):
    """Large (>64 MiB) images must not fail the old 64 MiB cap, and --offset must slice cleanly."""
    assert _MAX_DUMP_MEMORY_BYTES >= 512 * 1024 * 1024
    seen_reads: list[dict] = []

    class _DummyService(ApplicationService):
        def __init__(self):
            self.client = None  # type: ignore[assignment]

        def select_process(self, bundle_id=None, generation=None):
            from idh.application import ProcessTarget
            return ProcessTarget(bundle_id="com.meituan.imeituan", generation="gen-1", pid=999)

        def invoke(self, operation: str, arguments: dict | None = None, *, allow_mutation: bool = False):
            args = dict(arguments or {})
            if operation == "list_loaded_images":
                return {
                    "images": [
                        {
                            "name": "imeituan",
                            "path": "/var/containers/Bundle/Application/X/imeituan.app/imeituan",
                            "main": True,
                            "load_address": "0x100000000",
                            "text_start": "0x100000000",
                            "text_size": 140_263_424,
                            "slide": "0x0",
                        }
                    ]
                }
            if operation == "read_memory":
                seen_reads.append(args)
                sz = int(args["size"])
                return {
                    "base64": base64.b64encode(b"\xab" * sz).decode("ascii"),
                    "truncated": False,
                }
            raise AssertionError(f"unexpected op {operation}")

    svc = _DummyService()
    out_file = tmp_path / "slice.bin"
    res = svc.pull_image(out_file, image="main", offset=0x10000, size=1024, chunk_size=512)
    assert res["ok"] is True
    assert res["address"] == "0x100010000"
    assert res["offset"] == 0x10000
    assert res["bytes"] == 1024
    assert len(seen_reads) == 2
    assert seen_reads[0]["address"] == "0x100010000"
    assert seen_reads[1]["address"] == "0x100010200"

    # Negative offset or offset >= text_size rejected cleanly
    with pytest.raises(DeviceError):
        svc.pull_image(tmp_path / "bad1.bin", offset=-1, size=16)
    with pytest.raises(DeviceError):
        svc.pull_image(tmp_path / "bad2.bin", offset=200_000_000)

    # Size exceeding 512 MiB cap still rejected
    with pytest.raises(DeviceError) as cap_exc:
        svc.dump_memory_to_file("0x100000000", _MAX_DUMP_MEMORY_BYTES + 1, tmp_path / "too_big.bin")
    assert cap_exc.value.code == "invalid_arguments"


def test_cli_status_target_and_call_timeout_parsing(monkeypatch, capsys):
    parser = cli.build_parser()
    # `idh status --target ...` parses without error
    ns_status = parser.parse_args(["status", "--target", "192.168.1.5:8088", "--json"])
    assert ns_status.target == "192.168.1.5:8088"

    # `idh call ... --timeout 45` parses without error
    ns_call = parser.parse_args(["call", "relaunch_app", "--wait", "--wait-timeout", "30", "--timeout", "45"])
    assert ns_call.timeout == 45.0
    assert ns_call.wait_timeout == 30.0

    # `idh pull-image ... --offset 65536` parses without error
    ns_pull = parser.parse_args(["pull-image", "main", "-o", "out.bin", "--offset", "65536", "--size", "4096"])
    assert ns_pull.offset == 65536
    assert ns_pull.size == 4096

    # Verify _run_call auto-raises rpc_timeout when --wait-timeout > 18s
    captured_rpc_timeouts: list[float | None] = []
    ep = AppEndpoint.from_url("http://127.0.0.1:8088").with_kind("device")
    monkeypatch.setattr(cli.connections, "manual_endpoints", lambda *a, **kw: [ep])
    monkeypatch.setattr(cli.connections, "resolve_device", lambda *a, **kw: ep)

    class _FakeService:
        def __init__(self, client):
            self.client = client

        def targets(self):
            return []

        def execute(self, name, arguments, *, allow_mutation=False, resolve_unique_process=False):
            return {"ok": True, "op": name}

        def wait_for_process(self, bundle_id, *, previous_generations=None, timeout=15.0):
            return {"ok": True, "bundleId": bundle_id, "timeout": timeout}

    def _fake_device_client(endpoint, *, rpc_timeout=None):
        captured_rpc_timeouts.append(rpc_timeout)
        return object()

    monkeypatch.setattr(cli, "_device_client", _fake_device_client)
    monkeypatch.setattr(cli, "ApplicationService", _FakeService)

    rc = cli.main([
        "--no-auto-update",
        "call", "relaunch_app",
        "--bundle-id", "com.meituan.imeituan",
        "--allow-mutation", "--wait", "--wait-timeout", "35", "--json",
    ])
    assert rc == 0
    assert captured_rpc_timeouts == [35.0]
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["waited"]["timeout"] == 35.0


def test_idh_session_list_processes():
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            body = json.dumps({
                "ok": True,
                "service": "idhjd",
                "productContract": dict(DEVICE_PRODUCT_CONTRACT),
                "apps": [
                    {"bundleId": "com.meituan.imeituan", "pid": 4321, "processGeneration": "gen-abc"},
                    {"bundleId": "invalid-missing-pid"},
                ],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        with IDHSession(f"http://127.0.0.1:{port}", verify_contract=False) as sess:
            procs = sess.list_processes()
            assert procs == [{"bundleId": "com.meituan.imeituan", "pid": 4321, "processGeneration": "gen-abc"}]
    finally:
        server.shutdown()
        server.server_close()


def test_macho_execute_pagezero_and_darwin_svc_emulation(tmp_path):
    """Regression: MH_EXECUTE with 4GiB __PAGEZERO must load without slide/OOM, and Darwin svc #0x80 must use X16."""
    import struct
    from decrypthub_vmp_core.binary_loader import index_macho_cfstrings, load_binary
    from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench

    # Build valid ARM64 Mach-O MH_EXECUTE: __PAGEZERO (0x0..0x100000000) + __TEXT (0x100000000..0x100004000)
    # Function at 0x100001000: mov x16, #20 (Darwin getpid); svc #0x80; ret
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 2, 72 + 72 + 80 * 3, 0x200085, 0)
    lc_pz = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__PAGEZERO".ljust(16, b"\x00"), 0, 0x100000000, 0, 0, 0, 0, 0, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80 * 3, b"__TEXT".ljust(16, b"\x00"), 0x100000000, 0x4000, 0, 0x4000, 5, 5, 3, 0)
    sec_text = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100001000, 0x100, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    sec_ustring = struct.pack("<16s16sQQIIIIIIII", b"__ustring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100002000, 0x40, 0x2000, 1, 0, 0, 0, 0, 0, 0)
    sec_cfstr = struct.pack("<16s16sQQIIIIIIII", b"__cfstring".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x100002100, 0x20, 0x2100, 3, 0, 0, 0, 0, 0, 0)
    blob = bytearray(0x4000)
    header_bytes = hdr + lc_pz + lc_txt + sec_text + sec_ustring + sec_cfstr
    blob[:len(header_bytes)] = header_bytes
    # 0x100001000: movz x16, #20; svc #0x80; ret
    blob[0x1000:0x100C] = struct.pack("<III", 0xD2800290, 0xD4001001, 0xD65F03C0)
    # 0x100001020: movz x16, #26 (Darwin ptrace); movz x0, #31 (PT_DENY_ATTACH); svc #0x80; ret
    blob[0x1020:0x1030] = struct.pack("<IIII", 0xD2800350, 0xD28003E0, 0xD4001001, 0xD65F03C0)
    # 0x100002000: UTF-16LE "中文AB" (4 UTF-16 code units = 8 bytes)
    u16_bytes = "中文AB".encode("utf-16-le")
    blob[0x2000:0x2000 + len(u16_bytes)] = u16_bytes
    # 0x100002100: CFConstantString [isa=0, flags=0x7d0 (UTF-16 bit 0x10 set), ptr=0x100002000, len=4]
    blob[0x2100:0x2120] = struct.pack("<QQQQ", 0, 0x7D0, 0x100002000, 4)

    p = tmp_path / "ios_main_exec"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert all(s.name != "__PAGEZERO" for s in img.segments)
    cfstrings = index_macho_cfstrings(img)
    assert len(cfstrings) == 1 and cfstrings[0]["text"] == "中文AB"

    wb = Arm64EmuWorkbench(p)
    assert wb.image_slide == 0
    r_pid = wb.run_call(0x100001000, [])
    assert r_pid["completed"] is True
    assert r_pid["returnX0"] == 12345
    assert r_pid["syscalls"][-1]["abi"] == "darwin"
    assert r_pid["syscalls"][-1]["name"] == "getpid"

    r_pt = wb.run_call(0x100001020, [])
    assert r_pt["completed"] is True
    assert r_pt["returnX0"] == 0
    assert r_pt["syscalls"][-1]["name"] == "ptrace"

    # Leading underscore Mach-O stub resolution & CC_SHA256 alias
    assert wb._get_or_create_stub("_memcpy") == wb._stub_by_name["memcpy"]
    assert wb._get_or_create_stub("_CC_SHA256") == wb._stub_by_name["CC_SHA256"]


def test_binary_vmp_x30_sxtw_and_stack_vm_ldp_stp_and_prompt_hashes():
    """Regression: x30 sxtw/ldrsw detection, Stack-VM ldp/stp lifting, clean IDH TraceDB comments, and LF skill hashes."""
    import hashlib
    import struct
    from decrypthub_vmp_core.binary_loader import LoadedImage, Section, Segment
    from decrypthub_vmp_core.binary_vmp import detect_x30_dispatchers
    from decrypthub_vmp_core.tracedb import _write_tracedb_disasm_scripts
    from decrypthub_vmp_core.vm_handler_lifter import _lift_vm_handler_body

    # 1) x30 dispatcher with `ldrsw x8, [x30, w0, uxtw #2]; add x30, x30, x8; ret`
    code = struct.pack("<IIII", 0xD503201F, 0xB8A05BC8, 0x8B0803DE, 0xD65F03C0)
    img = LoadedImage(
        path="mem.bin",
        fmt="macho",
        data=code,
        segments=[Segment("__TEXT", 0x1000, len(code), 0, len(code), True, False, True)],
        sections=[Section("__text", "__TEXT", 0x1000, len(code), 0, True, False)],
    )
    disps = detect_x30_dispatchers(img)
    assert len(disps) == 1
    assert disps[0]["dispatcherVa"] == "0x1004"

    # 2) Stack-VM handler using `ldp x0, x1, [x22, #-16]!` -> `eor x0, x0, x1` -> `str x0, [x22], #8`
    lifted = _lift_vm_handler_body(
        [
            "0x2000: ldp x0, x1, [x22, #-16]!",
            "0x2004: eor x0, x0, x1",
            "0x2008: str x0, [x22], #8",
            "0x200c: b 0x1000",
        ],
        vpc_reg="x23",
        vpc_delta=0,
        decoded_fields={},
        vm_ctx_regs={"x22", "x23"},
        stride_bytes=4,
        vsp_base_reg="x22",
        vsp_elem_bytes=8,
    )
    assert lifted["liftedSemantics"] is not None
    assert "vsp[-2]" in lifted["liftedSemantics"]
    assert "vsp[-1]" in lifted["liftedSemantics"]
    assert "vsp -= 1" in lifted["liftedSemantics"]

    # 3) Prompts: no bogus ObjC type-encoding descriptor example, and all skills match LF sha256
    prompts_dir = Path(__file__).resolve().parents[1] / "src" / "idh" / "prompts"
    idx = json.loads((prompts_dir / "index.json").read_text(encoding="utf-8"))
    for sk in idx["skills"]:
        raw = (prompts_dir / sk["file"]).read_bytes()
        assert b"\r" not in raw, f"prompt skill {sk['file']} must use LF line endings"
        assert hashlib.sha256(raw).hexdigest() == sk["sha256"], f"sha256 mismatch for {sk['file']}"
    dyn_skill = (prompts_dir / "skills" / "dynamic-hook-and-trace.md").read_text(encoding="utf-8")
    assert '"type":"q"' not in dyn_skill
    assert '"type":"int|uint|bool' in dyn_skill

    # 4) TraceDB scripts carry neutral DecryptHub branding, not stale ADH-only tags
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        scripts = _write_tracedb_disasm_scripts(Path(td))
        ida_txt = Path(scripts["idaScript"]).read_text(encoding="utf-8")
        ghidra_txt = Path(scripts["ghidraScript"]).read_text(encoding="utf-8")
        assert "[ADH TraceDB]" not in ida_txt and "[DecryptHub TraceDB]" in ida_txt
        assert "[ADH TraceDB]" not in ghidra_txt and "[DecryptHub TraceDB]" in ghidra_txt


def test_macho_chained_fixups_lse_darwin_varargs_and_non_svc_trap(tmp_path):
    """Regression: Mach-O LC_DYLD_CHAINED_FIXUPS rebase/bind (including ___stack_chk_guard),
    Darwin ARM64 stack-passed snprintf varargs, ARMv8.1 LSE ldaddal, and non-SVC brk stop."""
    import struct
    from decrypthub_vmp_core.binary_loader import load_binary
    from decrypthub_vmp_core.emu_workbench import Arm64EmuWorkbench

    # Layout (0x4000 bytes total):
    #   __TEXT       vm 0x0000..0x2000 (file 0x0000..0x2000)
    #   __DATA_CONST vm 0x2000..0x3000 (file 0x2000..0x3000)
    #     0x2000: rebase -> 0x1040 (helper returning 0x42)
    #     0x2008: bind ord 0 -> ___stack_chk_guard
    #     0x2010: bind ord 1 -> _snprintf
    #   __LINKEDIT   vm 0x3000..0x4000 (file 0x3000..0x4000), LC_DYLD_CHAINED_FIXUPS at 0x3000
    ncmds = 4
    sizeofcmds = 72 + 80 + 72 + 72 + 16
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, sizeofcmds, 0x100085, 0)
    lc_txt = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"), 0, 0x2000, 0, 0x2000, 5, 5, 1, 0)
    sec_txt = struct.pack("<16s16sQQIIIIIIII", b"__text".ljust(16, b"\x00"), b"__TEXT".ljust(16, b"\x00"), 0x1000, 0x200, 0x1000, 2, 0, 0, 0x80000400, 0, 0, 0)
    lc_dc = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__DATA_CONST".ljust(16, b"\x00"), 0x2000, 0x1000, 0x2000, 0x1000, 3, 1, 0, 0)
    lc_le = struct.pack("<II16sQQQQIIII", 0x19, 72, b"__LINKEDIT".ljust(16, b"\x00"), 0x3000, 0x1000, 0x3000, 0x1000, 1, 1, 0, 0)

    # Build LC_DYLD_CHAINED_FIXUPS payload
    syms_blob = b"\x00___stack_chk_guard\x00_snprintf\x00"
    off_guard = 1
    off_snprintf = syms_blob.index(b"_snprintf")
    # starts_in_image at offset 0x20: seg_count=3, seg_info_offset=[0, 16, 0]
    starts_in_seg = struct.pack("<IHHQIH", 24, 0x1000, 6, 0x2000, 0, 1) + struct.pack("<H", 0)
    starts_in_img = struct.pack("<IIII", 3, 0, 16, 0) + starts_in_seg
    starts_off = 0x20
    imports_off = 0x50
    symbols_off = 0x60
    fixups_hdr = struct.pack("<7I", 0, starts_off, imports_off, symbols_off, 2, 1, 0)
    imp_tbl = struct.pack("<II", (off_guard << 9) | 1, (off_snprintf << 9) | 1)
    fixups_blob = bytearray(0x100)
    fixups_blob[0:len(fixups_hdr)] = fixups_hdr
    fixups_blob[starts_off:starts_off + len(starts_in_img)] = starts_in_img
    fixups_blob[imports_off:imports_off + len(imp_tbl)] = imp_tbl
    fixups_blob[symbols_off:symbols_off + len(syms_blob)] = syms_blob

    lc_fixups = struct.pack("<IIII", 0x80000034, 16, 0x3000, len(fixups_blob))
    blob = bytearray(0x4000)
    head = hdr + lc_txt + sec_txt + lc_dc + lc_le + lc_fixups
    blob[:len(head)] = head

    # Chained pointers in __DATA_CONST (format 6: DYLD_CHAINED_PTR_64_OFFSET, stride=4):
    #   0x2000: rebase target=0x1040, next=2 (8 bytes -> 0x2008)
    #   0x2008: bind ordinal=0 (___stack_chk_guard), next=2 (8 bytes -> 0x2010)
    #   0x2010: bind ordinal=1 (_snprintf), next=0 (end)
    p0 = (2 << 51) | 0x1040
    p1 = (1 << 63) | (2 << 51) | 0
    p2 = (1 << 63) | (0 << 51) | 1
    blob[0x2000:0x2018] = struct.pack("<QQQ", p0, p1, p2)
    blob[0x3000:0x3000 + len(fixups_blob)] = fixups_blob

    # 0x1000: test_canary_and_rebase(): load rebased fn ptr & guard canary, return canary
    #   adrp x8, #0x2000; ldr x9, [x8, #8]; ldr x0, [x9]; ret
    blob[0x1000:0x1010] = struct.pack("<IIII", 0xB0000008, 0xF9400509, 0xF9400120, 0xD65F03C0)
    # 0x1020: test_rebased_call(): adrp x8, #0x2000; ldr x9, [x8]; br x9
    blob[0x1020:0x102C] = struct.pack("<III", 0xB0000008, 0xF9400109, 0xD61F0120)
    # 0x1040: helper(): mov x0, #0x42; ret
    blob[0x1040:0x1048] = struct.pack("<II", 0xD2800840, 0xD65F03C0)
    # 0x1060: test_snprintf(dst=x0, cap=x1, fmt=x2, arg1=x3, arg2=x4):
    #   sub sp, sp, #0x20; stp x29, x30, [sp, #0x10]; stp x3, x4, [sp];
    #   adrp x8, #0x2000; ldr x9, [x8, #0x10]; blr x9;
    #   ldp x29, x30, [sp, #0x10]; add sp, sp, #0x20; ret
    blob[0x1060:0x1084] = struct.pack(
        "<IIIIIIIII",
        0xD10083FF, 0xA9017BFD, 0xA90013E3,
        0xB0000008, 0xF9400909, 0xD63F0120,
        0xA9417BFD, 0x910083FF, 0xD65F03C0,
    )
    # 0x10A0: test_lse(ptr=x0, delta=x1): ldaddal x1, x0, [x0]; ret
    blob[0x10A0:0x10A8] = struct.pack("<II", 0xF8E10000, 0xD65F03C0)
    # 0x10C0: test_brk(): brk #0; ret
    blob[0x10C0:0x10C8] = struct.pack("<II", 0xD4200000, 0xD65F03C0)

    p = tmp_path / "chained_fixup.dylib"
    p.write_bytes(bytes(blob))

    img = load_binary(p)
    assert img.relatives[0x2000] == 0x1040
    assert img.imports[0x2008] == "___stack_chk_guard"
    assert img.imports[0x2010] == "_snprintf"

    wb = Arm64EmuWorkbench(p)
    r_guard = wb.run_call(wb.image_slide + 0x1000, [])
    assert r_guard["completed"] is True
    assert r_guard["returnX0"] == 0x5A5A_CAFE_BABE_1337

    r_rebase = wb.run_call(wb.image_slide + 0x1020, [])
    assert r_rebase["completed"] is True
    assert r_rebase["returnX0"] == 0x42

    dst = wb.malloc(64)
    fmt = wb.alloc_cstr("%02x:%s")
    tag = wb.alloc_cstr("ok")
    r_sn = wb.run_call(wb.image_slide + 0x1060, [dst, 64, fmt, 0xAB, tag])
    assert r_sn["completed"] is True
    assert wb.read_cstr(dst) == b"ab:ok"

    ctr = wb.malloc(16)
    wb.uc.mem_write(ctr, struct.pack("<Q", 41))
    r_lse = wb.run_call(wb.image_slide + 0x10A0, [ctr, 1])
    assert r_lse["completed"] is True
    assert r_lse["returnX0"] == 41
    assert struct.unpack("<Q", bytes(wb.uc.mem_read(ctr, 8)))[0] == 42

    r_brk = wb.run_call(wb.image_slide + 0x10C0, [], max_insns=1000)
    assert r_brk["completed"] is False
    assert len(r_brk["syscalls"]) == 1 and r_brk["syscalls"][0]["abi"] == "fault"
