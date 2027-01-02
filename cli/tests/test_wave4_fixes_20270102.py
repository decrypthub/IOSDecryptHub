"""Regression tests for 2027-01-02 Wave-4 P0-P2 IDH fixes (items 1-15)."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import socket
import struct
import threading
from typing import Any

import pytest

from idh import device_api
from idh.application import ApplicationService, _guard_operation_inputs
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient, DeviceError, PROTOCOL
from idh.device_mcp import DeviceMCPServer, _MCP_RESPONSE_BUDGET, mcp_result
from idh.models import AppEndpoint
from test_live_bridge_v2_20261231 import (
    _MockDeviceClient,
    _build_synthetic_shared_cache_macho,
    _mem_reader_from_segments,
    _op,
)


# ---------------------------------------------------------------------------
# Item 3: Double allow_mutation mirror on native_call & hook_*
# ---------------------------------------------------------------------------
def test_item03_allow_mutation_mirrored_only_when_declared_in_schema() -> None:
    native_call_op = _op("native_call", process=True, read_only=False)
    native_call_op["inputSchema"] = {
        "type": "object",
        "required": ["allow_mutation"],
        "properties": {
            "allow_mutation": {"type": "boolean"},
            "symbol": {"type": "string"},
        },
    }
    hook_inline_op = _op("hook_inline", process=True, read_only=False)
    hook_inline_op["inputSchema"] = {
        "type": "object",
        "properties": {
            "allow_mutation": {"type": "boolean"},
            "addr": {"type": "string"},
            "override_return": {"type": "integer"},
        },
    }
    stop_app_op = _op("stop_app", process=False, read_only=False)
    stop_app_op["inputSchema"] = {
        "type": "object",
        "properties": {"bundleId": {"type": "string"}},
    }

    client = _MockDeviceClient(
        device_ops=[stop_app_op],
        process_ops=[native_call_op, hook_inline_op],
        handlers={
            "native_call": lambda a: {"ok": True, "echo": a},
            "hook_inline": lambda a: {"ok": True, "echo": a},
            "stop_app": lambda a: {"ok": True, "echo": a},
        },
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    server = DeviceMCPServer(app)

    # 1. idh_call_operation mirrors allow_mutation=True for native_call
    r1 = server.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "idh_call_operation", "arguments": {
            "operation": "native_call",
            "arguments": {"symbol": "getpid"},
            "allow_mutation": True,
        }},
    })
    assert r1 is not None and r1["result"]["isError"] is False
    assert r1["result"]["structuredContent"]["echo"]["allow_mutation"] is True

    # 2. idh_call_operation does NOT inject allow_mutation into stop_app (not in schema)
    r2 = server.handle({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "idh_call_operation", "arguments": {
            "operation": "stop_app",
            "arguments": {"bundleId": "com.demo.vmp"},
            "allow_mutation": True,
        }},
    })
    assert r2 is not None and r2["result"]["isError"] is False
    assert "allow_mutation" not in r2["result"]["structuredContent"]["echo"]

    # 3. idh_batch_operations mirrors allow_mutation=True for hook_inline (both top-level & step-level)
    r3 = server.handle({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "idh_batch_operations", "arguments": {
            "allow_mutation": True,
            "steps": [
                {"operation": "hook_inline", "arguments": {"addr": "0x100004000", "override_return": 1}},
                {"operation": "native_call", "arguments": {"symbol": "getpid"}},
                {"operation": "hook_inline", "arguments": {"addr": "0x100004004", "allow_mutation": False}},
            ],
        }},
    })
    assert r3 is not None and r3["result"]["isError"] is False
    results = r3["result"]["structuredContent"]["results"]
    assert results[0]["result"]["echo"]["allow_mutation"] is True
    assert results[1]["result"]["echo"]["allow_mutation"] is True
    # Explicit inner allow_mutation=False is preserved via setdefault
    assert results[2]["result"]["echo"]["allow_mutation"] is False


# ---------------------------------------------------------------------------
# Item 6: CLI _STRICT_ADDR_OPS alignment & strict address validation
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("op,field", [
    ("get_memory_mapping", "address"),
    ("search_memory", "address"),
    ("analyze_function", "address"),
    ("disassemble", "address"),
    ("disassemble_function", "address"),
    ("find_xrefs", "address"),
    ("find_string_refs", "address"),
    ("find_function_refs", "target"),
    ("symbolicate", "address"),
    ("hook_inline", "addr"),
    ("hook_inline", "rva"),
    ("hook_inline", "vmaddr"),
    ("hook_inline", "expected_vmaddr"),
    ("trace_function", "addr"),
    ("trace_function", "start_pc"),
    ("trace_live_arm", "start_pc"),
    ("trace_control_arm", "start_pc"),
    ("prepare_control_trace", "address"),
    ("native_call", "addr"),
    ("native_call", "rva"),
    ("native_call", "vmaddr"),
])
def test_item06_strict_addr_ops_rejects_bad_and_accepts_valid(op: str, field: str) -> None:
    _guard_operation_inputs(op, {field: "0x100004000"})
    _guard_operation_inputs(op, {field: "16"})
    _guard_operation_inputs(op, {field: 0x100004000})

    for bad in ("not_hex", "", "   ", "-1", "+0x10", "0x1_000", "0x10000000000000000", True, -4, 1 << 64):
        with pytest.raises(DeviceError) as exc:
            _guard_operation_inputs(op, {field: bad})
        assert exc.value.code == "invalid_arguments", f"{op}.{field}={bad!r} must fail"


# ---------------------------------------------------------------------------
# Item 9: DeviceClient Keep-Alive probe, no mutating POST retry, oversized reset
# ---------------------------------------------------------------------------
def test_item09_idle_closed_socket_probed_and_mutating_post_never_retried() -> None:
    """1) Idle-closed socket is detected via select() before POST so only 1 POST reaches server.
    2) If server closes mid-POST (RemoteDisconnected), mutating POST is NOT retried!
    3) GET /health retries once on reused-socket disconnect."""
    state: dict[str, Any] = {"post_count": 0, "health_count": 0, "mode": "ok"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj: dict[str, Any], *, keep_alive: bool = True) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "keep-alive" if keep_alive else "close")
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            state["health_count"] += 1
            if state["mode"] == "drop_first_health" and state["health_count"] == 2:
                self.close_connection = True
                return
            self._send_json({
                "ok": True,
                "service": "idhjd",
                "productContract": dict(DEVICE_PRODUCT_CONTRACT),
                "apps": [],
            })
            if state["mode"] == "close_after_health":
                # Simulate idle server FIN after sending keep-alive header!
                self.close_connection = True

        def do_POST(self):
            state["post_count"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            if state["mode"] == "drop_post":
                # Drop socket AFTER receiving mutating POST body (RemoteDisconnected)
                self.close_connection = True
                return
            self._send_json({
                "protocol": PROTOCOL,
                "requestId": req["requestId"],
                "ok": True,
                "data": {"ok": True, "op": req["operation"]},
            })

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        ep = AppEndpoint.from_url(f"http://127.0.0.1:{port}").with_kind("device")

        # Case A: Server closes idle socket after /health; select() discards it BEFORE POST.
        state["mode"] = "close_after_health"
        with DeviceClient(ep, verify_contract=False, keep_alive=True) as client:
            client.health()
            # Give server thread a brief moment to send FIN on the idle socket
            import time
            time.sleep(0.05)
            state["mode"] = "ok"
            res = client.call("native_call", {"symbol": "once"})
            assert res["ok"] is True
            assert state["post_count"] == 1

        # Case B: Server drops connection AFTER receiving a mutating POST -> MUST NOT retry!
        state["post_count"] = 0
        state["mode"] = "ok"
        with DeviceClient(ep, verify_contract=False, keep_alive=True) as client:
            client.health()
            state["mode"] = "drop_post"
            with pytest.raises(DeviceError) as exc:
                client.call("native_call", {"symbol": "mutate_once"})
            assert exc.value.code == "device_unavailable"
            assert state["post_count"] == 1, "Mutating POST must NEVER be retried on RemoteDisconnected!"

        # Case C: Reused GET /health DOES retry once on RemoteDisconnected and succeeds
        state["health_count"] = 0
        state["mode"] = "ok"
        with DeviceClient(ep, verify_contract=False, keep_alive=True) as client:
            client.health()
            state["mode"] = "drop_first_health"
            h2 = client.health()
            assert h2["ok"] is True
            assert state["health_count"] == 3
    finally:
        server.shutdown()
        server.server_close()


def test_item09_oversized_response_resets_keepalive_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(device_api, "MAX_RESPONSE_BYTES", 512)
    req_idx = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            req_idx["n"] += 1
            if req_idx["n"] == 1:
                body = json.dumps({"ok": True, "pad": "X" * 4096}).encode("utf-8")
            else:
                body = json.dumps({
                    "ok": True,
                    "service": "idhjd",
                    "productContract": dict(DEVICE_PRODUCT_CONTRACT),
                    "apps": [],
                }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        ep = AppEndpoint.from_url(f"http://127.0.0.1:{port}").with_kind("device")
        with DeviceClient(ep, verify_contract=False, keep_alive=True) as client:
            with pytest.raises(DeviceError) as exc:
                client.health()
            assert exc.value.code == "device_response_too_large"
            assert client._conn is None, "Oversized response must reset pooled connection"
            # Next request succeeds cleanly on a fresh socket (no leftover body bytes!)
            ok = client.health()
            assert ok["ok"] is True
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Item 10: LiveBridge _read_mem >256 KiB chunking, _rpc_call void/nil, _live_oracle
# ---------------------------------------------------------------------------
def test_item10_live_bridge_chunked_read_void_objc_and_live_oracle() -> None:
    total_len = 600_000
    blob = bytes((i * 37) & 0xFF for i in range(total_len))
    base_va = 0x100000000
    read_sizes: list[int] = []
    seen_objc_calls: list[dict[str, Any]] = []
    seen_native_calls: list[dict[str, Any]] = []

    def handle_read_mem(args: dict[str, Any]) -> dict[str, Any]:
        addr = int(args["address"], 0)
        sz = int(args["size"])
        assert sz <= 262144
        read_sizes.append(sz)
        off = addr - base_va
        chunk = blob[off:off + sz]
        return {"base64": base64.b64encode(chunk).decode("ascii")}

    def handle_oop_read(args: dict[str, Any]) -> dict[str, Any]:
        addr = int(args["addr"], 0)
        sz = int(args["size"])
        assert sz <= 262144
        off = addr - base_va
        chunk = blob[off:off + sz]
        return {"base64": base64.b64encode(chunk).decode("ascii")}

    def handle_objc(args: dict[str, Any]) -> dict[str, Any]:
        seen_objc_calls.append(args)
        if args["selector"] == "resetCache":
            return {"return_type": "v", "result": "(void)"}
        if args["selector"] == "missingValue":
            return {"return_type": "@", "returned_nil": True, "result": "(nil)"}
        return {"data_hex": "deadbeef"}

    def handle_native(args: dict[str, Any]) -> dict[str, Any]:
        seen_native_calls.append(args)
        return {"retval": "0x0", "retval_dec": 0, "buffers": [{"arg": 5, "length": 4, "afterHex": "cafebabe"}]}

    client = _MockDeviceClient(
        device_ops=[_op("oop_memory_read", process=False)],
        process_ops=[
            _op("read_memory", process=True),
            _op("objc_call", process=True, read_only=False),
            _op("native_call", process=True, read_only=False),
        ],
        handlers={
            "read_memory": handle_read_mem,
            "oop_memory_read": handle_oop_read,
            "objc_call": handle_objc,
            "native_call": handle_native,
        },
    )
    server = DeviceMCPServer(ApplicationService(client))  # type: ignore[arg-type]

    # 1. >256 KiB chunked read (injected + Mode-0)
    b_inj = server._build_vmp_live_bridge({})
    got_inj = b_inj.read_mem(base_va, total_len)
    assert got_inj == blob
    assert read_sizes == [262144, 262144, 75712]

    b_oop = server._build_vmp_live_bridge({"pid": 1234})
    assert b_oop.read_mem(base_va, total_len) == blob

    # 2. _rpc_call ObjC void and nil return None (not "(void)" / "(nil)")
    assert b_inj.rpc_call is not None
    r_void = b_inj.rpc_call({"kind": "objc", "class": "Foo", "selector": "resetCache", "isClassMethod": True})
    assert r_void["ok"] is True and r_void["ret"] is None and r_void["result"] is None
    r_nil = b_inj.rpc_call({"kind": "objc", "class": "Foo", "selector": "missingValue", "isClassMethod": True})
    assert r_nil["ok"] is True and r_nil["ret"] is None

    # 3. _live_oracle ObjC honors arg_template + instance receiver (handle/object)
    b_objc_oracle = server._build_vmp_live_bridge({
        "symbol": "-[Signer signData:ts:tag:]",
        "handle": "h_1_aabbccdd",
        "arg_template": ["$payload_ptr", "$ts", {"type": "string", "value": "v2"}],
    })
    assert b_objc_oracle.live_oracle is not None
    sig = b_objc_oracle.live_oracle(b"abc", 1700000001, 99, "dev1")
    assert sig == b"\xde\xad\xbe\xef"
    last_objc = seen_objc_calls[-1]
    assert last_objc["class_method"] is False
    assert last_objc["handle"] == "h_1_aabbccdd"
    assert len(last_objc["args"]) == 3
    assert last_objc["args"][0] == {"type": "data", "hex": "616263"}
    assert last_objc["args"][1] == {"type": "int", "value": 1700000001}
    assert last_objc["args"][2] == {"type": "string", "value": "v2"}

    # 4. _live_oracle native passes vmaddr (not raw addr) when binary is specified
    b_nat_oracle = server._build_vmp_live_bridge({
        "binary": "/tmp/app.macho",
        "image": "MyCore.framework",
        "symbol": "0x100008400",
        "out_size": 4,
    })
    assert b_nat_oracle.live_oracle is not None
    out = b_nat_oracle.live_oracle(b"msg", 1, 2, "dev")
    assert out == b"\xca\xfe\xba\xbe"
    last_nat = seen_native_calls[-1]
    assert last_nat["vmaddr"] == "0x100008400"
    assert "addr" not in last_nat
    assert last_nat["image"] == "MyCore.framework"


# ---------------------------------------------------------------------------
# Item 11: pull_live_trace preserves q0_q31, nzcv, flags, compact x0
# ---------------------------------------------------------------------------
def test_item11_pull_live_trace_preserves_simd_nzcv_flags_and_compact_x0(tmp_path: Path) -> None:
    simd_vec = [f"{i:032x}" for i in range(32)]
    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("trace_live_read", process=True)],
        handlers={
            "trace_live_read": {
                "ok": True,
                "state": "completed",
                "stopReason": "normal-return",
                "recordSimd": True,
                "nextOffset": None,
                "instructions": [
                    {
                        "index": 0,
                        "pc": "0x100004000",
                        "sp": "0x16fdf0000",
                        "nzcv": "0x60000000",
                        "x0_x30": [hex(i) for i in range(31)],
                        "q0_q31": simd_vec,
                        "disassembly": "aese v0.16b, v1.16b",
                    },
                    {
                        "index": 1,
                        "pc": "0x100004004",
                        "sp": "0x16fdf0000",
                        "nzcv": "0x20000000",
                        "x0": "0xdeadbeef",
                        "flags": 9,
                    },
                ],
            }
        },
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    out_file = tmp_path / "trace.jsonl"
    res = app.pull_live_trace("tr-simd", out_file, resolve_unique_process=True, force=True)
    assert res["ok"] is True and res["count"] == 2
    rows = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["q0_q31"] == simd_vec
    assert rows[0]["nzcv"] == "0x60000000"
    assert len(rows[0]["regs"]) == 31
    assert rows[1]["nzcv"] == "0x20000000"
    assert rows[1]["flags"] == 9
    assert rows[1]["x0"] == "0xdeadbeef"


# ---------------------------------------------------------------------------
# Item 12: Mode-0 / device ops make zero extra /health & never stamp _resolvedProcess
# ---------------------------------------------------------------------------
def test_item12_mode0_and_device_ops_no_spurious_health_or_resolved_process() -> None:
    health_calls = {"n": 0}

    class CountingClient(_MockDeviceClient):
        def health(self) -> dict[str, Any]:
            health_calls["n"] += 1
            return super().health()

    client = CountingClient(
        device_ops=[_op("oop_list_images", process=False)],
        process_ops=[_op("get_stats", process=True)],
        handlers={
            "oop_list_images": {"ok": True, "images": [{"name": "Target"}]},
            "get_stats": {"ok": True, "events": 5},
        },
        online=True,  # Unrelated app com.demo.vmp (pid 4242) is online!
    )
    server = DeviceMCPServer(ApplicationService(client))  # type: ignore[arg-type]

    # 1. Mode-0 device op must NOT call health() and must NOT stamp _resolvedProcess
    r_oop = server.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "idh_call_operation", "arguments": {
            "operation": "oop_list_images",
            "arguments": {"pid": 9999},
        }},
    })
    assert r_oop is not None and r_oop["result"]["isError"] is False
    sc_oop = r_oop["result"]["structuredContent"]
    assert "_resolvedProcess" not in sc_oop
    assert health_calls["n"] == 0, "Mode-0 device op must not make spurious GET /health"

    # 2. Process op with omitted generation attaches _resolvedProcess with only ONE health() call (inside select_process)
    r_proc = server.handle({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "idh_call_operation", "arguments": {
            "operation": "get_stats",
            "arguments": {},
        }},
    })
    assert r_proc is not None and r_proc["result"]["isError"] is False
    sc_proc = r_proc["result"]["structuredContent"]
    assert sc_proc["_resolvedProcess"] == {"bundleId": "com.demo.vmp", "processGeneration": "gen-p3", "pid": 4242}
    assert health_calls["n"] == 1, "Process op must reuse resolved target without extra GET /health"


# ---------------------------------------------------------------------------
# Item 14: pull_image chunk_size validation, 4 KiB guard-page salvage, FileExistsError
# ---------------------------------------------------------------------------
def _build_large_text_macho(text_size: int = 262144, *, shared_cache: bool = False) -> tuple[bytes, int]:
    """Build a thin Mach-O 64 with one __TEXT segment of `text_size` bytes."""
    fileoff = 0x60000000 if shared_cache else 0
    flags = 0x80000085 if shared_cache else 0x00000085
    lc_text = struct.pack(
        "<II16sQQQQIIII",
        0x19, 72, b"__TEXT".ljust(16, b"\x00"),
        0x100000000, text_size, fileoff, text_size, 5, 5, 0, 0,
    )
    mh = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(lc_text), flags, 0)
    buf = bytearray(text_size)
    buf[:len(mh) + len(lc_text)] = mh + lc_text
    # Fill distinct pattern in every 4 KiB page so salvage verification is exact
    for pg in range(1, text_size // 4096):
        buf[pg * 4096 : pg * 4096 + 8] = struct.pack("<Q", 0xAABB0000 + pg)
    return bytes(buf), 0x100000000


def test_item14_pull_image_chunk_validation_guard_page_salvage_and_file_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for shared_cache in (False, True):
        blob, base_va = _build_large_text_macho(262144, shared_cache=shared_cache)
        guard_start = base_va + 252 * 1024  # Last 4 KiB page is an unreadable guard page!

        def handle_read(args: dict[str, Any]) -> dict[str, Any]:
            addr = int(args["address"], 0)
            sz = int(args["size"])
            if addr + sz > guard_start:
                raise DeviceError("memory_unreadable", f"guard page hit at {hex(addr)}")
            off = addr - base_va
            return {"base64": base64.b64encode(blob[off : off + sz]).decode("ascii")}

        client = _MockDeviceClient(
            device_ops=[],
            process_ops=[_op("list_loaded_images", process=True), _op("read_memory", process=True)],
            handlers={
                "list_loaded_images": {
                    "images": [{
                        "name": "DemoApp", "main": True, "path": "/App/DemoApp",
                        "load_address": hex(base_va), "slide": "0", "text_size": 262144,
                    }]
                },
                "read_memory": handle_read,
            },
        )
        app = ApplicationService(client)  # type: ignore[arg-type]

        # 1. Invalid chunk_size rejected upfront
        for bad_cs in (0, -1, 262145, True, "4096"):
            with pytest.raises(DeviceError) as exc_cs:
                app.pull_image(tmp_path / "bad.bin", chunk_size=bad_cs, full_macho=True)  # type: ignore[arg-type]
            assert exc_cs.value.code == "invalid_arguments"

        # 2. 256 KiB chunk hits guard page at +252 KiB -> 4 KiB fallback salvages all 252 KiB!
        out_path = tmp_path / f"salvaged_{shared_cache}.macho"
        res = app.pull_image(out_path, image="main", full_macho=True, chunk_size=262144)
        assert res["ok"] is True
        assert res["repackedSharedCache"] is shared_cache
        assert res["readBytes"] == 252 * 1024
        written = out_path.read_bytes()
        # Verify page 62 (at 248 KiB, right before the guard page) was preserved intact!
        assert struct.unpack_from("<Q", written, 62 * 4096)[0] == 0xAABB0000 + 62

        # 3. FileExistsError during _publish_temp_file maps to structured output_exists
        def _raise_exists(*_a: Any, **_kw: Any) -> None:
            raise FileExistsError("raced")

        monkeypatch.setattr(app, "_publish_temp_file", _raise_exists)
        with pytest.raises(DeviceError) as exc_ex:
            app.pull_image(tmp_path / f"raced_{shared_cache}.macho", image="main", full_macho=True)
        assert exc_ex.value.code == "output_exists"


# ---------------------------------------------------------------------------
# Item 15: read_memory_chain final error, _diagnose_offline_process race, mcp_result budget
# ---------------------------------------------------------------------------
def test_item15_read_memory_chain_preserves_hops_on_final_read_failure() -> None:
    def handle_read(args: dict[str, Any]) -> dict[str, Any]:
        addr = int(args["address"], 0)
        if addr == 0x100000000:
            return {"hex": struct.pack("<Q", 0x200000000).hex()}
        raise DeviceError("operation_failed", f"memory not readable at {hex(addr)}")

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("read_memory", process=True)],
        handlers={"read_memory": handle_read},
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    res = app.read_memory_chain("0x100000000", offsets=[0], size=64)
    assert res["ok"] is False
    assert res["finalAddress"] == "0x200000000"
    assert len(res["hops"]) == 1
    assert res["hops"][0]["resolvedPtr"] == "0x200000000"
    assert "Final read failed" in res["error"]


def test_item15_diagnose_offline_process_handles_just_registered_race() -> None:
    client = _MockDeviceClient(
        device_ops=[_op("get_process_identity", process=False), _op("list_installed_apps", process=False)],
        process_ops=[],
        handlers={
            "get_process_identity": {
                "ok": True,
                "bundleId": "com.demo.vmp",
                "pid": 9001,
                "processGeneration": "gen-fresh",
            },
            "list_installed_apps": lambda _a: (_ for _ in ()).throw(AssertionError("should not fall through")),
        },
        online=False,
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    diag = app._diagnose_offline_process("com.demo.vmp")
    assert diag is not None
    assert diag["reason"] == "just_registered_retry"
    assert diag["pid"] == 9001
    assert diag["processGeneration"] == "gen-fresh"


def test_item15_mcp_result_shared_utf8_budget_and_omitted_keys() -> None:
    # Multi-list CJK payload (3 bytes/char in UTF-8) + dropped dict + dropped long string
    huge = {
        "ok": True,
        "keepScalar": 42,
        "droppedDict": {"nested": "value"},
        "droppedLongString": "汉" * 200,  # 600 UTF-8 bytes > 256
        "listA": [{"txt": "测" * 400} for _ in range(30)],
        "listB": [{"txt": "试" * 400} for _ in range(30)],
        "listC": [{"txt": "中" * 400} for _ in range(30)],
        "listD": [{"txt": "文" * 400} for _ in range(30)],
        "listE": [{"txt": "字" * 400} for _ in range(30)],
    }
    res = mcp_result(huge)
    text = res["content"][0]["text"]
    assert len(text.encode("utf-8")) <= _MCP_RESPONSE_BUDGET
    parsed = json.loads(text)
    assert parsed["truncated"] is True
    assert parsed["keepScalar"] == 42
    omitted = parsed.get("omittedKeys", [])
    assert "droppedDict" in omitted
    assert "droppedLongString" in omitted
    # Shared 12 KiB UTF-8 budget prevents all 5 CJK lists from filling 12 KiB each
    total_preview_bytes = sum(
        len(json.dumps(parsed[k], ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        for k in ("listA", "listB", "listC", "listD", "listE")
        if k in parsed
    )
    assert total_preview_bytes <= 12500
    Path(parsed["spilledPath"]).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Native source contract guards for Wave-4 ObjC/C fixes
# ---------------------------------------------------------------------------
def test_wave4_native_source_contracts() -> None:
    repo = Path(__file__).resolve().parents[2]

    oop = (repo / "daemon/idh_oop_observer.inc.m").read_text(encoding="utf-8")
    assert "#pragma pack(push, 4)" in oop
    assert '_Static_assert(offsetof(idh_exc_req_t, code) == 68, "mach_exc MIG layout");' in oop
    assert "THREAD_IDENTIFIER_INFO" in oop
    assert "g_oop_hw_watch_lock" in oop
    assert "0x0000007FFFFFFFFFULL" in oop
    assert "idh_oop_read_cstring" in oop
    assert "131072ULL" in oop
    assert 'var/mobile/Library/Preferences/com.opa334.choicyprefs.plist' in oop

    svc = (repo / "daemon/idh_session_service.m").read_text(encoding="utf-8")
    assert 'if ([name isEqualToString:@"native_call"]) return 30ULL;' in svc
    assert "prepareAppControlLocked:" in svc

    apps = (repo / "daemon/idh_device_apps.m").read_text(encoding="utf-8")
    assert "chmod(tmpDir.fileSystemRepresentation, 0700)" in apps
    assert "stringByDeletingLastPathComponent" in apps
    assert 'fallbackTmp' in apps and '@"/tmp"' in apps
    assert '%@/usr/bin:%@/bin:' in apps

    common = (repo / "src/core/capabilities/dh_capability_common.h").read_text(encoding="utf-8")
    assert "dh_parse_strict_u64" in common
    assert "dh_strip_pac_u64" in common

    for rel in (
        "src/core/capabilities/dh_capability_memory.m",
        "src/core/capabilities/dh_capability_analysis.m",
        "src/core/capabilities/dh_capability_symbols.m",
        "src/core/capabilities/dh_capability_hooks.m",
    ):
        txt = (repo / rel).read_text(encoding="utf-8")
        assert "dh_parse_strict_u64" in txt, f"{rel} must use dh_parse_strict_u64"

    hooks = (repo / "src/core/capabilities/dh_capability_hooks.m").read_text(encoding="utf-8")
    assert "DHLiveSetPendingOptions(nil, NULL);" in hooks
    assert "DHQBDITraceSetPendingOptions(nil, NULL);" in hooks

    thunk = (repo / "src/core/dh_thunk.m").read_text(encoding="utf-8")
    assert "if (!failure && (o->has_override_return || o->override_arg_mask) && !o->allow_mutation)" in thunk
    assert "if (!failure && o->has_override_return && o->abi_declared && o->return_type == 'v')" in thunk
    assert "override_return cannot be used on void ObjC method" in thunk
    assert "DH_TOKEN_OVERRIDE_RET" in thunk

    qbdi = (repo / "src/trace/qbdi_trace.m").read_text(encoding="utf-8")
    assert 'row[@"x0_x30"] = regsAll;' in qbdi
    assert "[index integerValue]>=8" in qbdi

    cat = (repo / "src/core/capabilities/dh_capability_catalog.m").read_text(encoding="utf-8")
    assert "refused for inline hooks without thread quiescence" in cat
