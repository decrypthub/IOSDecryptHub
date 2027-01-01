"""Phase 3 tests: iOS LiveBridge v2 (all 6 callbacks), Mode-0 pull/dump, compact shared-cache Mach-O repacking, and native contracts."""
from __future__ import annotations

import base64
import hashlib
import struct
from pathlib import Path
from typing import Any

import pytest

from decrypthub_vmp_core.binary_loader import load_binary
from idh.application import ApplicationService
from idh.device_api import DeviceError
from idh.device_mcp import DeviceMCPServer


class _FakeEndpoint:
    def __init__(self, base_url: str = "http://127.0.0.1:8088") -> None:
        self.base_url = base_url
        self.connection_id = "dev-test-1"


class _MockDeviceClient:
    """In-memory mock DeviceClient supporting both injected and Mode-0 (oop_*) operations."""

    def __init__(
        self,
        *,
        device_ops: list[dict[str, Any]],
        process_ops: list[dict[str, Any]],
        handlers: dict[str, Any],
        online: bool = True,
    ) -> None:
        self.endpoint = _FakeEndpoint()
        self.device_ops = device_ops
        self.process_ops = process_ops
        self.handlers = handlers
        self.online = online
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.last_health: dict[str, Any] | None = None

    def health(self) -> dict[str, Any]:
        apps = (
            [{"bundleId": "com.demo.vmp", "pid": 4242, "processGeneration": "gen-p3", "online": True}]
            if self.online
            else []
        )
        self.last_health = {
            "ok": True,
            "service": "idhjd",
            "productContract": {"contractVersion": 4},
            "apps": apps,
        }
        return self.last_health

    def call(self, operation: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        args = dict(arguments or {})
        self.calls.append((operation, args))
        if operation == "capabilities.list":
            if args.get("bundleId"):
                return {
                    "operations": [{**{"description": "op"}, **op} for op in self.process_ops],
                    "source": {
                        "scope": "process",
                        "available": True,
                        "bundleId": "com.demo.vmp",
                        "pid": 4242,
                        "processGeneration": "gen-p3",
                    },
                }
            return {
                "operations": [{**{"description": "op"}, **op} for op in self.device_ops],
                "source": {"scope": "device", "available": True},
            }
        handler = self.handlers.get(operation)
        if handler is None:
            raise DeviceError("unknown_operation", f"unknown op {operation}")
        res = handler(args) if callable(handler) else handler
        if isinstance(res, Exception):
            raise res
        return res


def _op(name: str, *, process: bool, read_only: bool = True) -> dict[str, Any]:
    return {
        "name": name,
        "origin": "process" if process else "device",
        "readOnly": read_only,
        "requiresProcess": process,
        "inputSchema": {"type": "object", "properties": {}},
    }


def _build_synthetic_shared_cache_macho(
    *,
    slide: int = 0x1230000,
    in_cache_flag: bool = True,
    text_fileoff: int = 0x60000000,  # 1.5 GiB dyld shared cache fileoff
) -> tuple[dict[int, bytes], dict[str, Any]]:
    """Build a synthetic ARM64 Mach-O 64 shared-cache dylib mapped in live memory."""
    text_vm = 0x180000000
    text_sz = 0x4000
    dconst_vm = 0x190000000
    dconst_sz = 0x4000
    dconst_foff = text_fileoff + 0x08000000
    data_vm = 0x194000000
    data_sz = 0x4000
    data_foff = text_fileoff + 0x0C000000

    # Section helper (80 bytes)
    def _sect64(sectname: bytes, segname: bytes, addr: int, size: int, offset: int, flags: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            sectname.ljust(16, b"\x00"),
            segname.ljust(16, b"\x00"),
            addr,
            size,
            offset,
            2,  # align
            0,  # reloff
            0,  # nreloc
            flags,
            0,
            0,
            0,
        )

    def _seg64(
        segname: bytes,
        vmaddr: int,
        vmsize: int,
        fileoff: int,
        filesize: int,
        prot: int,
        sects: list[bytes],
    ) -> bytes:
        cmdsize = 72 + 80 * len(sects)
        hdr = struct.pack(
            "<II16sQQQQIIII",
            0x19,  # LC_SEGMENT_64
            cmdsize,
            segname.ljust(16, b"\x00"),
            vmaddr,
            vmsize,
            fileoff,
            filesize,
            prot,
            prot,
            len(sects),
            0,
        )
        return hdr + b"".join(sects)

    sec_text = _sect64(b"__text", b"__TEXT", text_vm + 0x1000, 0x100, text_fileoff + 0x1000, 0x80000400)
    sec_const = _sect64(b"__const", b"__DATA_CONST", dconst_vm, 0x100, dconst_foff, 0x0)
    sec_data = _sect64(b"__data", b"__DATA", data_vm, 0x100, data_foff, 0x0)

    lc_text = _seg64(b"__TEXT", text_vm, text_sz, text_fileoff, text_sz, 5, [sec_text])
    lc_dconst = _seg64(b"__DATA_CONST", dconst_vm, dconst_sz, dconst_foff, dconst_sz, 3, [sec_const])
    lc_data = _seg64(b"__DATA", data_vm, data_sz, data_foff, data_sz, 3, [sec_data])
    # LC_ENCRYPTION_INFO_64 with cryptid=1 (repacker must zero cryptid!)
    lc_enc = struct.pack("<IIIIII", 0x2C, 24, 0x1000, 0x100, 1, 0)
    # LC_SYMTAB pointing into unmapped shared-cache __LINKEDIT at 0x70000000
    lc_sym = struct.pack("<IIIIII", 0x2, 24, 0x70000000, 16, 0x70001000, 256)

    load_cmds = lc_text + lc_dconst + lc_data + lc_enc + lc_sym
    flags = 0x00000085 | (0x80000000 if in_cache_flag else 0)
    mach_hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        0x6,  # MH_DYLIB
        5,  # ncmds
        len(load_cmds),
        flags,
        0,
    )

    text_blob = bytearray(text_sz)
    text_blob[: len(mach_hdr) + len(load_cmds)] = mach_hdr + load_cmds
    # Real ARM64 code at __text (offset 0x1000): mov x0, #42 (0xd2800540); ret (0xd65f03c0)
    code_bytes = struct.pack("<II", 0xD2800540, 0xD65F03C0)
    text_blob[0x1000 : 0x1000 + len(code_bytes)] = code_bytes

    dconst_blob = bytearray(dconst_sz)
    const_sig = b"SHARED_CACHE_CONST_OK!"
    dconst_blob[: len(const_sig)] = const_sig

    data_blob = bytearray(data_sz)
    data_sig = b"SHARED_CACHE_DATA_OK!!"
    data_blob[: len(data_sig)] = data_sig

    mem_segments = {
        text_vm + slide: bytes(text_blob),
        dconst_vm + slide: bytes(dconst_blob),
        data_vm + slide: bytes(data_blob),
    }
    meta = {
        "load_addr": text_vm + slide,
        "slide": slide,
        "text_vm": text_vm,
        "dconst_vm": dconst_vm,
        "data_vm": data_vm,
        "code_bytes": code_bytes,
        "const_sig": const_sig,
        "data_sig": data_sig,
    }
    return mem_segments, meta


def _mem_reader_from_segments(mem_segments: dict[int, bytes]):
    def _read(addr: int, size: int) -> bytes | None:
        for base, blob in mem_segments.items():
            if base <= addr < base + len(blob):
                off = addr - base
                return blob[off : off + size]
        return None

    return _read


def test_exact_24_mcp_tool_invariant_preserved():
    client = _MockDeviceClient(device_ops=[], process_ops=[], handlers={})
    server = DeviceMCPServer(ApplicationService(client))  # type: ignore[arg-type]
    resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    tools = resp["result"]["tools"]
    assert len(tools) == 24
    by_name = {t["name"]: t for t in tools}
    assert "pid" in by_name["idh_pull_image"]["inputSchema"]["properties"]
    assert "pid" in by_name["idh_dump_memory"]["inputSchema"]["properties"]
    assert "pid" in by_name["vmp_verify_oracle"]["inputSchema"]["properties"]
    assert "bundleId" in by_name["vmp_verify_oracle"]["inputSchema"]["properties"]


def test_live_bridge_v2_read_mem_batch_injected_and_old_device_fallback():
    mem = {
        0x100000000: b"AAAA" * 16,
        0x100001000: b"BBBB" * 16,
        0x100002000: b"CCCC" * 16,
    }

    # 1. Fast path with read_memory_batch supported
    def handle_batch(args: dict[str, Any]) -> dict[str, Any]:
        out = []
        for idx, item in enumerate(args["ranges"]):
            addr = int(item["address"], 0)
            sz = int(item["size"])
            blob = mem.get(addr)
            if blob is None:
                out.append({"index": idx, "ok": False, "address": hex(addr), "error": "memory_unreadable"})
            else:
                out.append({"index": idx, "ok": True, "address": hex(addr), "base64": base64.b64encode(blob[:sz]).decode("ascii")})
        return {"count": len(out), "results": out}

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("read_memory", process=True), _op("read_memory_batch", process=True)],
        handlers={"read_memory_batch": handle_batch},
    )
    server = DeviceMCPServer(ApplicationService(client))  # type: ignore[arg-type]
    bridge = server._build_vmp_live_bridge({"bundleId": "com.demo.vmp", "processGeneration": "gen-p3"})
    assert bridge.read_mem_batch is not None
    res = bridge.read_mem_batch([(0x100000000, 8), (0xDEADBEEF, 8), (0x100002000, 4)])
    assert res == [b"AAAAAAAA", None, b"CCCC"]
    assert any(op == "read_memory_batch" for op, _ in client.calls)
    assert not any(op == "read_memory" for op, _ in client.calls)

    # 2. Graceful fallback on older device binary lacking read_memory_batch
    def handle_single(args: dict[str, Any]) -> dict[str, Any]:
        addr = int(args["address"], 0)
        sz = int(args["size"])
        blob = mem.get(addr)
        if blob is None:
            raise DeviceError("memory_unreadable", "unmapped")
        return {"base64": base64.b64encode(blob[:sz]).decode("ascii")}

    old_client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("read_memory", process=True)],
        handlers={"read_memory": handle_single},
    )
    old_server = DeviceMCPServer(ApplicationService(old_client))  # type: ignore[arg-type]
    old_bridge = old_server._build_vmp_live_bridge({})
    assert old_bridge.read_mem_batch is not None
    res2 = old_bridge.read_mem_batch([(0x100000000, 4), (0x100001000, 4)])
    assert res2 == [b"AAAA", b"BBBB"]
    assert sum(1 for op, _ in old_client.calls if op == "read_memory") == 2


def test_live_bridge_v2_read_mem_batch_mode0_and_fallback():
    mem = {0x200000000: b"\x11\x22\x33\x44", 0x200001000: b"\x55\x66\x77\x88"}

    def handle_oop_batch(args: dict[str, Any]) -> dict[str, Any]:
        assert args["pid"] == 777
        out = []
        for idx, item in enumerate(args["ranges"]):
            a = int(item["addr"], 0)
            sz = int(item["size"])
            blob = mem.get(a)
            if blob is None:
                out.append({"index": idx, "ok": False, "addr": hex(a), "error": "memory_unreadable"})
            else:
                out.append({"index": idx, "ok": True, "addr": hex(a), "base64": base64.b64encode(blob[:sz]).decode("ascii")})
        return {"ok": True, "results": out}

    client = _MockDeviceClient(
        device_ops=[_op("oop_memory_read", process=False), _op("oop_memory_read_batch", process=False)],
        process_ops=[],
        handlers={"oop_memory_read_batch": handle_oop_batch},
        online=False,
    )
    bridge = DeviceMCPServer(ApplicationService(client))._build_vmp_live_bridge({"pid": 777})  # type: ignore[arg-type]
    assert bridge.read_mem_batch is not None
    assert bridge.read_mem_batch([(0x200000000, 4), (0x200001000, 4)]) == [b"\x11\x22\x33\x44", b"\x55\x66\x77\x88"]

    # Older daemon lacking oop_memory_read_batch falls back to oop_memory_read
    old_client = _MockDeviceClient(
        device_ops=[_op("oop_memory_read", process=False)],
        process_ops=[],
        handlers={
            "oop_memory_read": lambda a: {"base64": base64.b64encode(mem[int(a["addr"], 0)][: a["size"]]).decode("ascii")},
        },
        online=False,
    )
    old_bridge = DeviceMCPServer(ApplicationService(old_client))._build_vmp_live_bridge({"pid": 777})  # type: ignore[arg-type]
    assert old_bridge.read_mem_batch is not None
    assert old_bridge.read_mem_batch([(0x200000000, 4), (0x200001000, 4)]) == [b"\x11\x22\x33\x44", b"\x55\x66\x77\x88"]
    assert sum(1 for op, _ in old_client.calls if op == "oop_memory_read") == 2


def test_live_bridge_v2_list_maps_injected_and_mode0_pagination():
    # 1. Injected mode pagination
    def handle_loaded(args: dict[str, Any]) -> dict[str, Any]:
        off = args.get("offset", 0)
        if off == 0:
            return {
                "has_more": True,
                "next_offset": 1,
                "images": [{
                    "name": "DemoApp",
                    "path": "/var/containers/DemoApp",
                    "load_address": "0x100100000",
                    "text_start": "0x100100000",
                    "text_end": "0x100200000",
                    "slide": "1048576",
                    "uuid": "11111111-2222-3333-4444-555555555555",
                }],
            }
        return {
            "has_more": False,
            "next_offset": None,
            "images": [{
                "name": "libCore.dylib",
                "path": "/usr/lib/libCore.dylib",
                "load_address": "0x180000000",
                "text_size": 0x10000,
                "slide": "0x200000",
                "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            }],
        }

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("list_loaded_images", process=True)],
        handlers={"list_loaded_images": handle_loaded},
    )
    bridge = DeviceMCPServer(ApplicationService(client))._build_vmp_live_bridge({})  # type: ignore[arg-type]
    assert bridge.list_maps is not None
    maps = bridge.list_maps()
    assert len(maps) == 2
    assert maps[0] == {
        "start": "0x100100000",
        "end": "0x100200000",
        "perms": "r-x",
        "path": "/var/containers/DemoApp",
        "slide": 0x100000,
        "uuid": "11111111-2222-3333-4444-555555555555",
    }
    assert maps[1]["start"] == "0x180000000" and maps[1]["end"] == "0x180010000" and maps[1]["slide"] == 0x200000

    # 2. Mode-0 pagination merging oop_list_images + oop_vm_regions
    def handle_oop_imgs(args: dict[str, Any]) -> dict[str, Any]:
        if args.get("offset", 0) == 0:
            return {
                "hasMore": True,
                "nextOffset": 1,
                "images": [{
                    "index": 0, "main": True, "name": "TargetApp", "path": "/App/TargetApp",
                    "loadAddress": "0x104000000", "slide": "0x4000000", "textSize": 0x8000,
                    "uuid": "99999999-8888-7777-6666-555555555555",
                }],
            }
        return {
            "hasMore": False,
            "nextOffset": None,
            "images": [{
                "index": 1, "main": False, "name": "libExtra.dylib", "path": "/App/libExtra.dylib",
                "loadAddress": "0x105000000", "slide": "0x5000000", "textSize": 0x4000,
                "uuid": "12345678-1234-1234-1234-1234567890ab",
            }],
        }

    def handle_oop_regs(args: dict[str, Any]) -> dict[str, Any]:
        if args.get("offset", 0) == 0:
            return {
                "hasMore": True,
                "nextOffset": 1,
                "regions": [{"start": "0x104000000", "end": "0x104008000", "size": 0x8000, "perms": "r-x"}],
            }
        return {
            "hasMore": False,
            "nextOffset": None,
            "regions": [{"start": "0x280000000", "end": "0x280010000", "size": 0x10000, "perms": "rw-"}],
        }

    oop_client = _MockDeviceClient(
        device_ops=[_op("oop_list_images", process=False), _op("oop_vm_regions", process=False)],
        process_ops=[],
        handlers={"oop_list_images": handle_oop_imgs, "oop_vm_regions": handle_oop_regs},
        online=False,
    )
    oop_bridge = DeviceMCPServer(ApplicationService(oop_client))._build_vmp_live_bridge({"pid": 900})  # type: ignore[arg-type]
    assert oop_bridge.list_maps is not None
    oop_maps = oop_bridge.list_maps()
    assert len(oop_maps) == 3  # 2 VM regions (1 enriched with TargetApp, 1 anon heap) + 1 extra image not in VM page
    assert oop_maps[0]["path"] == "/App/TargetApp" and oop_maps[0]["slide"] == 0x4000000
    assert oop_maps[0]["uuid"] == "99999999-8888-7777-6666-555555555555"
    assert oop_maps[1]["perms"] == "rw-" and oop_maps[1]["path"] == ""
    assert oop_maps[2]["path"] == "/App/libExtra.dylib" and oop_maps[2]["start"] == "0x105000000"


def test_live_bridge_v2_rpc_call_and_live_oracle_native_and_objc():
    def _expected_sig(payload: bytes, ts: int, nonce: int, dev: str) -> bytes:
        h = hashlib.sha256(payload + struct.pack("<QQ", ts, nonce) + dev.encode("utf-8")).digest()
        return h

    def handle_native_call(args: dict[str, Any]) -> dict[str, Any]:
        assert args["allow_mutation"] is True
        bufs = {b["arg"]: bytes.fromhex(b["hex"]) for b in args.get("buffers", [])}
        # Standard 6-arg sign oracle: x0=payload, x1=len, x2=ts, x3=nonce, x4=dev_cstr, x5=out_ptr
        if args.get("symbol") == "sign_fn":
            p = bufs[0]
            ts = int(args["args"][2], 0) if isinstance(args["args"][2], str) else int(args["args"][2])
            nonce = int(args["args"][3], 0) if isinstance(args["args"][3], str) else int(args["args"][3])
            dev = bufs[4].rstrip(b"\x00").decode("utf-8")
            sig = _expected_sig(p, ts, nonce, dev)
            return {
                "retval": "0x0",
                "retval_dec": 0,
                "ret_x1": "0x0",
                "buffers": [
                    {"arg": 0, "length": len(p), "afterHex": p.hex()},
                    {"arg": 4, "length": len(bufs[4]), "afterHex": bufs[4].hex()},
                    {"arg": 5, "length": len(sig), "afterHex": sig.hex()},
                ],
            }
        # Generic rpc_call native test with sret
        return {
            "retval": "0x2a",
            "retval_dec": 42,
            "ret_x1": "0x7",
            "ret_d0": 3.5,
            "buffers": [{"arg": 1, "length": 4, "afterHex": "cafebabe"}],
            "sretSize": 8,
            "sretAddress": "0x16fd00000",
            "sretHex": "0102030405060708",
        }

    def handle_objc_call(args: dict[str, Any]) -> dict[str, Any]:
        if args["selector"] == "signPayload:ts:nonce:deviceId:":
            p = bytes.fromhex(args["args"][0]["hex"])
            ts = args["args"][1]["value"]
            nonce = args["args"][2]["value"]
            dev = args["args"][3]["value"]
            sig = _expected_sig(p, ts, nonce, dev)
            return {"data_base64": base64.b64encode(sig).decode("ascii")}
        return {"result": f"objc:{args['class']}.{args['selector']}"}

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[
            _op("native_call", process=True, read_only=False),
            _op("objc_call", process=True, read_only=False),
        ],
        handlers={"native_call": handle_native_call, "objc_call": handle_objc_call},
    )
    server = DeviceMCPServer(ApplicationService(client))  # type: ignore[arg-type]

    # 1. rpc_call(native) & rpc_call(objc)
    bridge = server._build_vmp_live_bridge({"symbol": "sign_fn", "out_size": 32})
    assert bridge.rpc_call is not None and bridge.live_oracle is not None

    nat_resp = bridge.rpc_call({
        "kind": "native",
        "symbol": "helper_fn",
        "args": [1, 0],
        "buffers": [{"arg": 1, "size": 4}],
        "sret_size": 8,
    })
    assert nat_resp["ok"] is True
    assert nat_resp["ret"] == 42 and nat_resp["result"] == 42
    assert nat_resp["retD0"] == 3.5
    assert len(nat_resp["outMemWrites"]) == 2
    assert nat_resp["outMemWrites"][0] == {"arg": 1, "length": 4, "hex": "cafebabe"}
    assert nat_resp["outMemWrites"][1]["arg"] == "sret" and nat_resp["outMemWrites"][1]["hex"] == "0102030405060708"

    objc_resp = bridge.rpc_call({
        "kind": "objc",
        "class": "UIDevice",
        "selector": "model",
        "isClassMethod": False,
        "receiver": "0x1000",
        "args": ["abc", 123, b"\xaa\xbb"],
    })
    assert objc_resp["ok"] is True
    assert objc_resp["ret"] == "objc:UIDevice.model"
    assert objc_resp["result"] == "objc:UIDevice.model"

    # 2. live_oracle for native C function
    got_nat = bridge.live_oracle(b"hello-ios", 1798300001, 0xCAFE, "iphone15")
    assert got_nat == _expected_sig(b"hello-ios", 1798300001, 0xCAFE, "iphone15")

    # 3. live_oracle for ObjC selector target
    objc_bridge = server._build_vmp_live_bridge({"symbol": "+[SignHelper signPayload:ts:nonce:deviceId:]", "out_size": 32})
    assert objc_bridge.live_oracle is not None
    got_objc = objc_bridge.live_oracle(b"hello-objc", 1798300002, 0xBEEF, "iphone16")
    assert got_objc == _expected_sig(b"hello-objc", 1798300002, 0xBEEF, "iphone16")


def test_shared_cache_macho_repack_and_mode0_pull_module(tmp_path):
    mem_segs, meta = _build_synthetic_shared_cache_macho(slide=0x1230000, in_cache_flag=True, text_fileoff=0x60000000)
    reader = _mem_reader_from_segments(mem_segs)

    def handle_oop_list(args: dict[str, Any]) -> dict[str, Any]:
        return {
            "ok": True,
            "images": [{
                "index": 0,
                "main": False,
                "name": "libSystemCrypto.dylib",
                "path": "/usr/lib/system/libSystemCrypto.dylib",
                "loadAddress": hex(meta["load_addr"]),
                "slide": hex(meta["slide"]),
                "textSize": 0x4000,
                "uuid": "fedcba98-7654-3210-fedc-ba9876543210",
            }],
        }

    def handle_oop_read(args: dict[str, Any]) -> dict[str, Any]:
        raw = reader(int(args["addr"], 0), int(args["size"]))
        if raw is None:
            raise DeviceError("memory_unreadable", "unmapped")
        return {"ok": True, "base64": base64.b64encode(raw).decode("ascii")}

    client = _MockDeviceClient(
        device_ops=[_op("oop_list_images", process=False), _op("oop_memory_read", process=False)],
        process_ops=[],
        handlers={"oop_list_images": handle_oop_list, "oop_memory_read": handle_oop_read},
        online=False,  # Zero injected apps online — pure Mode-0!
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    server = DeviceMCPServer(app)

    # 1. Mode-0 idh_pull_image via MCP with full_macho=True repacks 1.7 GiB shared-cache fileoff into < 64 KiB!
    out_file = tmp_path / "repacked_sys.macho"
    mcp_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "idh_pull_image",
            "arguments": {
                "output": str(out_file),
                "image": "libSystemCrypto.dylib",
                "pid": 888,
                "full_macho": True,
                "allow_mutation": True,
            },
        },
    })
    assert mcp_resp["result"]["isError"] is False
    info = mcp_resp["result"]["structuredContent"]
    assert info["repackedSharedCache"] is True
    assert info["mode"] == "oop_mach" and info["pid"] == 888
    assert info["bytes"] < 65536
    assert out_file.stat().st_size == info["bytes"] < 65536

    # 2. Verify decrypthub_vmp_core.load_binary parses the repacked Mach-O cleanly!
    img = load_binary(out_file)
    assert img.fmt == "macho"
    assert img.encrypted is False
    assert img.read_va(meta["text_vm"] + 0x1000, len(meta["code_bytes"])) == meta["code_bytes"]
    assert img.read_va(meta["dconst_vm"], len(meta["const_sig"])) == meta["const_sig"]
    assert img.read_va(meta["data_vm"], len(meta["data_sig"])) == meta["data_sig"]

    # 3. Verify LiveBridge.pull_module delegates cleanly in Mode-0 and returns valid Mach-O bytes!
    bridge = server._build_vmp_live_bridge({"pid": 888})
    assert bridge.pull_module is not None
    pulled_bytes = bridge.pull_module("libSystemCrypto.dylib")
    assert pulled_bytes is not None
    assert pulled_bytes == out_file.read_bytes()

    # 4. Verify Mode-0 idh_dump_memory via MCP works without any injected process!
    dump_out = tmp_path / "oop_dump.bin"
    dump_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "idh_dump_memory",
            "arguments": {
                "address": hex(meta["dconst_vm"] + meta["slide"]),
                "size": len(meta["const_sig"]),
                "output": str(dump_out),
                "pid": 888,
                "allow_mutation": True,
            },
        },
    })
    assert dump_resp["result"]["isError"] is False
    assert dump_out.read_bytes() == meta["const_sig"]


def test_phase3_native_objc_and_daemon_source_contracts():
    repo_root = Path(__file__).resolve().parents[2]

    cpu_h = (repo_root / "src/core/dh_cpu_context.h").read_text(encoding="utf-8")
    assert "tpidr_el0" in cpu_h and "tpidrro_el0" in cpu_h and "sizeof(DHCPUContext)==816" in cpu_h

    thunk_m = (repo_root / "src/core/dh_thunk.m").read_text(encoding="utf-8")
    assert "mrs x10, TPIDR_EL0" in thunk_m and "mrs x10, TPIDRRO_EL0" in thunk_m
    assert "#0x460" in thunk_m and "#0x470" in thunk_m

    live_m = (repo_root / "src/trace/qbdi_live.m").read_text(encoding="utf-8")
    assert "DH_LIVE_STACK_MAX 32768u" in live_m
    assert "snapshot_only" in live_m and "snapshot-only" in live_m
    assert 'g[@"tpidr_el0"]' in live_m and 'g[@"tpidrro_el0"]' in live_m

    nc_m = (repo_root / "src/core/dh_native_call.m").read_text(encoding="utf-8")
    assert "_dh_native_call_trampoline" in nc_m
    assert "allow_mutation" in nc_m and "sretHex" in nc_m and "afterHex" in nc_m and "float_args" in nc_m

    mem_m = (repo_root / "src/core/capabilities/dh_capability_memory.m").read_text(encoding="utf-8")
    assert "tool_read_memory_batch" in mem_m and "65536" in mem_m

    oop_m = (repo_root / "daemon/idh_oop_observer.inc.m").read_text(encoding="utf-8")
    assert "IDHOopMemoryReadBatch" in oop_m
    assert "idh_oop_inspect_macho_header" in oop_m
    assert "ARM_NEON_STATE64" in oop_m
    assert "stack_bytes" in oop_m and "capture_simd" in oop_m

    dev_api = (repo_root / "daemon/idh_device_api.m").read_text(encoding="utf-8")
    assert '@"oop_memory_read_batch"' in dev_api
    assert '@"stack_bytes"' in dev_api and '@"capture_simd"' in dev_api


def test_vmp_verify_oracle_use_live_oracle_end_to_end_via_mcp(tmp_path):
    """End-to-end vmp_verify_oracle(use_live_oracle=True) comparing Python candidate + Unicorn + iOS native_call."""
    # ARM64 function at text_vm + 0x1000:
    #   eor x9, x2, x3     -> 0xca030049   (ts ^ nonce)
    #   str x9, [x5]       -> 0xf90000a9   (write 8 bytes to out_ptr)
    #   mov x0, #0         -> 0xd2800000
    #   ret                -> 0xd65f03c0
    mem_segs, meta = _build_synthetic_shared_cache_macho(slide=0, in_cache_flag=False, text_fileoff=0x2000000)
    reader = _mem_reader_from_segments(mem_segs)
    fn_code = struct.pack("<IIII", 0xCA030049, 0xF90000A9, 0xD2800000, 0xD65F03C0)
    raw_text = bytearray(mem_segs[meta["text_vm"]])
    raw_text[0x1000 : 0x1000 + len(fn_code)] = fn_code
    mem_segs[meta["text_vm"]] = bytes(raw_text)

    # Pull via injected mode (testing fileoff >= 0x1000000 repack trigger without MH_DYLIB_IN_CACHE!)
    def handle_read_mem(args: dict[str, Any]) -> dict[str, Any]:
        raw = reader(int(args["address"], 0), int(args["size"]))
        if raw is None:
            raise DeviceError("memory_unreadable", "unmapped")
        return {"base64": base64.b64encode(raw).decode("ascii")}

    def handle_native_call(args: dict[str, Any]) -> dict[str, Any]:
        assert args["allow_mutation"] is True
        ts = int(args["args"][2], 0) if isinstance(args["args"][2], str) else int(args["args"][2])
        nonce = int(args["args"][3], 0) if isinstance(args["args"][3], str) else int(args["args"][3])
        out_bytes = struct.pack("<Q", (ts ^ nonce) & 0xFFFFFFFFFFFFFFFF)
        return {
            "retval": "0x0",
            "retval_dec": 0,
            "buffers": [{"arg": 5, "length": 8, "afterHex": out_bytes.hex()}],
        }

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[
            _op("list_loaded_images", process=True),
            _op("read_memory", process=True),
            _op("native_call", process=True, read_only=False),
        ],
        handlers={
            "list_loaded_images": {
                "images": [{
                    "name": "libOracle.dylib",
                    "main": False,
                    "path": "/usr/lib/libOracle.dylib",
                    "load_address": hex(meta["text_vm"]),
                    "slide": "0",
                    "text_size": 0x4000,
                }]
            },
            "read_memory": handle_read_mem,
            "native_call": handle_native_call,
        },
    )
    app = ApplicationService(client)  # type: ignore[arg-type]
    server = DeviceMCPServer(app)

    macho_path = tmp_path / "oracle.macho"
    pulled = app.pull_image(macho_path, image="libOracle.dylib", full_macho=True, force=True)
    assert pulled["repackedSharedCache"] is True
    assert pulled["bytes"] < 65536

    cand_py = tmp_path / "cand.py"
    cand_py.write_text(
        "import struct\n"
        "def compute(payload, ts, nonce, dev):\n"
        "    return struct.pack('<Q', (ts ^ nonce) & 0xFFFFFFFFFFFFFFFF)\n",
        encoding="utf-8",
    )

    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "vmp_verify_oracle",
            "arguments": {
                "binary": str(macho_path),
                "symbol": hex(meta["text_vm"] + 0x1000),
                "candidate_script": str(cand_py),
                "candidate_func": "compute",
                "out_size": 8,
                "count": 10,
                "use_live_oracle": True,
            },
        },
    })
    assert resp["result"]["isError"] is False, resp
    ver = resp["result"]["structuredContent"]
    assert ver["ok"] is True
    assert ver["passed"] == 10 and ver["parityRate"] == 1.0
    assert sum(1 for op, _ in client.calls if op == "native_call") == 10


def test_read_mem_batch_splits_over_16_descriptors():
    batch_sizes: list[int] = []

    def handle_batch(args: dict[str, Any]) -> dict[str, Any]:
        batch_sizes.append(len(args["ranges"]))
        return {
            "results": [
                {"index": i, "ok": True, "base64": base64.b64encode(bytes([i & 0xFF]) * r["size"]).decode("ascii")}
                for i, r in enumerate(args["ranges"])
            ]
        }

    client = _MockDeviceClient(
        device_ops=[],
        process_ops=[_op("read_memory_batch", process=True)],
        handlers={"read_memory_batch": handle_batch},
    )
    bridge = DeviceMCPServer(ApplicationService(client))._build_vmp_live_bridge({})  # type: ignore[arg-type]
    assert bridge.read_mem_batch is not None
    ranges = [(0x100000000 + i * 0x1000, 4) for i in range(20)]
    out = bridge.read_mem_batch(ranges)
    assert len(out) == 20
    assert batch_sizes == [16, 4]
    assert out[0] == b"\x00\x00\x00\x00" and out[19] == b"\x03\x03\x03\x03"

