"""Regression tests for 2026-12-20 P2-9/P2-10/P2-13/P3-14 CLI & MCP improvements."""
from __future__ import annotations

import base64
import copy
import hashlib
import json

import pytest

from idh.application import ApplicationService
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient, DeviceError
from idh.device_mcp import DeviceMCPServer
from idh.models import AppEndpoint
from test_device_application import BUNDLE, GENERATION, Device, operation, service
from test_device_mcp import call


def test_p2_10_mcp_schema_hides_duplicate_process_generation_on_mutating_ops():
    native = Device()
    unhook = operation("unhook", read_only=False, process=True)
    unhook["inputSchema"]["properties"] = {
        "slot": {"type": "number"},
        "hard": {"type": "boolean"},
        "process_generation": {"type": "string"},
    }
    unhook["inputSchema"]["required"] = ["slot", "process_generation"]

    query_events = operation("query_events", read_only=True, process=True)
    query_events["inputSchema"]["properties"] = {
        "category": {"type": "string"},
        "process_generation": {"type": "string"},
    }
    native.process_ops.extend([unhook, query_events])

    app, _ = service(native)
    server = DeviceMCPServer(app)
    res = call(server, "tools/call", {
        "name": "idh_list_capabilities",
        "arguments": {"names": ["unhook", "query_events"], "detail": "full"},
    })["result"]["structuredContent"]
    by_name = {op["name"]: op for op in res["operations"]}

    unhook_schema = by_name["unhook"]["inputSchema"]
    assert "process_generation" not in unhook_schema["properties"]
    assert "process_generation" not in unhook_schema["required"]
    assert {"slot", "bundleId", "processGeneration"} <= set(unhook_schema["required"])

    # Read-only query_events keeps optional process_generation filter intact
    qe_schema = by_name["query_events"]["inputSchema"]
    assert "process_generation" in qe_schema["properties"]
    assert "process_generation" not in qe_schema.get("required", [])

    # Calling query_events without process_generation must NOT silently inject it
    native.calls.clear()
    app.invoke("query_events", {"bundleId": BUNDLE, "processGeneration": GENERATION})
    assert "process_generation" not in native.calls[-1][1]

    # Calling unhook without process_generation automatically fills inner fence
    native.calls.clear()
    app.invoke("unhook", {"bundleId": BUNDLE, "processGeneration": GENERATION, "slot": 1}, allow_mutation=True)
    assert native.calls[-1][1]["process_generation"] == GENERATION


def test_p2_13_list_capabilities_exact_names_match_modes_and_paging():
    app, _ = service()
    server = DeviceMCPServer(app)

    # Exact names list + missingNames reporting
    exact = call(server, "tools/call", {
        "name": "idh_list_capabilities",
        "arguments": {"names": ["get_stats", "stop_app", "no_such_op"], "detail": "full"},
    })["result"]["structuredContent"]
    assert {op["name"] for op in exact["operations"]} == {"get_stats", "stop_app"}
    assert exact["count"] == 2 and exact["total"] == 2
    assert exact["has_more"] is False and exact["next_offset"] is None
    assert exact["missingNames"] == ["no_such_op"]
    assert all("inputSchema" in op for op in exact["operations"])

    # match="exact" vs "name_contains"
    only_exact = call(server, "tools/call", {
        "name": "idh_list_capabilities",
        "arguments": {"query": "get_stats", "match": "exact"},
    })["result"]["structuredContent"]
    assert [op["name"] for op in only_exact["operations"]] == ["get_stats"]

    # Paging via offset + limit
    page1 = call(server, "tools/call", {
        "name": "idh_list_capabilities",
        "arguments": {"offset": 0, "limit": 3},
    })["result"]["structuredContent"]
    assert page1["count"] == 3 and page1["total"] >= 8
    assert page1["has_more"] is True and page1["next_offset"] == 3
    page2 = call(server, "tools/call", {
        "name": "idh_list_capabilities",
        "arguments": {"offset": page1["next_offset"], "limit": 3},
    })["result"]["structuredContent"]
    assert page2["count"] == 3
    assert {o["name"] for o in page1["operations"]}.isdisjoint({o["name"] for o in page2["operations"]})


def test_p3_14_mcp_tool_descriptions_document_categories_and_by_category():
    app, _ = service()
    tools = {t["name"]: t for t in call(DeviceMCPServer(app), "tools/list")["result"]["tools"]}
    cat_desc = tools["idh_export_events"]["inputSchema"]["properties"]["categories"]["description"]
    for token in ("0=digest", "1=hmac", "2=sym", "6=net", "7=keychain", "8=other"):
        assert token in cat_desc
    snap_desc = tools["idh_process_snapshot"]["description"]
    assert "byCategory" in snap_desc and "list_hooks" in snap_desc


class StreamingDevice(Device):
    def __init__(self, memory: bytes, file_bytes: bytes, *, legacy_read_memory: bool = False):
        super().__init__()
        self.memory = memory
        self.file_bytes = file_bytes
        self.legacy_read_memory = legacy_read_memory
        read_mem = operation("read_memory", process=True)
        read_mem["inputSchema"]["properties"] = {
            "address": {"type": "string"},
            "size": {"type": "number"},
            "encoding": {"type": "string"},
            "include_hexdump": {"type": "boolean"},
        }
        read_file = operation("read_file", process=True)
        read_file["inputSchema"]["properties"] = {
            "path": {"type": "string"},
            "offset": {"type": "integer"},
            "limit": {"type": "integer"},
            "encoding": {"type": "string"},
        }
        self.process_ops.extend([read_mem, read_file])

    def request(self, endpoint, path, *, body=None):
        if path == "/health":
            return super().request(endpoint, path, body=body)
        req = json.loads(body)
        name, args = req["operation"], req["arguments"]
        if name == "read_memory":
            self.calls.append((name, copy.deepcopy(args)))
            if self.legacy_read_memory and ("encoding" in args or "include_hexdump" in args):
                return 400, {
                    "protocol": "idh.device/1",
                    "requestId": req["requestId"],
                    "ok": False,
                    "error": {"code": "invalid_arguments", "message": "unknown argument"},
                }
            off = int(args["address"], 0) - 0x100000000
            cap = 4096 if self.legacy_read_memory else 262144
            want = min(int(args["size"]), cap)
            chunk = self.memory[off:off + want]
            truncated = (off + len(chunk)) < (off + int(args["size"])) and (off + len(chunk)) < len(self.memory)
            if args.get("encoding") == "base64":
                data = {"base64": base64.b64encode(chunk).decode("ascii"), "size": len(chunk), "truncated": truncated}
            else:
                data = {"hex": chunk.hex(), "size": len(chunk), "truncated": truncated}
            return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": data}
        if name == "read_file":
            self.calls.append((name, copy.deepcopy(args)))
            off = int(args.get("offset", 0))
            limit = int(args.get("limit", 262144))
            chunk = self.file_bytes[off:off + limit]
            truncated = (off + len(chunk)) < len(self.file_bytes)
            data = {
                "path": args["path"],
                "size": len(self.file_bytes),
                "offset": off,
                "bytes": len(chunk),
                "truncated": truncated,
                "base64": base64.b64encode(chunk).decode("ascii"),
            }
            return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": data}
        return super().request(endpoint, path, body=body)


def test_p2_9_dump_memory_to_file_streams_base64_and_falls_back_on_legacy(tmp_path):
    payload = bytes((i * 37) & 0xFF for i in range(85000))
    # Modern 256KB base64 path: 85KB finishes in 1 chunk
    modern_dev = StreamingDevice(payload, b"")
    app = ApplicationService(DeviceClient(AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device"), requester=modern_dev.request))
    out1 = tmp_path / "pwdTable.bin"
    meta = app.dump_memory_to_file("0x100000000", len(payload), out1)
    assert meta["ok"] is True and meta["bytes"] == len(payload) and meta["chunks"] == 1
    assert out1.read_bytes() == payload
    assert meta["sha256"] == hashlib.sha256(payload).hexdigest()

    # Refuses overwrite without force=True
    with pytest.raises(DeviceError) as err:
        app.dump_memory_to_file("0x100000000", len(payload), out1)
    assert err.value.code == "output_exists"

    # Legacy 4KB hex fallback on older 2.0.4 agents
    legacy_dev = StreamingDevice(payload[:10000], b"", legacy_read_memory=True)
    legacy_app = ApplicationService(DeviceClient(AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device"), requester=legacy_dev.request))
    out2 = tmp_path / "legacy.bin"
    meta2 = legacy_app.dump_memory_to_file("0x100000000", 10000, out2)
    assert meta2["bytes"] == 10000 and meta2["chunks"] == 3
    assert out2.read_bytes() == payload[:10000]


def test_p2_9_pull_sandbox_file_streams_chunks(tmp_path):
    blob = bytes((i * 13 + 7) & 0xFF for i in range(70000))
    dev = StreamingDevice(b"", blob)
    app = ApplicationService(DeviceClient(AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device"), requester=dev.request))
    out = tmp_path / "exported.bin"
    meta = app.pull_sandbox_file("tmp/exports/pwdTable.bin", out, chunk_size=32768)
    assert meta["ok"] is True and meta["bytes"] == len(blob) and meta["chunks"] == 3
    assert out.read_bytes() == blob
    assert meta["sha256"] == hashlib.sha256(blob).hexdigest()
