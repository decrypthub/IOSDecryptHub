"""Tests for IDH PC-side VMP trace pull & analysis (Batch 2, 2026-12-25)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from idh.application import ApplicationService
from idh.device_mcp import DeviceMCPServer


class _FakeTraceClient:
    def __init__(self, pages: list[dict[str, Any]]):
        self.pages = pages
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.endpoint = type("Endpoint", (), {"base_url": "http://127.0.0.1:8088", "connection_id": "test"})()
        self.last_health = {"productContract": {"contractVersion": 4}}

    def health(self) -> dict[str, Any]:
        return {
            "ok": True,
            "productContract": {"contractVersion": 4},
            "apps": [{"bundleId": "com.example.vmp", "processGeneration": "gen-vmp-1", "pid": 4242, "status": "online"}],
        }

    def call(self, operation: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = dict(args or {})
        self.calls.append((operation, payload))
        if operation == "capabilities.list":
            if payload.get("bundleId"):
                return {
                    "source": {
                        "scope": "process",
                        "available": True,
                        "bundleId": "com.example.vmp",
                        "processGeneration": "gen-vmp-1",
                        "pid": 4242,
                        "agentBuild": "2.0.5",
                    },
                    "operations": [
                        {
                            "name": "trace_live_read",
                            "description": "Read live trace pages",
                            "readOnly": True,
                            "requiresProcess": True,
                            "origin": "process",
                            "inputSchema": {"type": "object", "properties": {"trace_id": {"type": "string"}, "offset": {"type": "integer"}, "limit": {"type": "integer"}}},
                        }
                    ],
                }
            return {
                "source": {"scope": "device", "available": True, "processAvailable": True},
                "operations": [
                    {
                        "name": "list_processes",
                        "description": "List online processes",
                        "readOnly": True,
                        "requiresProcess": False,
                        "origin": "device",
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                ],
            }
        if operation == "list_processes":
            return {"processes": [{"bundleId": "com.example.vmp", "processGeneration": "gen-vmp-1", "pid": 4242}]}
        if operation == "trace_live_read":
            offset = payload.get("offset", 0)
            for p in self.pages:
                if p["offset"] == offset:
                    return p
            raise AssertionError(f"unexpected offset {offset}")
        raise AssertionError(f"unexpected op {operation}")


def test_pull_live_trace_and_analyze_vmp_slice_diff(tmp_path: Path):
    pages = [
        {
            "ok": True,
            "traceId": "gen-vmp-1:trace:0",
            "state": "completed",
            "stopReason": "normal-return",
            "recordMem": True,
            "recordSimd": False,
            "recordingTruncated": False,
            "offset": 0,
            "nextOffset": 3,
            "instructions": [
                {"index": 0, "pc": "0x1000", "sp": "0x7f00", "x0_x30": ["0x0"] * 31, "disassembly": "mov x1, #0x41"},
                {"index": 1, "pc": "0x1004", "sp": "0x7f00", "x0_x30": ["0x0"] * 31, "disassembly": "str x1, [x27, #0x10]",
                 "mem": [{"op": "w", "addr": "0x80001010", "size": 8, "val": "0x41"}]},
                {"index": 2, "pc": "0x1008", "sp": "0x7f00", "x0_x30": ["0x0"] * 31, "disassembly": "ldr x2, [x27, #0x10]",
                 "mem": [{"op": "r", "addr": "0x80001010", "size": 8, "val": "0x41"}]},
            ],
        },
        {
            "ok": True,
            "traceId": "gen-vmp-1:trace:0",
            "state": "completed",
            "stopReason": "normal-return",
            "recordMem": True,
            "recordSimd": False,
            "recordingTruncated": False,
            "offset": 3,
            "nextOffset": None,
            "instructions": [
                {"index": 3, "pc": "0x100c", "sp": "0x7f00", "x0_x30": ["0x1b"] + ["0x0"] * 30, "disassembly": "eor x0, x2, #0x5a"},
            ],
        },
    ]
    client = _FakeTraceClient(pages)
    app = ApplicationService(client)  # type: ignore[arg-type]
    server = DeviceMCPServer(app)

    out_path = tmp_path / "trace_a.jsonl"
    pulled_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "idh_pull_trace",
            "arguments": {"trace_id": "gen-vmp-1:trace:0", "output": str(out_path), "allow_mutation": True},
        },
    })
    assert pulled_resp is not None
    pulled = pulled_resp["result"]["structuredContent"]
    assert pulled["ok"] is True
    assert pulled["count"] == 4
    assert pulled["pages"] == 2
    assert pulled["recordMem"] is True
    assert out_path.exists()
    assert Path(pulled["metaPath"]).exists()

    # Memory-aware backward slice through str -> ldr via MCP tool.
    sliced_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "idh_analyze_trace",
            "arguments": {"path": str(out_path), "mode": "slice", "register": "x0"},
        },
    })
    assert sliced_resp is not None
    sliced = sliced_resp["result"]["structuredContent"]
    assert sliced["complete"] is True
    assert sliced["memoryHops"] == 2
    assert [row["seq"] for row in sliced["selected"]] == [0, 1, 2, 3]

    # Create a variant trace with one changed value to test diff mode.
    out_b = tmp_path / "trace_b.jsonl"
    lines_a = [json.loads(line) for line in out_path.read_text(encoding="utf-8").splitlines()]
    lines_b = [dict(r) for r in lines_a]
    lines_b[1] = {**lines_b[1], "mem": [{"op": "w", "addr": "0x80001010", "size": 8, "val": "0x42"}]}
    out_b.write_text("\n".join(json.dumps(r) for r in lines_b) + "\n", encoding="utf-8")

    diff_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "idh_analyze_trace",
            "arguments": {"path": str(out_path), "mode": "diff", "other_path": str(out_b)},
        },
    })
    assert diff_resp is not None
    diff = diff_resp["result"]["structuredContent"]
    assert diff["identicalControlFlow"] is True
    assert diff["firstDataDivergence"]["seq"] == 1
    assert diff["divergentMemoryWrites"][0]["addr"] == "0x80001010"

    # Synthetic VMP trace with dispatcher + S-box LUT + VM state register file.
    vmp_path = tmp_path / "vmp.jsonl"
    handlers = ["0x5000", "0x5100", "0x5200", "0x5300"]
    vmp_rows = []
    seq = 0
    for r in range(20):
        h = handlers[r % 4]
        vmp_rows.append({"seq": seq, "addr": "0x4000", "text": "br x8"}); seq += 1
        vmp_rows.append({"seq": seq, "addr": h, "text": "ldrb w1, [x20, x2]",
                         "mem": [{"op": "r", "addr": hex(0x60000100 + ((r * 13) % 256)), "size": 1, "val": "0x63"}]}); seq += 1
        vmp_rows.append({"seq": seq, "addr": hex(int(h, 16) + 4), "text": "eor w0, w0, w1"}); seq += 1
        vmp_rows.append({"seq": seq, "addr": hex(int(h, 16) + 8), "text": "ror w0, w0, #7"}); seq += 1
        vmp_rows.append({"seq": seq, "addr": hex(int(h, 16) + 12), "text": "ldr x3, [x27, #8]",
                         "mem": [{"op": "r", "addr": hex(0x70001000 + (r % 4) * 8), "size": 8, "val": "0x1"}]}); seq += 1
        vmp_rows.append({"seq": seq, "addr": hex(int(h, 16) + 16), "text": "str x0, [x27, #8]",
                         "mem": [{"op": "w", "addr": hex(0x70001000 + (r % 4) * 8), "size": 8, "val": "0x2"}]}); seq += 1
    vmp_path.write_text("\n".join(json.dumps(r) for r in vmp_rows) + "\n", encoding="utf-8")

    vmp_resp = server.handle({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "idh_analyze_trace",
            "arguments": {"path": str(vmp_path), "mode": "vmp"},
        },
    })
    assert vmp_resp is not None
    vmp = vmp_resp["result"]["structuredContent"]
    assert vmp["likelyVmpDispatchers"][0]["pc"] == "0x4000"
    assert vmp["foldedHandlers"]["totalDispatches"] == 20
    assert len(vmp["lookupTableCandidates"]) == 1
    assert len(vmp["vmStateRegionCandidates"]) == 1
    assert len(vmp["cryptoHotspots"]) > 0
