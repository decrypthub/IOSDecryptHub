from __future__ import annotations

import json
import struct
import unittest
from pathlib import Path

from idh.application import ApplicationService, ProcessTarget
from idh.device_api import DeviceError, _dynamic_rpc_timeout
from idh.device_mcp import DeviceMCPServer, _MCP_RESPONSE_BUDGET, mcp_result


class _FakeEndpoint:
    def __init__(self, base_url: str = "http://127.0.0.1:8088") -> None:
        self.base_url = base_url


class _StubClient:
    def __init__(self, operations: list[dict], responses: dict[str, object] | None = None) -> None:
        self.endpoint = _FakeEndpoint()
        self.operations = operations
        self.responses = responses or {}
        self.calls: list[tuple[str, dict]] = []
        self.cat_calls = 0

    def health(self) -> dict:
        return {
            "ok": True,
            "product": {"contract": 4, "version": "2.2.0"},
            "deviceApi": {"version": 1},
            "settings": {"schemaVersion": 2},
            "apps": [{"bundleId": "com.demo.app", "pid": 4242, "processGeneration": "gen-1", "online": True}],
        }

    def call(self, operation: str, arguments: dict | None = None, **_kw) -> dict:
        args = dict(arguments or {})
        self.calls.append((operation, args))
        if operation == "capabilities.list":
            self.cat_calls += 1
            enriched = [{**{"description": "test"}, **op} for op in self.operations]
            return {
                "operations": enriched,
                "source": {
                    "scope": "process",
                    "available": True,
                    "bundleId": "com.demo.app",
                    "pid": 4242,
                    "processAvailable": True,
                    "processGeneration": "gen-1",
                },
            }
        if operation in self.responses:
            val = self.responses[operation]
            res = val(args) if callable(val) else val
            if isinstance(res, Exception):
                raise res
            return res  # type: ignore[return-value]
        return {"echo": args}


class TestIdhV240Fixes(unittest.TestCase):
    def test_idh01_vmp_bridge_uses_address_and_exposes_pid_schema(self) -> None:
        ops = [
            {"name": "read_memory", "origin": "process", "readOnly": True, "requiresProcess": True,
             "inputSchema": {"type": "object", "required": ["address"], "additionalProperties": False,
                             "properties": {"address": {"type": "string"}, "size": {"type": "integer"}}}},
            {"name": "oop_memory_read", "origin": "device", "readOnly": True, "requiresProcess": False,
             "inputSchema": {"type": "object", "required": ["pid", "addr", "size"], "additionalProperties": False,
                             "properties": {"pid": {"type": "integer"}, "addr": {"type": "string"}, "size": {"type": "integer"}}}},
        ]
        import base64
        stub = _StubClient(
            ops,
            responses={
                "read_memory": lambda a: {"hex": "deadbeef"},
                "oop_memory_read": lambda a: {"base64": base64.b64encode(b"\xca\xfe\xba\xbe").decode("ascii")},
            },
        )
        app = ApplicationService(stub)  # type: ignore[arg-type]
        server = DeviceMCPServer(app)
        tools = {t["name"]: t for t in server._vmp_tools()}
        self.assertIn("vmp_snapshot_for_emu", tools)
        snap_props = tools["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
        self.assertIn("pid", snap_props)

        # Injected path must pass "address", not "addr"
        bridge_inj = server._build_vmp_live_bridge({"bundle_id": "com.demo.app"})
        self.assertEqual(bridge_inj.read_mem(0x100004000, 4), b"\xde\xad\xbe\xef")
        rm_calls = [a for op, a in stub.calls if op == "read_memory"]
        self.assertEqual(len(rm_calls), 1)
        self.assertIn("address", rm_calls[0])
        self.assertNotIn("addr", rm_calls[0])

        # Mode-0 pid path must pass pid + address to oop_memory_read
        bridge_oop = server._build_vmp_live_bridge({"pid": 4242})
        self.assertEqual(bridge_oop.read_mem(0x100008000, 4), b"\xca\xfe\xba\xbe")
        oop_calls = [a for op, a in stub.calls if op == "oop_memory_read"]
        self.assertEqual(len(oop_calls), 1)
        self.assertEqual(oop_calls[0]["pid"], 4242)
        self.assertEqual(oop_calls[0]["addr"], "0x100008000")

    def test_idh03_pac_mask_strips_ios_t0sz25_39bit_va(self) -> None:
        # 0x7b452e8100cdc000 has PAC tag in bits [63:39]; iOS T0SZ=25 VA is 0x100cdc000
        seen_addrs: list[str] = []
        ops = [
            {"name": "read_memory", "origin": "process", "readOnly": True, "requiresProcess": True,
             "inputSchema": {"type": "object", "properties": {"address": {"type": "string"}, "size": {"type": "integer"}}}},
        ]

        def fake_read(args: dict) -> dict:
            seen_addrs.append(args["address"])
            if len(seen_addrs) == 1:
                return {"hex": struct.pack("<Q", 0x7B452E8100CDC000).hex()}
            return {"hex": "11223344"}

        stub = _StubClient(ops, responses={"read_memory": fake_read})
        app = ApplicationService(stub)  # type: ignore[arg-type]
        res = app.read_memory_chain("0x100000000", offsets=[0], size=4, strip_pac=True)
        self.assertTrue(res["ok"])
        self.assertEqual(seen_addrs[1], "0x100cdc000")

    def test_idh05_catalogue_cache_and_dynamic_rpc_timeout(self) -> None:
        ops = [
            {"name": "get_stats", "origin": "process", "readOnly": True, "requiresProcess": True,
             "inputSchema": {"type": "object", "properties": {}}},
        ]
        stub = _StubClient(ops)
        app = ApplicationService(stub)  # type: ignore[arg-type]
        target = ProcessTarget(bundle_id="com.demo.app", generation="gen-1", pid=4242)
        for _ in range(5):
            app.catalogue(target)
        # 5 calls within 30s TTL must only hit capabilities.list ONCE
        self.assertEqual(stub.cat_calls, 1)
        self.assertEqual(_dynamic_rpc_timeout("get_stats", None, 18.0), 18.0)
        self.assertGreaterEqual(_dynamic_rpc_timeout("find_xrefs", None, 18.0), 40.0)
        self.assertGreaterEqual(_dynamic_rpc_timeout("trace_function", None, 18.0), 40.0)
        self.assertGreaterEqual(_dynamic_rpc_timeout("trace_function", {"max_ms": 30000}, 18.0), 45.0)

    def test_idh06_compact_json_and_response_budget_spill(self) -> None:
        medium = {"items": [{"name": f"img_{i}", "path": f"/usr/lib/lib{i}.dylib"} for i in range(120)]}
        res = mcp_result(medium)
        text = res["content"][0]["text"]
        self.assertNotIn("\n  ", text)
        self.assertLessEqual(len(text.encode("utf-8")), _MCP_RESPONSE_BUDGET)

        huge = {"items": [{"idx": i, "payload": "A" * 512} for i in range(200)]}
        res_huge = mcp_result(huge)
        text_huge = res_huge["content"][0]["text"]
        self.assertLessEqual(len(text_huge.encode("utf-8")), _MCP_RESPONSE_BUDGET)
        parsed = json.loads(text_huge)
        self.assertTrue(parsed.get("truncated"))
        spill_path = Path(parsed["spilledPath"])
        self.assertTrue(spill_path.is_file())
        spill_path.unlink(missing_ok=True)

    def test_idh13_mcp_exposes_pull_and_dump_tools(self) -> None:
        stub = _StubClient([])
        app = ApplicationService(stub)  # type: ignore[arg-type]
        server = DeviceMCPServer(app)
        resp = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        names = {t["name"] for t in resp["result"]["tools"]}
        for expected in ("idh_pull_file", "idh_pull_image", "idh_dump_memory"):
            self.assertIn(expected, names)

    def test_idh17_batch_error_enriches_expected_schema(self) -> None:
        ops = [
            {"name": "read_memory", "origin": "process", "readOnly": True, "requiresProcess": True,
             "inputSchema": {"type": "object", "required": ["address"],
                             "properties": {"address": {"type": "string"}, "size": {"type": "integer"}}}},
        ]
        stub = _StubClient(
            ops,
            responses={"read_memory": DeviceError("invalid_arguments", "missing address")},
        )
        app = ApplicationService(stub)  # type: ignore[arg-type]
        server = DeviceMCPServer(app)
        resp = server.handle({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "idh_batch_operations",
                "arguments": {
                    "bundleId": "com.demo.app",
                    "processGeneration": "gen-1",
                    "steps": [{"operation": "read_memory", "arguments": {"bad": 1}}],
                },
            },
        })
        payload = resp["result"]["structuredContent"]
        self.assertFalse(payload["ok"])
        step0 = payload["results"][0]
        self.assertIn("expectedSchema", step0["error"]["details"])
        self.assertIn("address", step0["error"]["details"]["expectedSchema"]["properties"])


if __name__ == "__main__":
    unittest.main()
