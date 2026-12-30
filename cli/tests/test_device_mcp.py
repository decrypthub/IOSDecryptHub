from __future__ import annotations

from idh import __version__
from idh.device_mcp import DeviceMCPServer
from test_device_application import BUNDLE, GENERATION, service


def call(server, method, params=None, identity=1):
    return server.handle({"jsonrpc": "2.0", "id": identity, "method": method, "params": params or {}})


def test_mcp_is_owned_by_cli_not_proxying_phone_initialization():
    app, native = service()
    result = call(DeviceMCPServer(app), "initialize", {"protocolVersion": "2025-03-26"})["result"]
    assert result["serverInfo"] == {"name": "idh", "version": __version__}
    assert result["protocolVersion"] == "2025-03-26"
    assert not native.calls


def test_stable_tools_discover_real_directory_with_explicit_context():
    app, native = service()
    server = DeviceMCPServer(app)
    tools = call(server, "tools/list")["result"]["tools"]
    assert {t["name"] for t in tools} == {
        "idh_list_processes",
        "idh_list_capabilities",
        "idh_call_operation",
        "idh_quick_triage",
        "idh_read_memory_chain",
        "idh_batch_operations",
        "idh_process_snapshot",
        "idh_export_events",
        "idh_pull_file",
        "idh_pull_image",
        "idh_dump_memory",
        "idh_pull_trace",
        "idh_analyze_trace",
        "idh_list_skills",
        "idh_get_skill",
        "vmp_analyze_binary",
        "vmp_disasm",
        "vmp_snapshot_for_emu",
        "vmp_emu_run",
        "vmp_emu_dispatch",
        "vmp_emu_diff",
        "vmp_analyze_trace",
        "vmp_probe_crypto",
        "vmp_verify_oracle",
    }
    directory = call(server, "tools/call", {"name": "idh_list_capabilities", "arguments": {"detail": "full"}})["result"]["structuredContent"]
    hook = next(t for t in directory["operations"] if t["name"] == "hook_native")
    assert {"bundleId", "processGeneration"} <= set(hook["inputSchema"]["required"])
    assert hook["readOnly"] is False
    assert "allow_mutation" not in hook["inputSchema"]["properties"]
    assert "allow_mutation" not in native.process_ops[1]["inputSchema"]["properties"]


def test_tools_call_formats_one_standard_mcp_result_and_phone_only_sees_domain_call():
    app, native = service()
    result = call(DeviceMCPServer(app), "tools/call", {"name": "idh_call_operation", "arguments": {"operation": "get_stats", "arguments": {
        "bundleId": BUNDLE, "processGeneration": GENERATION}}})["result"]
    assert result["isError"] is False and result["structuredContent"]["literal"] == "原始\nresult"
    assert result["content"][0]["type"] == "text"
    assert native.calls[-1] == ("get_stats", {"bundleId": BUNDLE, "processGeneration": GENERATION})


def test_mutation_false_or_numeric_is_blocked_and_confirmation_is_not_forwarded():
    app, native = service()
    server = DeviceMCPServer(app)
    args = {"bundleId": BUNDLE, "processGeneration": GENERATION}
    for flag in [False]:
        result = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {"operation": "hook_native", "arguments": args, "allow_mutation": flag}})["result"]
        assert result["isError"] is True
        assert result["structuredContent"]["error"]["code"] == "mutation_confirmation_required"
    result = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {"operation": "hook_native", "arguments": args, "allow_mutation": True}})["result"]
    assert result["isError"] is False
    assert "allow_mutation" not in native.calls[-1][1]


def test_notifications_cannot_execute_tools_and_offline_agent_does_not_hide_device_history():
    app, native = service()
    native.apps = []
    server = DeviceMCPServer(app)
    assert server.handle({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "stop_app"}}) is None
    assert not native.calls
    tools = call(server, "tools/list")["result"]["tools"]
    directory = call(server, "tools/call", {"name": "idh_list_capabilities"})["result"]["structuredContent"]
    assert any(t["name"] == "read_app_events" for t in directory["operations"])
    assert not any(t["name"] == "get_stats" for t in directory["operations"])
    native.apps = [{"bundleId": BUNDLE, "processGeneration": GENERATION, "pid": 42}]
    assert call(server, "tools/list")["result"]["tools"] == tools
    directory = call(server, "tools/call", {"name": "idh_list_capabilities"})["result"]["structuredContent"]
    assert any(t["name"] == "get_stats" for t in directory["operations"])
    invoked = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {
        "operation": "get_stats", "arguments": {"bundleId": BUNDLE, "processGeneration": GENERATION}}})
    assert invoked["result"]["isError"] is False
    assert invoked["result"]["structuredContent"]["literal"] == "原始\nresult"
    native.apps = []
    assert call(server, "tools/call", {"name": "idh_list_processes"})["result"]["structuredContent"]["processes"] == []


def test_unknown_tool_and_bad_schema_are_protocol_errors_not_execution_failures():
    app, native = service()
    server = DeviceMCPServer(app)
    for name, args in [("get_stats", {}), ("idh_call_operation", {}),
                       ("idh_call_operation", {"operation": "hook_native", "arguments": {}, "allow_mutation": 1}),
                       ("idh_list_capabilities", {"detail": "invented"})]:
        result = call(server, "tools/call", {"name": name, "arguments": args})
        assert result["error"]["code"] == -32602 and "result" not in result
    assert not native.calls


def test_unknown_protocol_version_is_not_echoed_and_initialization_is_cli_local():
    app, native = service()
    def offline(*args, **kwargs):
        raise AssertionError("MCP initialize must not contact the phone")
    app.client._requester = offline
    result = call(DeviceMCPServer(app), "initialize", {"protocolVersion": "unimplemented-future-version"})["result"]
    assert result["protocolVersion"] == "2025-06-18"
    assert result["capabilities"]["tools"]["listChanged"] is False


def test_mcp_export_returns_reopened_bounded_artifact_metadata_not_all_records(tmp_path):
    import hashlib
    import json
    app, native = service()
    server = DeviceMCPServer(app)
    path = tmp_path / "mcp-export.json"
    result = call(server, "tools/call", {"name": "idh_export_events", "arguments": {
        "bundleId": BUNDLE, "output": str(path), "allow_mutation": True}})["result"]
    assert result["isError"] is False
    metadata = result["structuredContent"]
    raw = path.read_bytes()
    assert metadata["sha256"] == hashlib.sha256(raw).hexdigest() and metadata["bytes"] == len(raw)
    assert metadata["count"] == 4 and "events" not in metadata
    assert len(json.loads(raw)["events"]) == 4


def test_null_request_id_is_rejected_before_device_dispatch():
    app, native = service()
    server = DeviceMCPServer(app)
    reply = call(server, "tools/call", {"name": "idh_list_capabilities"}, identity=None)
    assert reply["error"]["code"] == -32600 and "result" not in reply
    assert native.calls == []


def test_zero_request_id_remains_valid():
    app, native = service()
    reply = call(DeviceMCPServer(app), "ping", identity=0)
    assert reply == {"jsonrpc": "2.0", "id": 0, "result": {}}
    assert native.calls == []


def test_device_mcp_exposes_cli_local_skills_without_touching_phone(tmp_path):
    from idh.prompts import PromptStore

    app, native = service()
    server = DeviceMCPServer(app, prompts=PromptStore(cache=tmp_path / "empty-cache"))
    listed = call(server, "tools/call", {"name": "idh_list_skills", "arguments": {}})["result"]
    assert listed["isError"] is False
    names = {item["name"] for item in listed["structuredContent"]["skills"]}
    assert {"static-linked-crypto", "signature-and-token-recovery", "dynamic-hook-and-trace"} <= names
    fetched = call(server, "tools/call", {"name": "idh_get_skill", "arguments": {"name": "signature-and-token-recovery"}})["result"]
    assert fetched["isError"] is False
    assert "correlate_request" in fetched["structuredContent"]["content"]
    missing = call(server, "tools/call", {"name": "idh_get_skill", "arguments": {"name": "does-not-exist"}})["result"]
    assert missing["isError"] is True
    assert missing["structuredContent"]["error"]["code"] == "skill_not_found"
    assert native.calls == []


def test_call_operation_auto_resolves_unique_process_but_preserves_stale_and_multi_fences():
    app, native = service()
    server = DeviceMCPServer(app)
    res = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {"operation": "get_stats", "arguments": {}}})["result"]
    assert res["isError"] is False
    assert res["structuredContent"]["literal"] == "原始\nresult"
    assert res["structuredContent"]["_resolvedProcess"] == {"bundleId": BUNDLE, "processGeneration": GENERATION, "pid": 42}
    assert native.calls[-1] == ("get_stats", {"bundleId": BUNDLE, "processGeneration": GENERATION})

    stale = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {
        "operation": "get_stats", "arguments": {"bundleId": BUNDLE, "processGeneration": "old-gen"}}})["result"]
    assert stale["isError"] is True
    assert stale["structuredContent"]["error"]["code"] == "stale_generation"

    native.apps.append({"bundleId": "com.example.other", "processGeneration": "gen-2", "pid": 99})
    ambiguous = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {"operation": "get_stats", "arguments": {}}})["result"]
    assert ambiguous["isError"] is True
    assert ambiguous["structuredContent"]["error"]["code"] == "multiple_processes"


def test_call_operation_errors_inline_expected_schema_and_similar_operations():
    app, native = service()
    server = DeviceMCPServer(app)
    blocked = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {
        "operation": "hook_native", "arguments": {}, "allow_mutation": False}})["result"]
    assert blocked["isError"] is True
    err = blocked["structuredContent"]["error"]
    assert err["code"] == "mutation_confirmation_required"
    assert "expectedSchema" in err["details"]
    assert err["details"]["readOnly"] is False

    unknown = call(server, "tools/call", {"name": "idh_call_operation", "arguments": {
        "operation": "hook_nat", "arguments": {}}})["result"]
    assert unknown["isError"] is True
    similar = unknown["structuredContent"]["error"]["details"]["similarOperations"]
    assert any(item["name"] == "hook_native" for item in similar)


def test_quick_triage_and_batch_operations():
    app, native = service()
    server = DeviceMCPServer(app)
    triage = call(server, "tools/call", {"name": "idh_quick_triage", "arguments": {}})["result"]
    assert triage["isError"] is False
    data = triage["structuredContent"]
    assert data["processCount"] == 1
    assert data["focusedProcess"]["bundleId"] == BUNDLE
    assert data["stats"]["literal"] == "原始\nresult"

    batch = call(server, "tools/call", {"name": "idh_batch_operations", "arguments": {
        "steps": [
            {"operation": "get_stats", "arguments": {}},
            {"operation": "hook_native", "arguments": {}},
            {"operation": "get_app_settings", "arguments": {}},
        ],
        "stop_on_error": True,
    }})["result"]
    assert batch["isError"] is True
    bdata = batch["structuredContent"]
    assert bdata["succeeded"] == 1 and bdata["failed"] == 1 and bdata["stoppedEarly"] is True
    assert bdata["results"][1]["error"]["code"] == "mutation_confirmation_required"

    batch_ok = call(server, "tools/call", {"name": "idh_batch_operations", "arguments": {
        "steps": [
            {"operation": "get_stats", "arguments": {}},
            {"operation": "hook_native", "arguments": {}, "allow_mutation": True},
        ],
    }})["result"]
    assert batch_ok["isError"] is False
    assert batch_ok["structuredContent"]["succeeded"] == 2


def test_read_memory_chain_resolves_image_offset_strips_pac_and_stops_cleanly_on_null():
    import base64
    import struct
    from test_device_application import Device, operation

    class MemDevice(Device):
        def __init__(self):
            super().__init__()
            self.process_ops += [
                operation("list_loaded_images", process=True),
                operation("read_memory", process=True),
            ]
            self.mem = {
                0x100001010: struct.pack("<Q", 0x80AA000102000000),  # PAC-tagged ptr -> 0x102000000
                0x102000020: struct.pack("<Q", 0x103000000),
                0x103000000: b"HELLO_IDH\x00\x01\x02\x03\x04\x05\x06",
                0x104000000: struct.pack("<Q", 0),
            }

        def request(self, endpoint, path, *, body=None):
            if path == "/api/device" and body is not None:
                import json as _json
                req = _json.loads(body)
                op, args = req["operation"], req["arguments"]
                if op == "list_loaded_images":
                    return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": {
                        "images": [{"name": "DemoApp", "main": True, "load_address": "0x100000000", "slide": "0x100000"}]
                    }}
                if op == "read_memory":
                    addr = int(args["address"], 0)
                    raw = self.mem.get(addr, b"")[:args["size"]]
                    return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": {
                        "base64": base64.b64encode(raw).decode("ascii"),
                        "truncated": False,
                    }}
            return super().request(endpoint, path, body=body)

    app, _ = service(MemDevice())
    server = DeviceMCPServer(app)
    res = call(server, "tools/call", {"name": "idh_read_memory_chain", "arguments": {
        "address": "main+0x1000",
        "offsets": ["0x10", 0x20],
        "size": 16,
    }})["result"]
    assert res["isError"] is False
    data = res["structuredContent"]
    assert data["imageResolution"]["image"] == "DemoApp"
    assert data["hops"][0]["pacStripped"] is True
    assert data["hops"][0]["resolvedPtr"] == "0x102000000"
    assert data["finalAddress"] == "0x103000000"
    assert data["decoded"]["cString"] == "HELLO_IDH"

    null_res = call(server, "tools/call", {"name": "idh_read_memory_chain", "arguments": {
        "address": "0x104000000",
        "offsets": [0],
        "size": 16,
    }})["result"]
    assert null_res["isError"] is True
    assert null_res["structuredContent"]["code"] == "null_pointer"
    assert null_res["structuredContent"]["stoppedAtHop"] == 0
