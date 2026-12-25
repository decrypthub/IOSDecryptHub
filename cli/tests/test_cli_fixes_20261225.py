"""Tests for 2026-12-25 IDH CLI/application fixes."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from types import SimpleNamespace

from idh import cli
from idh.application import ApplicationService, DeviceError


class _BatchStubClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []
        self.last_health = None

    def health(self) -> dict:
        return {
            "apps": [
                {
                    "bundleId": "com.demo.app",
                    "pid": 1234,
                    "processGeneration": "gen-demo-1",
                }
            ]
        }

    def call(self, operation: str, arguments: dict) -> dict:
        self.calls.append((operation, dict(arguments)))
        if operation == "capabilities.list":
            if arguments.get("bundleId"):
                return {
                    "source": {
                        "scope": "process",
                        "available": True,
                        "bundleId": "com.demo.app",
                        "pid": 1234,
                        "processGeneration": "gen-demo-1",
                    },
                    "operations": [
                        {
                            "name": "get_stats",
                            "description": "stats",
                            "readOnly": True,
                            "requiresProcess": True,
                            "origin": "process",
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                        {
                            "name": "read_file",
                            "description": "read sandbox file",
                            "readOnly": True,
                            "requiresProcess": True,
                            "origin": "process",
                            "inputSchema": {"type": "object", "properties": {}},
                        },
                    ],
                }
            return {
                "source": {"scope": "device", "available": True, "processAvailable": False},
                "operations": [
                    {
                        "name": "list_processes",
                        "description": "list live processes",
                        "readOnly": True,
                        "requiresProcess": False,
                        "origin": "device",
                        "inputSchema": {"type": "object", "properties": {}},
                    },
                    {
                        "name": "stop_app",
                        "description": "terminate app",
                        "readOnly": False,
                        "requiresProcess": False,
                        "origin": "device",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"bundleId": {"type": "string"}},
                            "required": ["bundleId"],
                            "additionalProperties": False,
                        },
                    },
                    {
                        "name": "get_injection_scope",
                        "description": "scope",
                        "readOnly": True,
                        "requiresProcess": False,
                        "origin": "device",
                        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                    },
                ],
            }
        if operation == "list_processes":
            return {
                "processes": [
                    {
                        "bundleId": "com.demo.app",
                        "pid": 1234,
                        "processGeneration": "gen-demo-1",
                        "agentBuild": "2.0.8",
                    }
                ]
            }
        if operation == "stop_app":
            if "processGeneration" in arguments:
                raise DeviceError("invalid_arguments", "unknown argument ($.processGeneration)")
            return {"stopped": True, "bundleId": arguments.get("bundleId")}
        if operation == "get_injection_scope":
            if "bundleId" in arguments or "processGeneration" in arguments:
                raise DeviceError("invalid_arguments", "unexpected target keys")
            return {"bundles": ["com.demo.app"]}
        if operation == "get_stats":
            return {"totalEvents": 42, "bundleId": arguments.get("bundleId"), "gen": arguments.get("processGeneration")}
        if operation == "read_file":
            payload = b"A" * 600000 + b"B" * 200000
            offset = int(arguments.get("offset", 0))
            limit = int(arguments.get("limit", 262144))
            chunk = payload[offset:offset + limit]
            truncated = (offset + len(chunk)) < len(payload)
            return {
                "path": arguments["path"],
                "size": len(payload),
                "offset": offset,
                "bytes": len(chunk),
                "truncated": truncated,
                "base64": base64.b64encode(chunk).decode("ascii"),
            }
        raise DeviceError("unknown_operation", operation)


def test_batch_operations_does_not_inject_process_generation_into_device_ops():
    client = _BatchStubClient()
    service = ApplicationService(client)
    res = service.batch_operations(
        [
            {"operation": "get_stats"},
            {"operation": "get_injection_scope"},
            {"operation": "stop_app", "allow_mutation": True},
        ],
        bundle_id="com.demo.app",
        generation="gen-demo-1",
    )
    assert res["ok"] is True
    assert res["succeeded"] == 3
    assert res["results"][0]["result"]["gen"] == "gen-demo-1"
    assert res["results"][1]["result"]["bundles"] == ["com.demo.app"]
    assert res["results"][2]["result"]["stopped"] is True
    stop_calls = [args for op, args in client.calls if op == "stop_app"]
    assert stop_calls == [{"bundleId": "com.demo.app"}]
    scope_calls = [args for op, args in client.calls if op == "get_injection_scope"]
    assert scope_calls == [{}]


def test_pull_sandbox_file_allows_1mib_chunk_size(tmp_path: Path):
    client = _BatchStubClient()
    service = ApplicationService(client)
    out = tmp_path / "dump.bin"
    meta = service.pull_sandbox_file(
        "tmp/dump.bin",
        out,
        bundle_id="com.demo.app",
        generation="gen-demo-1",
        chunk_size=1048576,
    )
    expected = b"A" * 600000 + b"B" * 200000
    assert meta["ok"] is True
    assert meta["chunks"] == 1
    assert meta["bytes"] == len(expected)
    assert meta["sha256"] == hashlib.sha256(expected).hexdigest()
    assert out.read_bytes() == expected


def test_cli_call_supports_host_composite_ops(monkeypatch, capsys):
    client = _BatchStubClient()
    endpoint = SimpleNamespace(kind="device", target_id="usb-1", base_url="http://127.0.0.1:8088")
    monkeypatch.setattr(cli.connections, "manual_endpoints", lambda *a, **kw: [endpoint])
    monkeypatch.setattr(cli.connections, "resolve_device", lambda *a, **kw: endpoint)
    monkeypatch.setattr(cli, "_device_client", lambda ep: client)

    rc = cli.main(["call", "list_processes", "--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is True
    assert parsed["processes"][0]["bundleId"] == "com.demo.app"

    rc2 = cli.main([
        "call",
        "batch_operations",
        "--arguments",
        json.dumps({"steps": [{"operation": "get_stats"}, {"operation": "get_injection_scope"}]}),
        "--json",
    ])
    assert rc2 == 0
    parsed2 = json.loads(capsys.readouterr().out)
    assert parsed2["ok"] is True
    assert parsed2["succeeded"] == 2

    rc3 = cli.main(["call", "pull_sandbox_file", "--json"])
    assert rc3 == 1
    parsed3 = json.loads(capsys.readouterr().out)
    assert parsed3["error"]["code"] == "use_cli_subcommand"
    assert "idh pull-file" in parsed3["error"]["message"]
