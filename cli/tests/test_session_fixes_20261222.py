"""Regression tests for 2026-12-22 real-session CLI/MCP fixes."""
from __future__ import annotations

import io
import json
from pathlib import Path
from types import SimpleNamespace

from idh.archive_export import export_archive_file
from idh.device_mcp import DeviceMCPServer, mcp_result
from idh.gateway import serve_stdio


class _ReconfigurableStream:
    def __init__(self, lines: list[str] | None = None):
        self._lines = lines or []
        self.reconfigured: list[tuple[str | None, str | None]] = []
        self.written: list[str] = []

    def reconfigure(self, *, encoding: str | None = None, errors: str | None = None) -> None:
        self.reconfigured.append((encoding, errors))

    def __iter__(self):
        return iter(self._lines)

    def write(self, text: str) -> int:
        self.written.append(text)
        return len(text)

    def flush(self) -> None:
        pass


class _FakeExportApp:
    def __init__(self, events: list[dict]):
        self._events = events
        self.client = SimpleNamespace(
            endpoint=SimpleNamespace(connection_id="conn-1", base_url="http://192.168.200.192:8088")
        )

    def read_archive(self, bundle_id: str, *, categories=None, on_page=None, collect=False):
        page = {"events": list(self._events)}
        if on_page:
            on_page(page)
        return {"coverage": {"complete": True, "pages": 1}}


def test_serve_stdio_reconfigures_stdin_and_stdout_to_utf8():
    in_stream = _ReconfigurableStream([json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"])
    out_stream = _ReconfigurableStream()
    seen = []

    def handler(msg):
        seen.append(msg)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"path": "C:/Users/demo/IOS逆向分析/out.json"}}

    serve_stdio(handler, input_stream=in_stream, output_stream=out_stream)
    assert in_stream.reconfigured == [("utf-8", "replace")]
    assert out_stream.reconfigured == [("utf-8", "replace")]
    assert seen[0]["method"] == "ping"
    assert "IOS逆向分析" in "".join(out_stream.written)


def test_mcp_result_pretty_prints_large_payloads_only():
    small = mcp_result({"ok": True, "count": 2})
    assert "\n" not in small["content"][0]["text"]

    # IDH-06: large payloads MUST stay compact (no indent=2 bloat) to prevent LLM context overflow.
    big_payload = {"ok": True, "instructions": [{"pc": f"0x{i:x}", "disasm": "nop"} for i in range(200)]}
    big = mcp_result(big_payload)
    text = big["content"][0]["text"]
    assert "\n" not in text
    assert json.loads(text) == big_payload


def test_mcp_validation_error_names_unknown_and_missing_fields():
    server = DeviceMCPServer(application=SimpleNamespace())
    resp = server.handle({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "idh_export_events",
            "arguments": {"bundleId": "com.example.app", "allow_mutation": True, "sinceSeq": 100},
        },
    })
    assert resp is not None
    assert resp["error"]["code"] == -32602
    assert "Invalid tool arguments" in resp["error"]["message"]
    assert "sinceSeq" in resp["error"]["message"]
    assert "afterSeq" in resp["error"]["message"]

    resp_missing = server.handle({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {"name": "idh_export_events", "arguments": {"allow_mutation": True}},
    })
    assert "bundleId" in resp_missing["error"]["message"]


def test_export_archive_seq_field_agent_and_hint(tmp_path: Path):
    events = [
        {"seq": 16153194, "agentSeq": 3931, "timeMs": 1700000001000, "algorithm": "MD5"},
        {"seq": 16153195, "agentSeq": 3932, "timeMs": 1700000002000, "algorithm": "AES"},
        {"seq": 16153196, "agentSeq": 3933, "timeMs": 1700000003000, "algorithm": "HMAC"},
    ]
    app = _FakeExportApp(events)

    # Filtering with live query_events seq in default archive mode gives 0 rows + actionable hint
    out_archive = tmp_path / "IOS逆向分析" / "archive.json"
    res_archive = export_archive_file(app, "com.example.app", output=str(out_archive), after_seq=3930, until_seq=3933)
    assert res_archive["count"] == 0
    assert "hint" in res_archive
    assert "seqField='agent'" in res_archive["hint"]
    assert out_archive.exists()

    # Filtering with seq_field='agent' matches all 3 rows accurately
    out_agent = tmp_path / "IOS逆向分析" / "agent.json"
    res_agent = export_archive_file(
        app, "com.example.app", output=str(out_agent), after_seq=3930, until_seq=3933, seq_field="agent"
    )
    assert res_agent["count"] == 3
    assert "hint" not in res_agent
    exported = json.loads(out_agent.read_text(encoding="utf-8"))
    assert [e["agentSeq"] for e in exported["events"]] == [3933, 3932, 3931]


def test_application_pull_image_streams_text_segment(tmp_path: Path):
    import base64
    from idh.application import ApplicationService

    payload = b"\xcf\xfa\xed\xfe" + b"\x90" * 1020

    class _DummyService(ApplicationService):
        def __init__(self):
            pass

        def select_process(self, bundle_id=None, generation=None):
            return SimpleNamespace(
                bundle_id="com.example.app",
                generation="gen-1",
                pid=42,
                arguments=lambda: {"bundleId": "com.example.app", "processGeneration": "gen-1"},
            )

        def invoke(self, operation, arguments=None, *, allow_mutation=False, resolve_unique_process=False):
            if operation == "list_loaded_images":
                return {
                    "images": [
                        {
                            "name": "DemoCore",
                            "path": "/var/containers/Bundle/Application/X/Demo.app/Frameworks/DemoCore.framework/DemoCore",
                            "main": False,
                            "uuid": "11111111-2222-3333-4444-555555555555",
                            "load_address": "0x104000000",
                            "slide": "67108864",
                            "text_start": "0x104000000",
                            "text_end": hex(0x104000000 + len(payload)),
                            "text_size": len(payload),
                            "encrypted": False,
                        }
                    ]
                }
            if operation == "read_memory":
                addr = int(arguments["address"], 16)
                size = int(arguments["size"])
                off = addr - 0x104000000
                chunk = payload[off:off + size]
                return {"base64": base64.b64encode(chunk).decode("ascii"), "truncated": off + len(chunk) < len(payload)}
            raise AssertionError(f"unexpected op {operation}")

    out_bin = tmp_path / "DemoCore.bin"
    res = _DummyService().pull_image(out_bin, image="DemoCore", chunk_size=512)
    assert res["ok"] is True
    assert res["image"] == "DemoCore"
    assert res["bytes"] == len(payload)
    assert res["chunks"] == 2
    assert res["uuid"] == "11111111-2222-3333-4444-555555555555"
    assert out_bin.read_bytes() == payload
