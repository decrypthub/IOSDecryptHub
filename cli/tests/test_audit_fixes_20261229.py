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
