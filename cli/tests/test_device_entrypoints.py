from __future__ import annotations
from idh import connections

import hashlib
import json
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

import pytest

from idh import cli
from idh.archive_export import export_archive_file
from idh.device_api import DeviceError
from test_device_application import BUNDLE, GENERATION, Device, service


@pytest.fixture
def phone():
    native = Device()
    requests = []
    class Handler(BaseHTTPRequestHandler):
        def send(self, status, value):
            body = json.dumps(value, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            assert self.path == "/health"
            code, value = native.request(None, self.path)
            self.send(code, value)

        def do_POST(self):
            requests.append((self.path, dict(self.headers)))
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            assert len(raw) <= 65536
            code, value = native.request(None, self.path, body=raw)
            self.send(code, value)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", native, requests
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def run_cli(tmp_path, args, *, input=None):
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
           "IDH_CONFIG_PATH": str(tmp_path / "connections.json"), "IDH_SETTINGS_PATH": str(tmp_path / "settings.json"),
           "IDH_AUTO_UPDATE": "off", "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-B", "-m", "idh", "--no-auto-update", *args],
                          input=input, capture_output=True, text=True, encoding="utf-8", env=env, timeout=15)


def test_real_cli_and_stdio_mcp_use_same_domain_service_and_never_phone_mcp(phone, tmp_path):
    address, native, requests = phone
    args = ["--endpoint", address, "--no-saved"]
    listing = run_cli(tmp_path, ["tools", "--json", *args])
    assert listing.returncode == 0, listing.stderr
    assert "get_stats" in [op["name"] for op in json.loads(listing.stdout)["operations"]]
    invocation = run_cli(tmp_path, ["call", "get_stats", "--arguments", json.dumps({
        "bundleId": BUNDLE, "processGeneration": GENERATION}), "--json", *args])
    assert invocation.returncode == 0, invocation.stderr
    assert json.loads(invocation.stdout)["literal"] == "原始\nresult"
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "idh_call_operation", "arguments": {
            "operation": "get_stats", "arguments": {"bundleId": BUNDLE, "processGeneration": GENERATION}}}},
    ]
    mcp = run_cli(tmp_path, ["mcp", *args], input="\n".join(json.dumps(m) for m in messages) + "\n")
    assert mcp.returncode == 0, mcp.stderr
    replies = [json.loads(line) for line in mcp.stdout.splitlines()]
    assert replies[0]["result"]["serverInfo"]["name"] == "idh"
    assert len(replies[1]["result"]["tools"]) == 12
    assert replies[2]["result"]["structuredContent"] == json.loads(invocation.stdout)
    assert all(path == "/api/device" and "Authorization" not in headers for path, headers in requests)
    assert not (tmp_path / "connections.json").exists()


def test_atomic_export_shared_workflow_reopens_file_and_never_publishes_partial(tmp_path):
    app, native = service()
    # Native pages may be chronological internally; the exported archive is one
    # coherent newest-first sequence, not alternating ascending page fragments.
    native.pages[None]["events"].reverse()
    native.pages[3]["events"].reverse()
    destination = tmp_path / "archive.json"
    manifest = export_archive_file(app, BUNDLE, output=str(destination))
    raw = destination.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == manifest["sha256"]
    output = json.loads(raw)
    assert [event["seq"] for event in output["events"]] == [4, 3, 2, 1]
    assert manifest["coverage"]["atomicSnapshot"] is False and manifest["count"] == 4
    with pytest.raises(DeviceError) as error:
        export_archive_file(app, BUNDLE, output=str(destination))
    assert error.value.code == "export_output_exists" and destination.read_bytes() == raw
    native.pages[3]["events"] = [{"seq": 3}]
    failed = tmp_path / "failed.json"
    with pytest.raises(DeviceError):
        export_archive_file(app, BUNDLE, output=str(failed))
    assert not failed.exists() and not list(tmp_path.glob(".failed.json.*.tmp"))


def test_real_device_cli_export_uses_archive_without_live_agent(phone, tmp_path):
    address, native, requests = phone
    native.apps = []
    destination = tmp_path / "cli-export.json"
    result = run_cli(tmp_path, ["export", "--bundle-id", BUNDLE, "--output", str(destination),
                               "--endpoint", address, "--no-saved"])
    assert result.returncode == 0, result.stderr
    manifest = json.loads(result.stdout)
    assert manifest["count"] == 4 and Path(manifest["path"]).read_bytes() == destination.read_bytes()
    assert all(path == "/api/device" for path, _ in requests)


def test_known_offline_device_keeps_cli_mcp_identity_instead_of_app_proxy(monkeypatch):
    from idh.models import AppEndpoint
    endpoint = AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device").with_properties({"status": "unreachable"})
    monkeypatch.setattr(connections, "manual_endpoints", lambda *_args, **_kwargs: [endpoint])
    monkeypatch.setattr(connections, "probed_endpoints", lambda *_args, **_kwargs: [endpoint])
    captured = []
    monkeypatch.setattr(cli, "serve_stdio", lambda handler: captured.append(handler))
    args = cli.build_parser().parse_args(["mcp"])
    assert cli._run_mcp(args) == 0
    initialize = captured[0]({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert initialize["result"]["serverInfo"]["name"] == "idh"
    listing = captured[0]({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(listing["result"]["tools"]) == 12
