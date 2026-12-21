from __future__ import annotations
from idh import connections

from idh.contract import DEVICE_PRODUCT_CONTRACT

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from urllib.parse import urlencode

import pytest

from idh.cli import main
from domain_fixture import catalogue, success, failure

class DeviceHandler(BaseHTTPRequestHandler):
    status_code = 200
    authorization: list[str | None] = []
    revision = "0"
    limits = {"maxRecords": 2000, "maxBytes": 2097152, "recordSeconds": 300}
    settings_posts: list[dict] = []
    tool_posts: list[tuple[str, dict]] = []
    history_requests: list[dict] = []
    app_revision = "r0"
    app_settings = {"schemaVersion": 2, "capture": {"groups": {"DIGEST": {"enabled": True, "leaves": {"MD5": True}}}}}
    app_posts: list[dict] = []
    apps: list[dict] = []

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if path == "/api/apps/com.example.fixture/settings":
            self._send(200, json.dumps({"ok": True, "revision": self.app_revision,
                                       "settings": self.app_settings, "status": "pending"}).encode())
            return
        if path == "/api/apps/com.example.fixture/tools/files":
            if "path=missing" in query:
                self._send(409, json.dumps({"ok": False, "error": "not_online"}).encode())
            else:
                self._send(200, json.dumps({"entries": [{"name": "a.txt", "type": "file"}]}).encode())
            return
        if path == "/api/apps/com.example.fixture/tools/files/download":
            body = b"file-bytes"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self._source_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/session-settings":
            self._send(200, json.dumps({
                "ok": True, "revision": self.revision, "deviceSession": self.limits,
            }).encode())
            return
        if self.path != "/health":
            self.send_error(404)
            return
        body = json.dumps({"ok": True, "service": "idhjd", "productContract": DEVICE_PRODUCT_CONTRACT, "version": DEVICE_PRODUCT_CONTRACT["productVersion"], "apps": self.apps}).encode()
        self._send(200, body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        message = json.loads(self.rfile.read(length) or b"{}")
        if self.path.startswith("/api/apps/com.example.fixture/tools/dump"):
            self.tool_posts.append((self.path, message))
            payload = json.dumps({"ok": True, "started": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-IDH-Process-Generation", self.apps[0]["processGeneration"])
            self.send_header("X-IDH-Process-Pid", str(self.apps[0]["pid"]))
            self.end_headers()
            self.wfile.write(payload)
            return
        assert self.path == "/api/device" and message["protocol"] == "idh.device/1"
        self.authorization.append(self.headers.get("Authorization"))
        if self.status_code == 401:
            self._send(401, b"")
            return
        name, args = message["operation"], message["arguments"]
        names = ["read_app_events", "get_app_settings", "set_app_settings", "get_process_identity",
                 "get_session_settings", "set_session_settings", "get_injection_scope", "set_injection_scope"]
        if name == "capabilities.list":
            value = catalogue(names)
        elif name == "get_app_settings":
            value = {"ok": True, "revision": self.app_revision, "settings": self.app_settings, "status": "pending"}
        elif name == "set_app_settings":
            args = {k: v for k, v in args.items() if k != "bundleId"}
            self.app_posts.append(args)
            if args["revision"] != self.app_revision:
                self._send(200, json.dumps(failure(message, "revision_conflict", {"revision": self.app_revision,
                    "settings": self.app_settings})).encode())
                return
            DeviceHandler.app_revision = "r1"
            DeviceHandler.app_settings = args["settings"]
            value = {"ok": True, "revision": self.app_revision, "settings": self.app_settings, "status": "pending"}
        elif name == "get_session_settings":
            value = {"ok": True, "revision": self.revision, "deviceSession": self.limits}
        elif name == "set_session_settings":
            self.settings_posts.append(args)
            if args["revision"] != self.revision:
                self._send(200, json.dumps(failure(message, "revision_conflict")).encode())
                return
            DeviceHandler.limits = {**self.limits, **args["deviceSession"]}
            DeviceHandler.revision = "next"
            value = {"ok": True, "revision": self.revision, "deviceSession": self.limits}
        elif name == "read_app_events":
            self.history_requests.append(dict(args))
            rows = [{"seq": seq, "bundleId": args.get("bundle_id")} for seq in range(1, 41)]
            limit = args.get("limit", 150)
            if "after" in args:
                matching = [row for row in rows if row["seq"] > args["after"]]
                events = matching[:limit]
                has_older, has_more = False, len(matching) > limit
            else:
                matching = [row for row in rows if "before" not in args or row["seq"] < args["before"]]
                events = matching[-limit:]
                has_older, has_more = len(matching) > limit, False
            latest = events[-1]["seq"] if events else args.get("after", 40)
            value = {"ok": True, "events": events, "hasOlder": has_older, "hasMore": has_more,
                     "oldestSeq": events[0]["seq"] if events else 0, "latestSeq": latest, "next": latest,
                     "summary": {"bundleId": args.get("bundle_id"), "count": 40, "lastSeq": 40}}
        else:
            value = {"ok": True, "scope": []}
        self._send(200, json.dumps(success(message, value)).encode())

    def _source_headers(self) -> None:
        if "/tools/" in self.path and self.apps:
            self.send_header("X-IDH-Process-Generation", self.apps[0]["processGeneration"])
            self.send_header("X-IDH-Process-Pid", str(self.apps[0]["pid"]))

    def _send(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._source_headers()
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def device_url() -> str:
    DeviceHandler.status_code = 200
    DeviceHandler.authorization = []
    DeviceHandler.revision = "0"
    DeviceHandler.limits = {"maxRecords": 2000, "maxBytes": 2097152, "recordSeconds": 300}
    DeviceHandler.settings_posts = []
    DeviceHandler.tool_posts = []
    DeviceHandler.history_requests = []
    DeviceHandler.app_revision = "r0"
    DeviceHandler.app_settings = {"schemaVersion": 2, "capture": {"groups": {"DIGEST": {"enabled": True, "leaves": {"MD5": True}}}}}
    DeviceHandler.app_posts = []
    DeviceHandler.apps = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), DeviceHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_empty_device_still_reads_history(
    device_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(
        ["call", "read_app_events", "--arguments", '{"bundle_id":"com.example.fixture"}', "--endpoint", device_url, "--no-saved", "--json"]
    )
    assert code == 0, capsys.readouterr().err
    output = json.loads(capsys.readouterr().out)
    assert output["events"][0]["seq"] == 1
    assert DeviceHandler.authorization and set(DeviceHandler.authorization) == {None}


def test_device_error_is_not_an_empty_history(
    device_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    DeviceHandler.status_code = 401
    code = main(["call", "read_app_events", "--arguments", '{"bundle_id":"com.example.fixture"}', "--endpoint", device_url, "--no-saved", "--json"])
    assert code == 1
    assert json.loads(capsys.readouterr().out)["error"]["details"]["httpStatus"] == 401


def test_device_tools_returns_device_list(
    device_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["tools", "--endpoint", device_url, "--no-saved", "--json"])
    assert code == 0, capsys.readouterr().err
    names = [tool["name"] for tool in json.loads(capsys.readouterr().out)["operations"]]
    assert "read_app_events" in names and "get_app_settings" in names


def test_status_lists_a_device_with_no_apps(device_url: str, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["status", "--endpoint", device_url, "--no-saved", "--json"])
    assert code == 0, capsys.readouterr().err
    payload = json.loads(capsys.readouterr().out)
    assert payload["connections"][0]["kind"] == "device"
    assert payload["connections"][0]["online"] is True
    assert payload["targets"][0]["apps"] == []


def test_two_devices_require_an_address(
    device_url: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    extra = ThreadingHTTPServer(("127.0.0.1", 0), DeviceHandler)
    thread = threading.Thread(target=extra.serve_forever, daemon=True)
    thread.start()
    other = f"http://127.0.0.1:{extra.server_port}"
    try:
        code = main(
            ["call", "list_sessions", "--endpoint", device_url, "--endpoint", other, "--no-saved"]
        )
        assert code == 1
        assert "connections online" in capsys.readouterr().err
    finally:
        extra.shutdown()
        extra.server_close()
        thread.join()


def test_device_calls_send_no_credential(
    device_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    for tool, arguments in (
        ("get_process_identity", '{"bundleId": "com.example.app"}'),
        ("read_app_events", '{"bundle_id":"com.example.fixture"}'),
        ("get_app_settings", '{"bundleId":"com.example.fixture"}'),
    ):
        DeviceHandler.authorization = []
        command = ["call", tool, "--endpoint", device_url, "--no-saved", "--json"]
        if arguments is not None:
            command += ["--arguments", arguments]
        code = main(command)
        assert code == 0, capsys.readouterr().err
        assert set(DeviceHandler.authorization) == {None}


def test_lan_address_is_used_directly(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def online(endpoint, timeout=1.0):
        return endpoint.with_kind("device").with_properties({"status": "online", "app_count": "0"})

    monkeypatch.setattr("idh.connections.probe_endpoint", online)
    code = main(
        ["call", "10.0.0.8:8088", "list_sessions", "--endpoint", "http://10.0.0.8:8088", "--no-saved"]
    )
    # 不可达是传输错误，不再被「只允许 127.0.0.1 转发」拦下
    assert code == 1
    assert "127.0.0.1" not in capsys.readouterr().err
