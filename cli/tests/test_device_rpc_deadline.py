from __future__ import annotations
from idh import connections

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request

import pytest

from idh import device_api
from idh.device_api import DeviceClient, DeviceError
from idh.models import AppEndpoint
from domain_fixture import health, success


@pytest.fixture
def slow_device():
    state = {"rpc_delay": 1.6, "health_delay": 0.0}
    class Native(BaseHTTPRequestHandler):
        def send(self, value):
            payload = json.dumps(value).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            except OSError:
                pass

        def do_GET(self):
            assert self.path == "/health"
            time.sleep(state["health_delay"])
            self.send(health(online=False))

        def do_POST(self):
            assert self.path == "/api/device"
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            time.sleep(state["rpc_delay"])
            self.send(success(request, {"literal": "wait result"}))

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Native)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    endpoint = AppEndpoint.from_url(f"http://127.0.0.1:{server.server_port}").with_kind("device")
    try:
        yield endpoint, state
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_device_rpc_uses_real_scaled_18s_exchange_while_health_keeps_15s(slow_device, monkeypatch):
    endpoint, state = slow_device
    original = device_api._DIRECT_OPEN
    timeouts = []
    def scaled_open(request, *, timeout):
        timeouts.append((request.full_url, timeout))
        # Real TCP/header/body waits, scaled 10:1. 1.6s crosses the former
        # 15s-equivalent boundary and remains below the new 18s boundary.
        return original(request, timeout=timeout / 10)
    monkeypatch.setattr(device_api, "_DIRECT_OPEN", scaled_open)
    client = DeviceClient(endpoint)
    assert client.call("wait_events", {"timeout_ms": 12000}) == {"literal": "wait result"}
    assert timeouts[-1] == (endpoint.device_url, 18.0)
    assert timeouts[0] == (endpoint.base_url + "/health", 15.0)
    state["health_delay"] = 1.6
    with pytest.raises(DeviceError) as error:
        client.health()
    assert error.value.code == "device_timeout" and error.value.status == 504
    assert error.value.details["phase"] == "http"
    assert timeouts[-1][1] == 15.0


def test_rpc_timeout_is_not_misclassified_as_device_offline_and_does_not_retry(monkeypatch):
    endpoint = AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device")
    calls = []
    def timeout(request: Request, *, timeout):
        calls.append((request.full_url, timeout))
        raise TimeoutError("controlled deadline")
    monkeypatch.setattr(device_api, "_DIRECT_OPEN", timeout)
    client = DeviceClient(endpoint, verify_contract=False)
    with pytest.raises(DeviceError) as error:
        client.call("wait_events", {"timeout_ms": 12000})
    assert error.value.code == "device_timeout" and error.value.status == 504
    assert error.value.details == {"phase": "rpc", "timeoutSeconds": 18.0, "operationMayContinue": True}
    assert calls == [(endpoint.device_url, 18.0)]
