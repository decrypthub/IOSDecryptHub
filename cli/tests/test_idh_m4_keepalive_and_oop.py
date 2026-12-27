"""Unit tests for M4 IDH CLI persistent HTTP/1.1 Keep-Alive pool, IDHSession SDK,
Mode-0 oop_* wrappers, and strong-typed objc_call argument validation.
"""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import pytest

from idh.application import _guard_objc_call_args
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient, DeviceError, IDHSession, PROTOCOL
from idh.models import AppEndpoint


def _start_keepalive_mock_server():
    state = {"connections": set(), "requests": 0, "last_op": None, "last_args": None}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            pass

        def _send_json(self, obj: dict, code: int = 200):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            state["connections"].add(self.client_address)
            state["requests"] += 1
            if self.path == "/health":
                self._send_json({
                    "ok": True,
                    "service": "idhjd",
                    "productContract": dict(DEVICE_PRODUCT_CONTRACT),
                    "apps": [],
                })
                return
            self._send_json({"ok": False}, 404)

        def do_POST(self):
            state["connections"].add(self.client_address)
            state["requests"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            state["last_op"] = req["operation"]
            state["last_args"] = req["arguments"]
            self._send_json({
                "protocol": PROTOCOL,
                "requestId": req["requestId"],
                "ok": True,
                "data": {
                    "ok": True,
                    "echoOp": req["operation"],
                    "echoArgs": req["arguments"],
                    "agentContacted": False,
                },
            })

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    return server, port, state


def test_device_client_http_keepalive_reuses_single_tcp_socket():
    server, port, state = _start_keepalive_mock_server()
    try:
        with IDHSession(f"http://127.0.0.1:{port}", verify_contract=False) as sess:
            h = sess.health()
            assert h["ok"] is True
            for i in range(8):
                r = sess.oop_memory_read(pid=1234, addr=0x100000000 + i * 16, size=32)
                assert r["echoOp"] == "oop_memory_read"
                assert r["echoArgs"]["pid"] == 1234
                assert r["echoArgs"]["size"] == 32
            r_scan = sess.oop_scan_crypto(pid=1234, max_regions=64, max_hits=16)
            assert r_scan["echoOp"] == "oop_scan_crypto"
            r_samp = sess.oop_sample_threads(pid=1234, samples=5, interval_ms=2)
            assert r_samp["echoOp"] == "oop_sample_threads"
            r_hw = sess.oop_hw_watch(pid=1234, addr="0x100028a04", mode="x", width=4, max_hits=4, duration_ms=500)
            assert r_hw["echoOp"] == "oop_hw_watch"
            assert r_hw["echoArgs"]["addr"] == "0x100028a04"

            assert state["requests"] == 12
            # All 12 requests must travel over ONE reused Keep-Alive TCP connection!
            assert len(state["connections"]) == 1, f"Expected 1 TCP connection, got {len(state['connections'])}"
            assert sess.client.connection_reuse_count == 11
    finally:
        server.shutdown()
        server.server_close()


def test_objc_call_strong_typed_arg_validation():
    # Valid strong-typed args pass cleanly
    _guard_objc_call_args({
        "args": [
            {"type": "nsstring", "value": "hello"},
            {"type": "cstr", "value": "raw"},
            {"type": "nsdata_b64", "value": base64.b64encode(b"payload").decode("ascii")},
            {"type": "handle", "value": "h_1_deadbeef"},
            {"type": "ptr", "value": "0x100028a04"},
            {"type": "ptr", "value": 4096},
            {"type": "int", "value": -5},
            {"type": "uint", "value": 42},
            {"type": "bool", "value": True},
            {"type": "null"},
            {"type": "block", "value": "noop"},
            "plain_string_ok",
        ]
    })

    # Bare handle string rejected
    with pytest.raises(DeviceError) as ei:
        _guard_objc_call_args({"args": ["h_1_deadbeef"]})
    assert ei.value.code == "invalid_arguments"

    # Explicit opt-in allows bare handle string
    _guard_objc_call_args({"args": ["h_1_deadbeef"], "allow_bare_handle_string": True})

    # Unknown typed kind rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "bogus_kind", "value": "x"}]})

    # Invalid base64 in nsdata_b64 rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "nsdata_b64", "value": "!!!not_base64!!!"}]})

    # Invalid ptr rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "ptr", "value": "not_hex"}]})

    # Negative uint rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "uint", "value": -1}]})

    # Non-bool for bool rejected
    with pytest.raises(DeviceError):
        _guard_objc_call_args({"args": [{"type": "bool", "value": 1}]})
