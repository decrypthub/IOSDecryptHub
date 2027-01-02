"""Unit tests for zero-invasion offline injection diagnostics in CLI & MCP."""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from idh.application import ApplicationService
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient, DeviceError
from idh.device_mcp import DeviceMCPServer
from idh.doctor import _endpoint_hint
from idh.models import AppEndpoint


def _op(name: str, *, read_only: bool = True, process: bool = False) -> dict:
    return {
        "name": name,
        "description": name,
        "inputSchema": {"type": "object", "properties": {}},
        "readOnly": read_only,
        "requiresProcess": process,
        "origin": "process" if process else "device",
    }


class _OfflineDevice:
    """Fake idhjd returning 0 online agents and configurable diagnosis / installed apps."""

    def __init__(self, *, daemon_diagnosis: dict | None = None, installed_apps: list[dict] | None = None, scope: list[str] | None = None):
        self.daemon_diagnosis = daemon_diagnosis
        self.installed_apps = installed_apps if installed_apps is not None else []
        self.scope = scope if scope is not None else []
        self.calls: list[tuple[str, dict]] = []
        self.device_ops = [
            _op("get_process_identity"),
            _op("list_installed_apps"),
            _op("oop_list_images"),
        ]

    def request(self, endpoint, path, *, body=None):
        if path == "/health":
            return 200, {
                "ok": True,
                "service": "idhjd",
                "apps": [],
                "productContract": copy.deepcopy(DEVICE_PRODUCT_CONTRACT),
            }
        assert path == "/api/device" and body is not None
        req = json.loads(body)
        op, args = req["operation"], req["arguments"]
        self.calls.append((op, copy.deepcopy(args)))
        if op == "capabilities.list":
            return 200, {
                "protocol": "idh.device/1",
                "requestId": req["requestId"],
                "ok": True,
                "data": {
                    "operations": copy.deepcopy(self.device_ops),
                    "source": {"scope": "device", "available": True, "processAvailable": False},
                },
            }
        if op == "get_process_identity":
            details = {"ok": False, "error": "not_online"}
            if self.daemon_diagnosis is not None:
                details["diagnosis"] = copy.deepcopy(self.daemon_diagnosis)
            return 200, {
                "protocol": "idh.device/1",
                "requestId": req["requestId"],
                "ok": False,
                "error": {"code": "not_online", "message": "not_online", "details": details},
            }
        if op == "list_installed_apps":
            return 200, {
                "protocol": "idh.device/1",
                "requestId": req["requestId"],
                "ok": True,
                "data": {
                    "ok": True,
                    "apps": copy.deepcopy(self.installed_apps),
                    "scope": copy.deepcopy(self.scope),
                },
            }
        return 200, {
            "protocol": "idh.device/1",
            "requestId": req["requestId"],
            "ok": False,
            "error": {"code": "unknown_operation", "message": op},
        }


def _make_app(device: _OfflineDevice) -> ApplicationService:
    ep = AppEndpoint.from_url("http://127.0.0.1:18692").with_kind("device")
    return ApplicationService(DeviceClient(ep, requester=device.request))


def test_select_process_surfaces_daemon_jailbreak_injection_missing_diagnosis():
    diag = {
        "bundleId": "com.dangdang.iphone",
        "reason": "jailbreak_injection_missing",
        "osRunning": True,
        "osPids": [4321],
        "dyldInsertPresent": False,
        "systemhookEnvPresent": False,
        "likelyNotIdhBug": True,
        "hint": "App is running (PID 4321) and enabled in IDH scope, but process env has NO DYLD_INSERT_LIBRARIES (NOT an IDH bug).",
    }
    app = _make_app(_OfflineDevice(daemon_diagnosis=diag))
    with pytest.raises(DeviceError) as exc:
        app.select_process("com.dangdang.iphone")
    err = exc.value
    assert err.code == "not_online"
    assert "No matching registered process" in err.message
    assert "jailbreak_injection_missing" in err.message
    assert "NOT an IDH bug" in err.message
    assert err.details["diagnosis"]["osPids"] == [4321]
    assert err.details["diagnosis"]["likelyNotIdhBug"] is True


def test_select_process_falls_back_to_list_installed_apps_on_older_daemon():
    """On older idhjd (e.g. v2.2.0) without diagnosis field, CLI detects running+in-scope app."""
    dev = _OfflineDevice(
        daemon_diagnosis=None,
        installed_apps=[{"bundleId": "com.dangdang.iphone", "name": "当当", "running": True, "kind": "user"}],
        scope=["com.dangdang.iphone"],
    )
    app = _make_app(dev)
    with pytest.raises(DeviceError) as exc:
        app.select_process("com.dangdang.iphone")
    err = exc.value
    assert err.code == "not_online"
    assert "running_unregistered_in_scope" in err.message
    assert "NOT an IDH bug" in err.message
    assert err.details["diagnosis"]["reason"] == "running_unregistered_in_scope"
    assert err.details["diagnosis"]["osRunning"] is True
    assert err.details["diagnosis"]["scopeEnabled"] is True
    assert err.details["diagnosis"]["source"] == "cli_fallback"


def test_select_process_fallback_distinguishes_scope_disabled_and_not_running():
    dev_disabled = _OfflineDevice(
        installed_apps=[{"bundleId": "com.dangdang.iphone", "name": "当当", "running": True}],
        scope=[],
    )
    with pytest.raises(DeviceError) as exc1:
        _make_app(dev_disabled).select_process("com.dangdang.iphone")
    assert exc1.value.details["diagnosis"]["reason"] == "scope_disabled"

    dev_stopped = _OfflineDevice(
        installed_apps=[{"bundleId": "com.dangdang.iphone", "name": "当当", "running": False}],
        scope=["com.dangdang.iphone"],
    )
    with pytest.raises(DeviceError) as exc2:
        _make_app(dev_stopped).select_process("com.dangdang.iphone")
    assert exc2.value.details["diagnosis"]["reason"] == "app_not_running"


def test_wait_for_process_timeout_attaches_diagnosis_and_hint():
    diag = {
        "bundleId": "com.dangdang.iphone",
        "reason": "safe_mode_or_tweak_disabled",
        "osRunning": True,
        "osPids": [5555],
        "likelyNotIdhBug": True,
        "hint": "Choicy tweakInjectionDisabled=true (not an IDH bug).",
    }
    app = _make_app(_OfflineDevice(daemon_diagnosis=diag))
    res = app.wait_for_process("com.dangdang.iphone", timeout=0.1, interval=0.05)
    assert res["online"] is False
    assert res["error"] == "timeout"
    assert res["diagnosis"]["reason"] == "safe_mode_or_tweak_disabled"
    assert "Choicy" in res["hint"]


def test_quick_triage_reports_running_unregistered_scoped_apps():
    diag = {
        "bundleId": "com.dangdang.iphone",
        "reason": "jailbreak_injection_missing",
        "osRunning": True,
        "osPids": [4321],
        "dyldInsertPresent": False,
        "likelyNotIdhBug": True,
        "hint": "No DYLD_INSERT_LIBRARIES in PID 4321 (NOT an IDH bug).",
    }
    dev = _OfflineDevice(
        daemon_diagnosis=diag,
        installed_apps=[{"bundleId": "com.dangdang.iphone", "name": "当当", "running": True}],
        scope=["com.dangdang.iphone"],
    )
    triage = _make_app(dev).quick_triage()
    assert triage["ok"] is True
    assert triage["processCount"] == 0
    flagged = triage["runningUnregisteredScopedApps"]
    assert len(flagged) == 1
    assert flagged[0]["bundleId"] == "com.dangdang.iphone"
    assert flagged[0]["diagnosis"]["reason"] == "jailbreak_injection_missing"
    assert any("com.dangdang.iphone" in line and "NOT an IDH bug" in line for line in triage["recommendedNext"])


def test_mcp_not_online_enriches_hint_even_without_bundle_id():
    dev = _OfflineDevice()
    server = DeviceMCPServer(_make_app(dev))
    reply = server.handle({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "idh_call_operation", "arguments": {"operation": "get_stats", "arguments": {}}},
    })
    assert reply is not None
    res = reply["result"]
    assert res["isError"] is True
    err_obj = res["structuredContent"]["error"]
    assert err_obj["code"] == "not_online"
    assert "DYLD_INSERT_LIBRARIES=systemhook.dylib" in err_obj["details"]["hint"]
    assert "NOT an IDH bug" in err_obj["details"]["hint"]


def test_doctor_hint_and_instructions_mention_upstream_injection_suppression():
    ep = AppEndpoint.from_url("http://127.0.0.1:18692").with_kind("device").with_properties({"status": "online"})
    hint = _endpoint_hint(ep)
    assert hint is not None
    assert "Choicy" in hint and "not an IDH bug" in hint and "oop_*" in hint

    instructions_path = Path(__file__).resolve().parent.parent / "src" / "idh" / "prompts" / "instructions.md"
    raw = instructions_path.read_bytes()
    assert b"\r\n" not in raw, "instructions.md must keep pure LF endings"
    text = raw.decode("utf-8")
    assert "jailbreak_injection_missing" in text
    assert "NOT an IDH bug" in text
