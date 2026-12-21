"""Regression tests for 2026-12-19 CLI fixes (P0-1, P0-3, P2-12, P2-13, P2-17)."""
from __future__ import annotations

import json
import pytest

from idh import cli, connections, http_mcp
from idh.application import ApplicationService
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient
from idh.models import AppEndpoint
from idh.status import status
import domain_fixture as fx


class _FakeRequester:
    def __init__(self, bundle: str = "owned.demo", generation: str = "gen-1", pid: int = 4242) -> None:
        self.bundle = bundle
        self.generation = generation
        self.pid = pid

    def __call__(self, endpoint: AppEndpoint, path: str, *, body: bytes | None = None):
        if path == "/health":
            return 200, fx.health(self.bundle, self.generation, self.pid)
        req = json.loads((body or b"{}").decode("utf-8"))
        op = req["operation"]
        args = req.get("arguments") or {}
        if op == "capabilities.list":
            proc = bool(args.get("bundleId"))
            data = fx.catalogue(
                ["list_installed_apps", "get_process_identity", "relaunch_app"],
                ["get_stats", "list_loaded_images", "hook_method"],
                bundle=self.bundle,
                generation=self.generation,
                pid=self.pid,
                process=proc,
            )
            return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": data}
        if op == "list_installed_apps":
            return 200, {"protocol": "idh.device/1", "requestId": req["requestId"], "ok": True, "data": {"ok": True, "apps": [], "scope": []}}
        return 404, {"ok": False}


def test_p0_1_contract_mismatch_surfaced_in_status_and_connect(monkeypatch, capsys) -> None:
    endpoint = AppEndpoint.from_url("http://192.0.2.10:8088")
    mismatched_health = {
        "ok": True,
        "service": "idhjd",
        "version": "1.0.0",
        "apps": [],
        "productContract": {"productVersion": "1.0.0", "contractVersion": 99, "deviceApiVersion": 1},
    }
    monkeypatch.setattr(http_mcp, "_get_json", lambda url, timeout=1.0: mismatched_health if url.endswith("/health") else None)

    report = status([endpoint], timeout=0.5)
    conn = report["connections"][0]
    assert conn["online"] is False
    assert conn["error"] == "contract_mismatch"
    assert conn["errorCode"] == "CONTRACT_MISMATCH"
    assert conn["requiredContract"]["contractVersion"] == DEVICE_PRODUCT_CONTRACT["contractVersion"]
    assert conn["observedContract"]["contractVersion"] == 99
    assert "hint" in conn

    rc = cli.main(["connect", "192.0.2.10:8088"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "CONTRACT_MISMATCH" in captured.err
    assert "cannot reach" not in captured.err


def test_p0_3_and_p2_17_discover_process_available_and_explicit_bundle() -> None:
    requester = _FakeRequester()
    app = ApplicationService(DeviceClient(AppEndpoint.from_url("http://127.0.0.1:8088"), requester=requester))

    full = app.discover()
    assert full["source"]["processAvailable"] is True
    assert full["source"]["scope"] == "device+process"
    assert any(op["name"] == "list_loaded_images" for op in full["operations"])

    scoped = app.discover(bundle_id="owned.demo")
    assert scoped["source"]["processAvailable"] is True
    assert len(scoped["processes"]) == 1
    assert scoped["processes"][0]["bundleId"] == "owned.demo"

    with pytest.raises(Exception) as exc:
        app.discover(bundle_id="com.not.running")
    assert getattr(exc.value, "code", "") == "not_online"


def test_p2_12_call_accepts_target_flag(monkeypatch, capsys) -> None:
    requester = _FakeRequester()
    endpoint = AppEndpoint.from_url("http://192.0.2.10:8088").with_kind("device").with_properties({"status": "online"})
    monkeypatch.setattr(connections, "manual_endpoints", lambda *a, **kw: [endpoint])
    monkeypatch.setattr(connections, "resolve_device", lambda eps, target, command="call": endpoint if target == endpoint.key else (_ for _ in ()).throw(AssertionError(f"bad target {target}")))
    monkeypatch.setattr(cli, "_device_client", lambda ep: DeviceClient(ep, requester=requester))

    rc = cli.main(["call", "--target", endpoint.key, "list_installed_apps", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True


def test_p2_13_wait_for_process_detects_new_generation() -> None:
    requester = _FakeRequester()
    app = ApplicationService(DeviceClient(AppEndpoint.from_url("http://127.0.0.1:8088"), requester=requester))
    old_gen = requester.generation
    requester.generation = "gen-new-2"
    waited = app.wait_for_process("owned.demo", previous_generations={old_gen}, timeout=1.0, interval=0.05)
    assert waited["online"] is True
    assert waited["process"]["processGeneration"] == "gen-new-2"


def test_cached_update_status_clamps_stale_older_version(monkeypatch) -> None:
    from idh import __version__, selfupdate

    monkeypatch.setattr(
        selfupdate,
        "load_settings",
        lambda: {"last_update_version": "0.8.0", "auto_update": True},
    )
    info = selfupdate.cached_update_status()
    assert info["current"] == __version__
    assert info["latest"] == __version__
    assert info["updateAvailable"] is False
