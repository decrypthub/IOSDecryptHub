from __future__ import annotations
from idh import connections
import copy
import pytest
from idh.contract import DEVICE_PRODUCT_CONTRACT, device_contract_matches
from idh.http_mcp import MCPHTTPClient, MCPTransportError, probe_endpoint
from idh.models import AppEndpoint

ENDPOINT=AppEndpoint.from_url("http://127.0.0.1:18001")

def test_exact_contract_types_and_current_product_release_only():
    assert device_contract_matches(copy.deepcopy(DEVICE_PRODUCT_CONTRACT))
    assert device_contract_matches({**DEVICE_PRODUCT_CONTRACT, "contractVersion": 3})
    for compatible_version in ["2.0.1", "2.1.0", "2.12.34"]:
        assert device_contract_matches({**DEVICE_PRODUCT_CONTRACT, "productVersion": compatible_version})
    for value in [None,{}, {**DEVICE_PRODUCT_CONTRACT,"extra":1}, {**DEVICE_PRODUCT_CONTRACT,"ipcProtocol":1},
                  {**DEVICE_PRODUCT_CONTRACT,"contractVersion":2}, {**DEVICE_PRODUCT_CONTRACT,"contractVersion":5},
                  {**DEVICE_PRODUCT_CONTRACT,"contractVersion":True},
                  {**DEVICE_PRODUCT_CONTRACT,"contractVersion":2.0}, {**DEVICE_PRODUCT_CONTRACT,"settingsSchemaVersion":True},
                  {**DEVICE_PRODUCT_CONTRACT,"productVersion":"1.28.52"},
                  {**DEVICE_PRODUCT_CONTRACT,"productVersion":"3.0.0"},
                  {**DEVICE_PRODUCT_CONTRACT,"productVersion":"2.0"},
                  {**DEVICE_PRODUCT_CONTRACT,"productVersion":"2.0.0-beta.1"},
                  {**DEVICE_PRODUCT_CONTRACT,"productVersion":2}]:
        assert not device_contract_matches(value)


def test_contract_v3_daemon_graceful_fallback_message_for_v4_ops():
    from idh.device_api import DeviceClient, DeviceError, PROTOCOL

    def fake_requester(_ep, path, body=None):
        if path == "/health":
            return 200, {
                "ok": True,
                "service": "idhjd",
                "version": "2.0.4",
                "productContract": {**DEVICE_PRODUCT_CONTRACT, "contractVersion": 3, "productVersion": "2.0.4"},
                "apps": [],
            }
        import json
        req = json.loads(body.decode("utf-8"))
        return 200, {
            "protocol": PROTOCOL,
            "requestId": req["requestId"],
            "ok": False,
            "error": {"code": "unknown_operation", "message": "unknown_operation"},
        }

    client = DeviceClient(ENDPOINT, requester=fake_requester)
    with pytest.raises(DeviceError) as exc_info:
        client.call("find_instances", {"class": "NSObject"})
    assert exc_info.value.code == "unknown_operation"
    assert "2.0.5+" in exc_info.value.message
    assert exc_info.value.details["requiredContractVersion"] == 4
    assert exc_info.value.details["observedContractVersion"] == 3

@pytest.mark.parametrize("contract",[None,{}, {**DEVICE_PRODUCT_CONTRACT,"productVersion":"1.28.52"}, {**DEVICE_PRODUCT_CONTRACT,"ipcProtocol":1}])
def test_old_or_mixed_device_is_rejected_without_stats_fallback(monkeypatch,contract):
    calls=[]
    def get(url,timeout):
        calls.append(url)
        return {"ok":True,"service":"idhjd","apps":[],"productContract":contract}
    monkeypatch.setattr("idh.http_mcp._get_json",get)
    found=probe_endpoint(ENDPOINT)
    assert found.kind=="device" and found.properties["status"]=="unreachable"
    assert found.properties["error"]=="contract_mismatch" and calls==[ENDPOINT.base_url+"/health"]

def test_matching_device_discovery_preserves_actual_bundle_identity(monkeypatch):
    monkeypatch.setattr("idh.http_mcp._get_json",lambda *_:{"ok":True,"service":"idhjd","productContract":DEVICE_PRODUCT_CONTRACT,"apps":[{"bundleId":"com.example.fixture"}]})
    found=probe_endpoint(ENDPOINT)
    assert found.kind=="device" and found.properties["status"]=="online" and found.observed_apps==("com.example.fixture",)

def test_jailbreak_endpoint_never_uses_phone_mcp_even_if_it_was_initialized():
    client = MCPHTTPClient(ENDPOINT.with_kind("device"))
    with pytest.raises(MCPTransportError, match="CLI"):
        client.ensure_initialized()
    client.initialized = True
    with pytest.raises(MCPTransportError, match="CLI"):
        client.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})


def test_unclassified_endpoint_cannot_accept_idhjd_mcp_even_with_current_contract():
    client = MCPHTTPClient(ENDPOINT)
    calls = []
    def send(request):
        calls.append(request)
        return {"result": {"serverInfo": {"name": "idhjd", "productContract": DEVICE_PRODUCT_CONTRACT}}}
    client.send = send
    with pytest.raises(MCPTransportError, match="not a phone MCP endpoint"):
        client.ensure_initialized()
    assert len(calls) == 1 and calls[0]["method"] == "initialize" and not client.initialized


def test_frozen_device_contract_and_wire_budgets_match_current_client():
    import json
    from pathlib import Path
    from idh import __version__
    from idh.device_api import PROTOCOL, DEVICE_PATH, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES
    contract_candidates = [
        Path(__file__).parents[2] / "contracts/idh-device-v1.json",
        Path(__file__).parents[1] / "contracts/idh-device-v1.json",
    ]
    contract_path = next(p for p in contract_candidates if p.is_file())
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    assert contract["contract"] == DEVICE_PRODUCT_CONTRACT and contract["cliVersion"] == __version__
    assert contract["protocol"] == PROTOCOL and contract["endpoint"] == "POST " + DEVICE_PATH
    assert contract["bounds"] == {"requestBytes": MAX_REQUEST_BYTES, "responseBytes": MAX_RESPONSE_BYTES}
