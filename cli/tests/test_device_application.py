from __future__ import annotations

import copy
import json

import pytest

from idh.application import ApplicationService, ProcessTarget
from idh.contract import DEVICE_PRODUCT_CONTRACT
from idh.device_api import DeviceClient, DeviceError, decode_result
from idh.models import AppEndpoint

BUNDLE = "com.example.fixture"
GENERATION = "generation-a"


def operation(name, *, read_only=True, process=False):
    return {"name": name, "description": name, "inputSchema": {"type": "object", "properties": {}},
            "readOnly": read_only, "requiresProcess": process, "origin": "process" if process else "device"}


class Device:
    def __init__(self):
        self.calls = []
        self.apps = [{"bundleId": BUNDLE, "processGeneration": GENERATION, "pid": 42}]
        self.contract = copy.deepcopy(DEVICE_PRODUCT_CONTRACT)
        self.device_ops = [operation("get_app_settings"), operation("set_app_settings", read_only=False),
                           operation("read_app_events"), operation("get_injection_scope"),
                           operation("get_session_settings"), operation("stop_app", read_only=False)]
        self.process_ops = [operation("get_stats", process=True), operation("hook_native", read_only=False, process=True)]
        self.process_ops[1]["inputSchema"]["properties"]["process_generation"] = {"type": "string"}
        self.pages = {None: {"ok": True, "events": [{"seq": 4}, {"seq": 3}], "hasOlder": True},
                      3: {"ok": True, "events": [{"seq": 2}, {"seq": 1}], "hasOlder": False}}

    def request(self, endpoint, path, *, body=None):
        if path == "/health":
            return 200, {"ok": True, "service": "idhjd", "apps": copy.deepcopy(self.apps),
                         "productContract": copy.deepcopy(self.contract)}
        assert path == "/api/device" and body is not None
        request = json.loads(body)
        assert set(request) == {"protocol", "requestId", "operation", "arguments"}
        assert request["protocol"] == "idh.device/1" and "jsonrpc" not in request
        name, args = request["operation"], request["arguments"]
        self.calls.append((name, copy.deepcopy(args)))
        if name == "capabilities.list":
            source = {"scope": "device", "available": True, "processAvailable": False}
            ops = copy.deepcopy(self.device_ops)
            if "bundleId" in args:
                assert args == {"bundleId": BUNDLE, "processGeneration": GENERATION}
                source = {"scope": "process", "available": True, **args, "pid": 42, "agentBuild": "2.0.0"}
                ops += copy.deepcopy(self.process_ops)
            data = {"operations": ops, "source": source}
        elif name == "read_app_events":
            data = copy.deepcopy(self.pages[args.get("before")])
        elif name in {"get_stats", "hook_native"}:
            assert args["bundleId"] == BUNDLE and args["processGeneration"] == GENERATION
            data = {"process": {"bundleId": BUNDLE, "pid": 42}, "literal": "原始\nresult"}
        else:
            data = {"ok": True, "settings": {"schemaVersion": 2}}
        return 200, {"protocol": "idh.device/1", "requestId": request["requestId"], "ok": True, "data": data}


def service(native=None):
    native = native or Device()
    endpoint = AppEndpoint.from_url("http://127.0.0.1:18001").with_kind("device")
    return ApplicationService(DeviceClient(endpoint, requester=native.request)), native


def test_device_boundary_is_not_mcp_and_keeps_literal_domain_result():
    app, native = service()
    value = app.invoke("get_stats", {"bundleId": BUNDLE, "processGeneration": GENERATION})
    assert value["literal"] == "原始\nresult"
    assert "content" not in value and "isError" not in value
    assert native.calls[-1] == ("get_stats", {"bundleId": BUNDLE, "processGeneration": GENERATION})


def test_actual_catalogues_aggregate_and_offline_has_only_device_operations():
    app, native = service()
    assert {x["name"] for x in app.discover()["operations"]} == {x["name"] for x in native.device_ops + native.process_ops}
    native.apps = []
    assert app.discover()["operations"] == native.device_ops


def test_no_guessing_multiple_processes_or_missing_generation():
    app, native = service()
    with pytest.raises(DeviceError, match="observed bundleId"):
        app.invoke("get_stats", {})
    native.apps += [{"bundleId": BUNDLE, "processGeneration": "generation-b", "pid": 43}]
    with pytest.raises(DeviceError) as error:
        app.select_process(BUNDLE)
    assert error.value.code == "multiple_processes"
    assert not any(name == "get_stats" for name, _ in native.calls)


def test_stale_generation_is_not_misreported_as_an_offline_app():
    app, native = service()
    with pytest.raises(DeviceError) as error:
        app.invoke("get_stats", {"bundleId": BUNDLE, "processGeneration": "old-generation"})
    assert error.value.code == "stale_generation" and error.value.status == 409
    assert error.value.details["processes"][0]["processGeneration"] == GENERATION
    assert not any(name == "get_stats" for name, _ in native.calls)


def test_mutation_confirmation_is_local_and_inner_generation_fence_is_not_bypassed():
    app, native = service()
    args = {"bundleId": BUNDLE, "processGeneration": GENERATION}
    with pytest.raises(DeviceError) as error:
        app.invoke("hook_native", args)
    assert error.value.code == "mutation_confirmation_required"
    result = app.invoke("hook_native", args, allow_mutation=True)
    assert result["literal"]
    assert native.calls[-1][1]["process_generation"] == GENERATION
    assert "allow_mutation" not in native.calls[-1][1]
    with pytest.raises(DeviceError):
        app.invoke("hook_native", {**args, "process_generation": "stale"}, allow_mutation=True)


@pytest.mark.parametrize("changed", [lambda x: x.update(ok=1), lambda x: x.update(requestId="wrong"),
                                     lambda x: x.update(jsonrpc="2.0"), lambda x: x.update(protocol="old")])
def test_strict_current_result_never_adapts_numeric_old_or_wrong_identity(changed):
    value = {"protocol": "idh.device/1", "requestId": "id", "ok": True, "data": {}}
    changed(value)
    with pytest.raises(DeviceError):
        decode_result(value, "id")


def test_error_identity_and_details_are_preserved():
    with pytest.raises(DeviceError) as failure:
        decode_result({"protocol": "idh.device/1", "requestId": "id", "ok": False,
                       "error": {"code": "stale_generation", "message": "exact message", "details": {"a": 1}}}, "id")
    assert failure.value.code == "stale_generation" and failure.value.message == "exact message"
    assert failure.value.details == {"a": 1} and failure.value.status == 409


def test_invalid_arguments_appends_details_path():
    with pytest.raises(DeviceError) as failure:
        decode_result({"protocol": "idh.device/1", "requestId": "id", "ok": False,
                       "error": {"code": "invalid_arguments", "message": "required argument is missing",
                                 "details": {"path": "$.net_seq"}}}, "id")
    assert failure.value.code == "invalid_arguments"
    assert failure.value.message == "required argument is missing ($.net_seq)"
    assert failure.value.details == {"path": "$.net_seq"} and failure.value.status == 400


def test_address_reuse_rechecks_current_contract_before_any_operation():
    app, native = service()
    app.invoke("get_app_settings", {"bundleId": BUNDLE})
    native.contract["productVersion"] = "1.29.3"
    count = len(native.calls)
    with pytest.raises(DeviceError) as error:
        app.invoke("set_app_settings", {}, allow_mutation=True)
    assert error.value.code == "contract_mismatch" and len(native.calls) == count


def test_request_utf8_budget_applies_before_transmission():
    app, native = service()
    with pytest.raises(DeviceError) as error:
        app.client.call("get_app_settings", {"value": "汉" * 24000})
    assert error.value.code == "device_request_too_large" and not native.calls


def test_archive_reader_has_fixed_boundary_order_budgets_and_no_partial_success():
    app, native = service()
    progress = []
    result = app.read_archive(BUNDLE, on_page=progress.append)
    assert [e["seq"] for e in result["events"]] == [4, 3, 2, 1]
    assert result["coverage"]["firstPageHighWaterSeq"] == 4
    assert result["coverage"]["atomicSnapshot"] is False
    assert [args.get("before") for name, args in native.calls if name == "read_app_events"] == [None, 3]
    assert len(progress) == 2
    with pytest.raises(DeviceError) as error:
        app.read_archive(BUNDLE, budget={"maxPages": 1})
    assert error.value.code == "export_budget_exceeded"
    native.pages[3]["events"] = [{"seq": 3}]
    with pytest.raises(DeviceError) as error:
        app.read_archive(BUNDLE)
    assert error.value.code == "invalid_archive_cursor"


def test_archive_cancel_after_first_page_stops_before_next_device_read():
    app, native = service()
    stop = []
    with pytest.raises(DeviceError) as error:
        app.read_archive(BUNDLE, on_page=lambda _: stop.append(True), cancelled=lambda: bool(stop))
    assert error.value.code == "export_cancelled"
    assert len([name for name, _ in native.calls if name == "read_app_events"]) == 1


def test_dense_archive_retries_smaller_pages_at_exact_same_cursor_without_skipping():
    from domain_fixture import failure
    app, native = service()
    original = native.request
    attempts = []
    def request(endpoint, path, *, body=None):
        if body is not None:
            value = json.loads(body)
            if value["operation"] == "read_app_events":
                args = value["arguments"]
                attempts.append((args.get("before"), args["limit"]))
                if args["limit"] > 100:
                    return 200, failure(value, "too_large", {"limitBytes": 4194304})
        return original(endpoint, path, body=body)
    app.client._requester = request
    result = app.read_archive(BUNDLE)
    assert [record["seq"] for record in result["events"]] == [4, 3, 2, 1]
    assert attempts == [(None, 200), (None, 100), (3, 200), (3, 100)]
    assert result["coverage"]["pages"] == 2 and result["coverage"]["scannedRecords"] == 4
