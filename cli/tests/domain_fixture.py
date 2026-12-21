"""Current device-wire fixtures. Never used by product code."""
from __future__ import annotations

from idh.contract import DEVICE_PRODUCT_CONTRACT


class CallLog(list):
    request: dict


def health(bundle="com.example.fixture", generation="generation-a", pid=4242, *, online=True):
    return {"ok": True, "service": "idhjd", "productContract": DEVICE_PRODUCT_CONTRACT,
            "apps": [{"bundleId": bundle, "processGeneration": generation, "pid": pid}] if online else []}


def catalogue(device_names, process_names=(), *, bundle="com.example.fixture", generation="generation-a", pid=4242,
              process=False):
    values = []
    for name in [*device_names, *(process_names if process else [])]:
        read_only = not name.startswith(("set_", "clear_", "start_", "stop_", "hook_", "unhook", "relaunch_"))
        properties = {"process_generation": {"type": "string"}} if name == "set_webkit_probe" else {}
        values.append({"name": name, "description": name, "inputSchema": {"type": "object", "properties": properties},
                       "readOnly": read_only, "requiresProcess": name in process_names})
    source = {"scope": "device", "available": True, "processAvailable": False}
    if process:
        source = {"scope": "process", "available": True, "bundleId": bundle,
                  "processGeneration": generation, "pid": pid, "agentBuild": "2.0.0"}
    return {"operations": values, "source": source}


def success(request, data):
    return {"protocol": "idh.device/1", "requestId": request["requestId"], "ok": True, "data": data}


def failure(request, code, details=None):
    return {"protocol": "idh.device/1", "requestId": request["requestId"], "ok": False,
            "error": {"code": code, "message": code, **({"details": details} if details is not None else {})}}
