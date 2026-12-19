"""Bounded, read-only inventory for the desktop and command-line Agents."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from . import __version__
from .http_mcp import probe_endpoint
from .models import AppEndpoint
from .selfupdate import cached_update_status


def status(endpoints: list[AppEndpoint], *, timeout: float = 3.0) -> dict:
    with ThreadPoolExecutor(max_workers=max(1, min(8, len(endpoints)))) as pool:
        checked = list(pool.map(lambda endpoint: probe_endpoint(endpoint, timeout=timeout), endpoints))
    connections = []
    targets = []
    for endpoint in checked:
        online = endpoint.properties.get("status") == "online"
        error = None if online else endpoint.properties.get("error", "unreachable")
        conn_row: dict[str, object] = {
            "endpoint": endpoint.connection_id,
            "online": online,
            "kind": endpoint.kind,
            "version": endpoint.properties.get("idh_version"),
            "error": error,
        }
        if error == "contract_mismatch":
            def _parse_json_prop(key: str) -> dict | None:
                raw = endpoint.properties.get(key)
                if not isinstance(raw, str) or not raw:
                    return None
                try:
                    val = json.loads(raw)
                    return val if isinstance(val, dict) else None
                except json.JSONDecodeError:
                    return None
            conn_row["errorCode"] = "CONTRACT_MISMATCH"
            conn_row["requiredContract"] = _parse_json_prop("required_contract_json")
            conn_row["observedContract"] = _parse_json_prop("observed_contract_json")
            conn_row["hint"] = "Protocol mismatch: update IOSDecryptHub on iPhone and run `idh update` on desktop."
        connections.append(conn_row)
        if not online:
            continue
        if endpoint.kind == "device":
            targets.append({"id": endpoint.key, "name": "idhjd", "kind": "device",
                            "endpoint": endpoint.connection_id, "online": True,
                            "apps": list(endpoint.observed_apps), "device": endpoint.device_key})
            continue
        targets.append({"id": endpoint.key, "name": endpoint.app_name, "kind": endpoint.kind or "app",
                        "endpoint": endpoint.connection_id, "online": True,
                        "bundle": endpoint.bundle_id, "pid": endpoint.properties.get("pid"),
                        "device": endpoint.device_key})
    return {"schemaVersion": 1, "component": "idh", "version": __version__,
            "checkedAt": datetime.now(timezone.utc).isoformat(), "update": cached_update_status(),
            "connections": connections, "targets": targets}
