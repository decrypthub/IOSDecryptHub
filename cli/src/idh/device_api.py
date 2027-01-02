"""The versioned device capability transport. No MCP messages cross this boundary."""
from __future__ import annotations

import http.client
import json
import re
import select
import threading
import uuid
from collections.abc import Callable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from . import __version__
from .contract import DEVICE_PRODUCT_CONTRACT, device_contract_matches
from .models import AppEndpoint
from .usbmux import resolve_endpoint

PROTOCOL = "idh.device/1"
DEVICE_PATH = "/api/device"
MAX_REQUEST_BYTES = 65536
MAX_RESPONSE_BYTES = 4194304
DEVICE_RPC_TIMEOUT_SECONDS = 18.0
_OPERATION = re.compile(r"[A-Za-z][A-Za-z0-9_.]{0,127}\Z")
Requester = Callable[..., tuple[int, object]]


# HTTP projection for machine-readable failures. Application use cases do not
# select transport status codes; explicit transport receipts can still override.
_ERROR_HTTP_STATUS = {
    'app_settings_target_mismatch': 409,
    'artifact_device_required': 400,
    'export_budget_exceeded': 413,
    'export_cancelled': 499,
    'invalid_arguments': 400,
    'invalid_bundle_id': 400,
    'invalid_categories': 400,
    'invalid_diagnostic_board': 400,
    'invalid_export_budget': 400,
    'multiple_processes': 409,
    'mutation_confirmation_required': 403,
    'not_online': 404,
    'process_changed': 409,
    'process_generation_required': 409,
    'stale_generation': 409,
    'target_terminated': 410,
    'unknown_operation': 501,
    'unknown_process_surface': 404,
}


class DeviceError(Exception):
    """A transport or domain failure, with its original machine-readable identity."""

    def __init__(self, code: str, message: str = "", details: Any = None, *, status: int | None = None):
        super().__init__(message or code)
        self.code, self.message, self.details = code, message or code, details
        self.status = _ERROR_HTTP_STATUS.get(code, 502) if status is None else status


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_DIRECT_OPEN = build_opener(ProxyHandler({}), _NoRedirects()).open
_DEFAULT_DIRECT_OPEN = _DIRECT_OPEN


def _object_pairs(pairs):
    value = {}
    for key, child in pairs:
        if key in value:
            raise ValueError("duplicate JSON field")
        value[key] = child
    return value


def read_json_bytes(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"), object_pairs_hook=_object_pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non-finite JSON")))
    except (UnicodeError, ValueError) as error:
        raise DeviceError("invalid_device_json", str(error)) from error


def decode_result(value: Any, request_id: str) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("protocol") != PROTOCOL:
        raise DeviceError("device_protocol_mismatch", "Expected the current device API, not MCP")
    if value.get("requestId") != request_id or type(value.get("ok")) is not bool:
        raise DeviceError("invalid_device_response", "Device response identity or boolean is invalid")
    if value["ok"]:
        if set(value) != {"protocol", "requestId", "ok", "data"} or not isinstance(value["data"], dict):
            raise DeviceError("invalid_device_response", "Invalid device success envelope")
        return value["data"]
    if set(value) != {"protocol", "requestId", "ok", "error"}:
        raise DeviceError("invalid_device_response", "Invalid device error envelope")
    error = value["error"]
    if (not isinstance(error, dict) or set(error) - {"code", "message", "details"}
            or not isinstance(error.get("code"), str) or not error["code"]
            or not isinstance(error.get("message"), str) or not error["message"]
            or ("details" in error and not isinstance(error["details"], dict))):
        raise DeviceError("invalid_device_response", "Invalid device error identity")
    message = error["message"]
    details = error.get("details")
    if error["code"] == "invalid_arguments" and isinstance(details, dict):
        arg_path = details.get("path")
        if isinstance(arg_path, str) and arg_path and arg_path not in message:
            message = f"{message} ({arg_path})"
    raise DeviceError(error["code"], message, details, status={
        "revision_conflict": 409, "stale_generation": 409, "pid_reused": 409,
        "multiple_processes": 409, "ambiguous_process": 409, "process_generation_required": 409,
        "not_online": 404, "invalid_arguments": 400, "too_large": 413,
        "unknown_tool": 501, "unknown_operation": 501,
        "settings_storage_error": 500, "app_settings_storage_error": 500,
        "agent_timeout": 504, "target_terminated": 410,
    }.get(error["code"], 502))


_SLOW_OP_TIMEOUTS: dict[str, float] = {
    "find_xrefs": 40.0,
    "find_string_refs": 40.0,
    "find_selector_refs": 40.0,
    "find_function_refs": 40.0,
    "search_memory": 40.0,
    "start_dump": 40.0,
    "oop_scan_crypto": 40.0,
    "objc_call": 30.0,
    "native_call": 30.0,
}


def _dynamic_rpc_timeout(operation: str, arguments: dict[str, Any] | None, base_timeout: float) -> float:
    """Align client HTTP read timeout with idhjd per-operation forward budgets (IDH-05)."""
    args = arguments if isinstance(arguments, dict) else {}
    if operation in {"trace_function", "trace_control_arm", "trace_live_arm"}:
        max_ms = args.get("max_ms")
        budget = (float(max_ms) / 1000.0 + 15.0) if isinstance(max_ms, (int, float)) else 40.0
        return max(base_timeout, min(55.0, max(20.0, budget)))
    if operation == "oop_hw_watch":
        dur_ms = args.get("duration_ms")
        budget = (float(dur_ms) / 1000.0 + 10.0) if isinstance(dur_ms, (int, float)) else 20.0
        return max(base_timeout, min(40.0, budget))
    if operation in _SLOW_OP_TIMEOUTS:
        return max(base_timeout, _SLOW_OP_TIMEOUTS[operation])
    return base_timeout


class DeviceClient:
    """A bounded HTTP/1.1 Keep-Alive client; an optional requester permits deterministic host tests."""

    def __init__(self, endpoint: AppEndpoint, *, timeout: float = 15.0,
                 requester: Requester | None = None, verify_contract: bool = True,
                 rpc_timeout: float = DEVICE_RPC_TIMEOUT_SECONDS,
                 keep_alive: bool = True):
        self.endpoint = resolve_endpoint(endpoint)
        self.timeout = timeout
        self.rpc_timeout = rpc_timeout
        self._requester = requester
        self._verify_contract = verify_contract
        self._keep_alive = keep_alive
        self._sequence = 0
        self._client_id = uuid.uuid4().hex
        self._lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._conn: http.client.HTTPConnection | None = None
        self._conn_contract_verified = False
        self.connection_reuse_count = 0
        self.last_health: dict[str, Any] | None = None

    def _reset_conn(self) -> None:
        self._conn_contract_verified = False
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def close(self) -> None:
        with self._conn_lock:
            self._reset_conn()

    def __enter__(self) -> "DeviceClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _open_connection(self, timeout: float) -> tuple[http.client.HTTPConnection, bool]:
        parts = urlsplit(self.endpoint.base_url)
        scheme = (parts.scheme or "http").lower()
        host = parts.hostname or "127.0.0.1"
        port = parts.port or (443 if scheme == "https" else 80)
        if self._conn is not None and self._conn.sock is not None:
            stale = False
            try:
                sock = self._conn.sock
                if hasattr(sock, "pending") and sock.pending() > 0:
                    stale = True
                else:
                    readable, _, _ = select.select([sock], [], [], 0)
                    if readable:
                        stale = True
            except (OSError, ValueError):
                stale = True
            if stale:
                self._reset_conn()
            else:
                self._conn.timeout = timeout
                try:
                    self._conn.sock.settimeout(timeout)
                except OSError:
                    self._reset_conn()
                else:
                    return self._conn, True
        if self._conn is not None:
            self._reset_conn()
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        self._conn = conn
        self._conn_contract_verified = False
        return conn, False

    def _http_pool_request(self, path: str, *, body: bytes | None, timeout: float, is_rpc: bool,
                           idempotent: bool = False) -> tuple[int, object]:
        parts = urlsplit(self.endpoint.base_url)
        base_path = parts.path.rstrip("/")
        req_target = f"{base_path}{path}"
        method = "POST" if body is not None else "GET"
        headers = {
            "Accept": "application/json",
            "User-Agent": f"idh/{__version__}",
            "Connection": "keep-alive" if self._keep_alive else "close",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))

        with self._conn_lock:
            for attempt in range(2):
                conn, reused = self._open_connection(timeout)
                try:
                    conn.request(method, req_target, body=body, headers=headers)
                    resp = conn.getresponse()
                    payload = resp.read(MAX_RESPONSE_BYTES + 1)
                    status = int(resp.status)
                    resp_conn = (resp.getheader("Connection") or "").lower()
                    if reused:
                        self.connection_reuse_count += 1
                    if len(payload) > MAX_RESPONSE_BYTES:
                        # Discard socket because unread trailing response bytes would poison Keep-Alive.
                        self._reset_conn()
                        raise DeviceError("device_response_too_large", details={"limitBytes": MAX_RESPONSE_BYTES})
                    if not self._keep_alive or resp.will_close or "close" in resp_conn:
                        self._reset_conn()
                    return status, read_json_bytes(payload) if payload else None
                except (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError) as error:
                    self._reset_conn()
                    # Only retry a stale reused keep-alive socket for GET (body is None) or explicitly
                    # idempotent/read-only calls; never retry arbitrary mutating POST after sending bytes.
                    if reused and attempt == 0 and (body is None or idempotent):
                        continue
                    raise DeviceError("device_unavailable", str(error)) from error
                except TimeoutError as error:
                    self._reset_conn()
                    raise DeviceError("device_timeout", "Device request timed out; operation completion is unconfirmed", {
                        "phase": "rpc" if is_rpc else "http", "timeoutSeconds": timeout,
                        "operationMayContinue": is_rpc}, status=504) from error
                except (http.client.HTTPException, OSError) as error:
                    self._reset_conn()
                    raise DeviceError("device_unavailable", str(error)) from error
        raise DeviceError("device_unavailable", "Exhausted HTTP connection attempts")

    def _request_json(self, path: str, *, body: bytes | None = None,
                      timeout_override: float | None = None,
                      idempotent: bool = False) -> tuple[int, object]:
        if path not in {"/health", DEVICE_PATH}:
            raise DeviceError("invalid_device_path")
        if self._requester is not None:
            return self._requester(self.endpoint, path, body=body)
        is_rpc = path.partition("?")[0] == DEVICE_PATH
        timeout = timeout_override if timeout_override is not None else (self.rpc_timeout if is_rpc else self.timeout)
        # Honor test monkeypatches of _DIRECT_OPEN while using persistent Keep-Alive pooling in production.
        if _DIRECT_OPEN is _DEFAULT_DIRECT_OPEN:
            return self._http_pool_request(path, body=body, timeout=timeout, is_rpc=is_rpc, idempotent=idempotent)
        headers = {"Accept": "application/json", "User-Agent": f"idh/{__version__}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.endpoint.base_url + path, data=body, headers=headers,
                          method="POST" if body is not None else "GET")
        try:
            with _DIRECT_OPEN(request, timeout=timeout) as response:
                payload = response.read(MAX_RESPONSE_BYTES + 1)
                if len(payload) > MAX_RESPONSE_BYTES:
                    raise DeviceError("device_response_too_large", details={"limitBytes": MAX_RESPONSE_BYTES})
                return response.status, read_json_bytes(payload) if payload else None
        except HTTPError as error:
            payload = error.read(MAX_RESPONSE_BYTES + 1)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise DeviceError("device_response_too_large") from error
            return error.code, read_json_bytes(payload) if payload else None
        except TimeoutError as error:
            raise DeviceError("device_timeout", "Device request timed out; operation completion is unconfirmed", {
                "phase": "rpc" if is_rpc else "http", "timeoutSeconds": timeout,
                "operationMayContinue": is_rpc}, status=504) from error
        except (URLError, OSError) as error:
            if isinstance(error, URLError) and isinstance(error.reason, TimeoutError):
                raise DeviceError("device_timeout", "Device request timed out; operation completion is unconfirmed", {
                    "phase": "rpc" if is_rpc else "http", "timeoutSeconds": timeout,
                    "operationMayContinue": is_rpc}, status=504) from error
            raise DeviceError("device_unavailable", str(error)) from error

    def health(self) -> dict[str, Any]:
        status, value = self._request_json("/health")
        if status != 200 or not isinstance(value, dict) or value.get("service") != "idhjd":
            raise DeviceError("device_unavailable", details={"httpStatus": status})
        if value.get("ok") is not True or not device_contract_matches(value.get("productContract")):
            raise DeviceError("contract_mismatch", "Update the phone and CLI together", {
                "requiredContract": DEVICE_PRODUCT_CONTRACT, "observedContract": value.get("productContract")}, status=409)
        if not isinstance(value.get("apps"), list):
            raise DeviceError("invalid_device_health")
        self.last_health = value
        if self._conn is not None and self._conn.sock is not None:
            self._conn_contract_verified = True
        return value

    def call(self, operation: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        if not isinstance(operation, str) or not _OPERATION.fullmatch(operation):
            raise DeviceError("invalid_operation", status=400)
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise DeviceError("invalid_arguments", status=400)
        # Verify contract once per live Keep-Alive connection; always recheck on reconnect or mock requester.
        if self._verify_contract and (
            self._requester is not None
            or not self._keep_alive
            or self._conn is None
            or self._conn.sock is None
            or not self._conn_contract_verified
        ):
            self.health()
        with self._lock:
            self._sequence += 1
            request_id = f"idh-{self._client_id}-{self._sequence}"
        request = {"protocol": PROTOCOL, "requestId": request_id,
                   "operation": operation, "arguments": arguments}
        try:
            body = json.dumps(request, ensure_ascii=False, allow_nan=False,
                              separators=(",", ":")).encode("utf-8")
        except (ValueError, TypeError, UnicodeError) as error:
            raise DeviceError("invalid_arguments", str(error), status=400) from error
        if len(body) > MAX_REQUEST_BYTES:
            raise DeviceError("device_request_too_large", details={"limitBytes": MAX_REQUEST_BYTES,
                              "actualBytes": len(body)}, status=413)
        rpc_timeout = _dynamic_rpc_timeout(operation, arguments, self.rpc_timeout)
        status, value = self._request_json(
            DEVICE_PATH,
            body=body,
            timeout_override=rpc_timeout,
            idempotent=(operation == "capabilities.list"),
        )
        # The current error envelope is never converted from a previous MCP/JSON-RPC shape.
        if status != 200:
            if isinstance(value, dict) and value.get("protocol") == PROTOCOL:
                decode_result(value, request_id)
            raise DeviceError("device_transport_failed", details={"httpStatus": status}, status=502)
        try:
            return decode_result(value, request_id)
        except DeviceError as error:
            if error.code in {"unknown_operation", "unknown_tool"} and operation in {"find_instances", "objc_build_gpb"}:
                observed_cv = None
                if isinstance(self.last_health, dict):
                    pc = self.last_health.get("productContract")
                    if isinstance(pc, dict):
                        observed_cv = pc.get("contractVersion")
                if observed_cv == 3:
                    raise DeviceError(
                        error.code,
                        f"Operation '{operation}' requires IOSDecryptHub 2.0.5+ (contractVersion 4) on iPhone "
                        f"(observed contractVersion 3); upgrade the iOS package via https://ios.decrypthub.com/.",
                        details={
                            **(error.details if isinstance(error.details, dict) else {}),
                            "operation": operation,
                            "requiredContractVersion": 4,
                            "observedContractVersion": 3,
                        },
                        status=error.status,
                    ) from error
            raise


def validate_catalogue(value: dict[str, Any]) -> dict[str, Any]:
    operations, source = value.get("operations"), value.get("source")
    if not isinstance(operations, list) or not isinstance(source, dict):
        raise DeviceError("invalid_capability_catalogue")
    if (source.get("scope") not in {"device", "process"}
            or type(source.get("available")) is not bool or source["available"] is not True):
        raise DeviceError("invalid_capability_catalogue")
    names = set()
    for operation in operations:
        if (not isinstance(operation, dict) or not isinstance(operation.get("name"), str)
                or not _OPERATION.fullmatch(operation["name"]) or operation["name"] in names
                or not isinstance(operation.get("description"), str)
                or not isinstance(operation.get("inputSchema"), dict)
                or type(operation.get("readOnly")) is not bool
                or type(operation.get("requiresProcess")) is not bool):
            raise DeviceError("invalid_capability_catalogue")
        names.add(operation["name"])
    return value


class IDHSession:
    """High-throughput persistent HTTP Keep-Alive Python SDK session for IDH VMP scripting.

    Avoids per-call subprocess spawns and TCP reconnect churn during multi-vector oracle loops
    and exposes direct helpers for Mode-0 out-of-process Mach observation (`oop_*`).
    """

    def __init__(self, url: str | AppEndpoint, *, timeout: float = 15.0,
                 rpc_timeout: float = DEVICE_RPC_TIMEOUT_SECONDS,
                 verify_contract: bool = True, requester: Requester | None = None):
        ep = url if isinstance(url, AppEndpoint) else AppEndpoint.from_url(url).with_kind("device")
        self.client = DeviceClient(
            ep, timeout=timeout, rpc_timeout=rpc_timeout,
            verify_contract=verify_contract, requester=requester, keep_alive=True,
        )

    def __enter__(self) -> "IDHSession":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.client.close()

    def health(self) -> dict[str, Any]:
        return self.client.health()

    def list_processes(self) -> list[dict[str, Any]]:
        """Return currently registered online App processes from idhjd /health."""
        health = self.client.health()
        apps = health.get("apps") if isinstance(health, dict) else []
        if not isinstance(apps, list):
            return []
        result: list[dict[str, Any]] = []
        for item in apps:
            if not isinstance(item, dict):
                continue
            bundle_id = item.get("bundleId")
            gen = item.get("processGeneration")
            pid = item.get("pid")
            if isinstance(bundle_id, str) and isinstance(gen, str) and type(pid) is int and pid > 0:
                result.append({
                    "bundleId": bundle_id,
                    "pid": pid,
                    "processGeneration": gen,
                })
        return result

    def call(self, operation: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.client.call(operation, arguments)

    def oop_memory_read(self, pid: int, addr: int | str, size: int) -> dict[str, Any]:
        addr_hex = hex(addr) if isinstance(addr, int) else str(addr)
        return self.client.call("oop_memory_read", {"pid": int(pid), "addr": addr_hex, "size": int(size)})

    def oop_memory_read_batch(self, pid: int, ranges: list[tuple[int | str, int]]) -> dict[str, Any]:
        payload = [
            {"addr": (hex(a) if isinstance(a, int) else str(a)), "size": int(sz)}
            for a, sz in ranges
        ]
        return self.client.call("oop_memory_read_batch", {"pid": int(pid), "ranges": payload})

    def oop_scan_crypto(self, pid: int, *, max_regions: int = 256, max_hits: int = 32) -> dict[str, Any]:
        return self.client.call("oop_scan_crypto", {
            "pid": int(pid), "max_regions": int(max_regions), "max_hits": int(max_hits),
        })

    def oop_sample_threads(self, pid: int, *, samples: int = 10, interval_ms: int = 5) -> dict[str, Any]:
        return self.client.call("oop_sample_threads", {
            "pid": int(pid), "samples": int(samples), "interval_ms": int(interval_ms),
        })

    def oop_hw_watch(self, pid: int, addr: int | str, *, mode: str = "x", width: int = 4,
                     max_hits: int = 8, duration_ms: int = 2000,
                     stack_bytes: int = 0, capture_simd: bool = False) -> dict[str, Any]:
        addr_hex = hex(addr) if isinstance(addr, int) else str(addr)
        req: dict[str, Any] = {
            "pid": int(pid), "addr": addr_hex, "mode": mode,
            "width": int(width), "max_hits": int(max_hits), "duration_ms": int(duration_ms),
        }
        if stack_bytes > 0:
            req["stack_bytes"] = int(stack_bytes)
        if capture_simd:
            req["capture_simd"] = True
        return self.client.call("oop_hw_watch", req)

    def oop_list_images(self, pid: int, *, query: str | None = None, offset: int = 0, limit: int = 200) -> dict[str, Any]:
        args: dict[str, Any] = {"pid": int(pid), "limit": int(limit)}
        if query:
            args["query"] = str(query)
        if offset > 0:
            args["offset"] = int(offset)
        return self.client.call("oop_list_images", args)

    def oop_vm_regions(self, pid: int, *, min_size: int = 0, offset: int = 0, limit: int = 256) -> dict[str, Any]:
        args: dict[str, Any] = {"pid": int(pid), "limit": int(limit)}
        if min_size > 0:
            args["min_size"] = int(min_size)
        if offset > 0:
            args["offset"] = int(offset)
        return self.client.call("oop_vm_regions", args)
