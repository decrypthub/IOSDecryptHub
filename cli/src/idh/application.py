"""Reusable IDH use cases for the command line and protocol adapters.

This module speaks domain operations only. MCP formatting belongs to device_mcp.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import struct
from typing import Any

from . import __version__
from .device_api import DeviceClient, DeviceError, validate_catalogue
from .archive_policy import ARCHIVE_BUDGET
from .archive_export import export_archive_file, publish_temp_file
from .selfupdate import current_vmp_core_version, mcp_update_notice
from .trace_analysis import (
    analyze_vmp_rows,
    diff_trace_rows,
    load_trace_file,
    normalize_trace_row,
    slice_trace_rows,
)

_BUNDLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,254}\Z")


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ProcessTarget:
    bundle_id: str
    generation: str
    pid: int

    def arguments(self) -> dict[str, Any]:
        return {"bundleId": self.bundle_id, "processGeneration": self.generation}


_HANDLE_STR_RE = re.compile(r"^h_\d+_[0-9a-fA-F]{6,}$")
_MAX_DUMP_MEMORY_BYTES = 512 * 1024 * 1024  # 512 MiB (streamed in 256 KiB chunks directly to disk)
_MH_MAGIC_64 = 0xFEEDFACF
_MH_DYLIB_IN_CACHE = 0x80000000
_SHARED_CACHE_FILEOFF_THRESHOLD = 0x1000000
_SHARED_CACHE_MAX_LINKEDIT_BYTES = 32 * 1024 * 1024
_OBJC_ALLOWED_TYPED_ARG_KINDS = frozenset({
    "string", "nsstring", "cstr",
    "data", "nsdata", "nsdata_b64",
    "handle", "object", "pointer", "ptr",
    "int", "i32", "i64", "uint", "u32", "u64",
    "float", "double", "bool",
    "null", "nil", "sel", "selector", "class",
    "block", "noop_block",
})


def _guard_objc_call_args(args: dict[str, Any]) -> None:
    """Strong-typed guard & validator for `objc_call.args`:
    1. Rejects accidental bare IDH handle_id strings (`h_<n>_<hex>`) unless `allow_bare_handle_string=True`.
    2. Validates typed arg objects unified with native `dh_objc_ext.m` (`string`/`nsstring`, `cstr`,
       `data`/`nsdata`/`nsdata_b64`, `handle`, `object`, `pointer`/`ptr`, `int`/`i32`/`i64`, `uint`/`u32`/`u64`,
       `float`/`double`, `bool`, `null`/`nil`, `sel`/`selector`, `class`, `block`/`noop_block`)
       before marshalling to the iOS runtime so bad types/base64/pointers never crash the target app.
    """
    allow_bare = args.get("allow_bare_handle_string") is True
    call_args = args.get("args")
    if not isinstance(call_args, list):
        return
    for idx, item in enumerate(call_args):
        if isinstance(item, str) and not allow_bare and _HANDLE_STR_RE.match(item):
            raise DeviceError(
                "invalid_arguments",
                f"objc_call args[{idx}] looks like a bare IDH handle_id ({item!r}); passing it as a plain string "
                "marshals it as NSString* and can crash the target app. Wrap it as "
                f'{{"type":"handle","value":{json.dumps(item)}}} '
                "(or set allow_bare_handle_string=true if you intentionally want a literal NSString).",
                {"path": f"$.args[{idx}]", "handleId": item},
            )
        if isinstance(item, dict) and "type" in item:
            kind = str(item.get("type") or "").lower()
            if kind not in _OBJC_ALLOWED_TYPED_ARG_KINDS:
                raise DeviceError(
                    "invalid_arguments",
                    f"objc_call args[{idx}] has unsupported typed arg kind {kind!r}; "
                    f"allowed: {sorted(_OBJC_ALLOWED_TYPED_ARG_KINDS)}",
                    {"path": f"$.args[{idx}].type", "kind": kind},
                )
            val = item.get("value")
            if kind == "handle":
                if not isinstance(val, str) or not val:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] handle requires non-empty string value",
                                      {"path": f"$.args[{idx}].value"})
            elif kind == "object":
                if isinstance(val, str):
                    if not val:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] object requires handle id or hex address",
                                          {"path": f"$.args[{idx}].value"})
                    if not val.startswith("h_"):
                        try:
                            int(val, 0)
                        except ValueError as exc:
                            raise DeviceError("invalid_arguments", f"objc_call args[{idx}] object must be h_... handle or hex/int address",
                                              {"path": f"$.args[{idx}].value"}) from exc
                elif type(val) is not int or val < 0:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] object must be h_... handle, hex string, or non-negative int",
                                      {"path": f"$.args[{idx}].value"})
            elif kind in {"string", "nsstring", "cstr", "sel", "selector", "class"}:
                if not isinstance(val, str):
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires string value",
                                      {"path": f"$.args[{idx}].value"})
            elif kind == "data":
                hex_v = item.get("hex")
                b64_v = item.get("base64")
                if hex_v is not None:
                    if not isinstance(hex_v, str):
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] data.hex must be a hex string",
                                          {"path": f"$.args[{idx}].hex"})
                    try:
                        bytes.fromhex(hex_v)
                    except ValueError as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] invalid hex for data: {exc}",
                                          {"path": f"$.args[{idx}].hex"}) from exc
                elif b64_v is not None:
                    if not isinstance(b64_v, str):
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] data.base64 must be a base64 string",
                                          {"path": f"$.args[{idx}].base64"})
                    try:
                        base64.b64decode(b64_v.encode("ascii"), validate=True)
                    except Exception as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] invalid base64 for data: {exc}",
                                          {"path": f"$.args[{idx}].base64"}) from exc
                elif not isinstance(val, str):
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] data requires hex, base64, or UTF-8 string value",
                                      {"path": f"$.args[{idx}]"})
            elif kind in {"nsdata_b64", "nsdata"}:
                hex_v = item.get("hex")
                b64_v = item.get("base64") if item.get("base64") is not None else val
                if hex_v is not None:
                    if not isinstance(hex_v, str):
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind}.hex must be a hex string",
                                          {"path": f"$.args[{idx}].hex"})
                    try:
                        bytes.fromhex(hex_v)
                    except ValueError as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] invalid hex for {kind}: {exc}",
                                          {"path": f"$.args[{idx}].hex"}) from exc
                else:
                    if not isinstance(b64_v, str):
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires base64 string value",
                                          {"path": f"$.args[{idx}].value"})
                    try:
                        base64.b64decode(b64_v.encode("ascii"), validate=True)
                    except Exception as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] invalid base64 for {kind}: {exc}",
                                          {"path": f"$.args[{idx}].value"}) from exc
            elif kind in {"pointer", "ptr"}:
                if isinstance(val, str):
                    try:
                        int(val, 0)
                    except ValueError as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} must be hex/int string or int",
                                          {"path": f"$.args[{idx}].value"}) from exc
                elif type(val) is not int or val < 0:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} must be non-negative int or hex string",
                                      {"path": f"$.args[{idx}].value"})
            elif kind in {"int", "i32", "i64", "uint", "u32", "u64"}:
                unsigned = kind in {"uint", "u32", "u64"}
                if type(val) is int:
                    if unsigned and val < 0:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires non-negative integer value",
                                          {"path": f"$.args[{idx}].value"})
                elif isinstance(val, str):
                    try:
                        parsed_int = int(val, 0)
                    except ValueError as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires integer value",
                                          {"path": f"$.args[{idx}].value"}) from exc
                    if unsigned and parsed_int < 0:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires non-negative integer value",
                                          {"path": f"$.args[{idx}].value"})
                else:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires integer value",
                                      {"path": f"$.args[{idx}].value"})
            elif kind in {"float", "double"}:
                if type(val) in (int, float):
                    parsed_f = float(val)
                elif isinstance(val, str):
                    try:
                        parsed_f = float(val)
                    except ValueError as exc:
                        raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires finite number value",
                                          {"path": f"$.args[{idx}].value"}) from exc
                else:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} requires finite number value",
                                      {"path": f"$.args[{idx}].value"})
                if parsed_f != parsed_f or parsed_f in (float("inf"), float("-inf")):
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] {kind} must be finite",
                                      {"path": f"$.args[{idx}].value"})
            elif kind == "bool":
                if type(val) is not bool:
                    raise DeviceError("invalid_arguments", f"objc_call args[{idx}] bool requires boolean value",
                                      {"path": f"$.args[{idx}].value"})


_STRICT_ADDR_OPS: dict[str, tuple[str, ...]] = {
    "read_memory": ("address",),
    "search_memory": ("address",),
    "get_memory_mapping": ("address",),
    "write_memory": ("address",),
    "patch_memory": ("address",),
    "disassemble": ("address",),
    "analyze_function": ("address",),
    "disassemble_function": ("address",),
    "find_xrefs": ("address",),
    "find_string_refs": ("address",),
    "find_function_refs": ("target",),
    "symbolicate": ("address",),
    "oop_memory_read": ("addr", "address"),
    "oop_hw_watch": ("addr", "address"),
    "hook_inline": ("addr", "rva", "vmaddr", "expected_vmaddr"),
    "trace_function": ("addr", "start_pc"),
    "trace_live_arm": ("start_pc",),
    "trace_control_arm": ("start_pc",),
    "prepare_control_trace": ("address",),
    "native_call": ("addr", "rva", "vmaddr"),
}
_SANDBOX_PATH_OPS = frozenset({"read_file", "list_files", "write_file", "delete_file"})


def _guard_operation_inputs(operation: str, args: dict[str, Any]) -> None:
    """Fail loudly with invalid_arguments before hitting the phone on malformed addresses or path traversal."""
    addr_fields = _STRICT_ADDR_OPS.get(operation)
    if addr_fields:
        for field in addr_fields:
            if field not in args or args[field] is None:
                continue
            val = args[field]
            if type(val) is int:
                if val < 0 or val > 0xFFFFFFFFFFFFFFFF:
                    raise DeviceError(
                        "invalid_arguments",
                        f"{operation} {field} must be a non-negative 64-bit integer or hex string (got {val!r})",
                        {"operation": operation, "field": field},
                    )
            elif isinstance(val, str):
                s = val.strip()
                if not s or "_" in s or s.startswith("+") or s.startswith("-"):
                    raise DeviceError(
                        "invalid_arguments",
                        f"{operation} {field} must be a 0x-prefixed hex string or non-negative integer",
                        {"operation": operation, "field": field},
                    )
                try:
                    parsed = int(s, 0)
                except ValueError as exc:
                    raise DeviceError(
                        "invalid_arguments",
                        f"{operation} {field} must be a valid hex string (e.g. '0x100004000') or integer (got {val!r})",
                        {"operation": operation, "field": field},
                    ) from exc
                if parsed < 0 or parsed > 0xFFFFFFFFFFFFFFFF:
                    raise DeviceError(
                        "invalid_arguments",
                        f"{operation} {field} must be within 0..0xffffffffffffffff (got {val!r})",
                        {"operation": operation, "field": field},
                    )
            else:
                raise DeviceError(
                    "invalid_arguments",
                    f"{operation} {field} must be a hex string or non-negative integer",
                    {"operation": operation, "field": field},
                )
    if operation in _SANDBOX_PATH_OPS and "path" in args and isinstance(args["path"], str):
        raw_path = args["path"]
        if ".." in raw_path or "\x00" in raw_path:
            raise DeviceError(
                "invalid_arguments",
                "Invalid path: path traversal ('..') or NUL byte is not allowed",
                {"operation": operation, "field": "path"},
            )


class ApplicationService:
    _CATALOGUE_TTL_SECONDS = 30.0

    def __init__(self, client: DeviceClient):
        self.client = client
        self._catalogue_cache: dict[tuple[str, str | None, str | None, int | None], tuple[float, dict[str, Any]]] = {}
        self._last_resolved_target: ProcessTarget | None = None

    def invalidate_catalogue_cache(self) -> None:
        self._catalogue_cache.clear()

    def _targets_and_health(self) -> tuple[list[ProcessTarget], dict[str, Any]]:
        health = self.client.health()
        result, seen = [], set()
        for item in health["apps"]:
            if (not isinstance(item, dict) or not isinstance(item.get("bundleId"), str)
                    or not _BUNDLE.fullmatch(item["bundleId"])
                    or not isinstance(item.get("processGeneration"), str) or not item["processGeneration"]
                    or type(item.get("pid")) is not int or item["pid"] <= 0):
                raise DeviceError("invalid_process_identity")
            key = item["bundleId"], item["processGeneration"]
            if key in seen:
                raise DeviceError("invalid_process_identity", "Duplicate process registration")
            seen.add(key)
            result.append(ProcessTarget(*key, item["pid"]))
        return result, health

    def targets(self) -> list[ProcessTarget]:
        result, _health = self._targets_and_health()
        return result

    def execute(self, operation: str, arguments: dict[str, Any] | None = None, *,
                allow_mutation: bool = False, resolve_unique_process: bool = False) -> dict[str, Any]:
        """Execute a device operation or a named, reusable host workflow."""
        if operation == "idh_process_snapshot":
            args = dict(arguments or {})
            if set(args) - {"bundleId", "processGeneration", "section", "board"}:
                raise DeviceError("invalid_arguments")
            target = self.select_process(args.get("bundleId"), args.get("processGeneration"))
            if not resolve_unique_process and (not args.get("bundleId") or not args.get("processGeneration")):
                raise DeviceError("process_generation_required")
            return self.process_snapshot(target.bundle_id, args.get("section", "process"),
                                         generation=target.generation, board=args.get("board", "all"))
        if operation == "idh_export_events":
            if allow_mutation is not True:
                raise DeviceError("mutation_confirmation_required", "Export writes a local file; explicit confirmation is required")
            args = dict(arguments or {})
            if set(args) - {"bundleId", "output", "categories", "force", "query", "afterSeq", "untilSeq", "seqField", "sinceTsMs", "untilTsMs"}:
                raise DeviceError("invalid_arguments")
            bundle = args.get("bundleId")
            if not isinstance(bundle, str):
                raise DeviceError("invalid_bundle_id")
            return export_archive_file(self, bundle, output=args.get("output"), categories=args.get("categories"),
                force=args.get("force", False), query=args.get("query", ""), after_seq=args.get("afterSeq", 0),
                until_seq=args.get("untilSeq"), since_ts_ms=args.get("sinceTsMs"), until_ts_ms=args.get("untilTsMs"),
                seq_field=args.get("seqField", "archive"))
        return self.invoke(operation, arguments, allow_mutation=allow_mutation,
                           resolve_unique_process=resolve_unique_process)

    def _diagnose_offline_process(self, bundle_id: str | None) -> dict[str, Any] | None:
        """Best-effort, zero-invasion read-only diagnosis when a target bundle is not registered.

        1) Queries daemon get_process_identity (on updated idhjd, carries kernel KERN_PROCARGS2,
           on-disk __RESTRICT, and Choicy/hiding-tweak checks without touching task_for_pid).
        2) Falls back to list_installed_apps on older daemons (e.g. v2.2.0) to detect when an app
           is BOTH in enabledBundles and running on iOS yet has no registered IDH Agent.
        """
        if not isinstance(bundle_id, str) or not bundle_id.strip():
            return None
        bid = bundle_id.strip()
        try:
            identity = self.client.call("get_process_identity", {"bundleId": bid})
        except DeviceError as error:
            if error.code == "not_online" and isinstance(error.details, dict):
                diag = error.details.get("diagnosis")
                if isinstance(diag, dict) and diag.get("reason"):
                    return diag
        except Exception:
            pass
        else:
            if isinstance(identity, dict) and identity.get("ok") is True:
                return {
                    "bundleId": bid,
                    "reason": "just_registered_retry",
                    "scopeEnabled": True,
                    "osRunning": True,
                    "pid": identity.get("pid"),
                    "processGeneration": identity.get("processGeneration"),
                    "likelyNotIdhBug": False,
                    "hint": (
                        f"App {bid} just registered as PID {identity.get('pid')} "
                        f"(generation {identity.get('processGeneration')}); retry the operation now."
                    ),
                    "source": "get_process_identity",
                }

        try:
            listing = self.client.call("list_installed_apps", {"bundle": bid})
        except Exception:
            return None
        if not isinstance(listing, dict):
            return None
        raw_scope = listing.get("scope")
        raw_apps = listing.get("apps")
        if not isinstance(raw_scope, list) or not isinstance(raw_apps, list):
            return None
        scope_set = {x for x in raw_scope if isinstance(x, str)}
        matched_app = next(
            (a for a in raw_apps if isinstance(a, dict) and a.get("bundleId") == bid),
            None,
        )
        in_scope = bid in scope_set
        os_running = bool(matched_app.get("running")) if matched_app else False
        if in_scope and os_running:
            return {
                "bundleId": bid,
                "reason": "running_unregistered_in_scope",
                "scopeEnabled": True,
                "installed": True,
                "osRunning": True,
                "likelyNotIdhBug": True,
                "hint": (
                    f"App {bid} is enabled in enabledBundles and running on iOS, but no IDH Agent registered. "
                    "This usually means upstream jailbreak injection (DYLD_INSERT_LIBRARIES=systemhook.dylib / ElleKit) "
                    "did not enter the process (e.g., jailbreak hiding / Choicy / Shadow / RootHide blacklist, "
                    "palera1n spawn hook skipping this app, binary __RESTRICT segment, or app launched before enabling scope "
                    "— NOT an IDH bug). Cold-relaunch via relaunch_app, check hiding/tweak-filter settings, or use Mode-0 "
                    "zero-injection tools (oop_list_images / oop_memory_read / oop_scan_crypto / oop_hw_watch) to preserve jailbreak hiding."
                ),
                "nextSteps": [
                    "Check whether jailbreak hiding / tweak-filter (Choicy, Shadow, RootHide blacklist) or palera1n spawn hook skipped DYLD_INSERT_LIBRARIES=systemhook.dylib for this app.",
                    "If scope was enabled while the app was already running, cold-relaunch via relaunch_app.",
                    "To inspect without breaking jailbreak hiding, use Mode-0 out-of-process tools (oop_list_images, oop_vm_regions, oop_memory_read, oop_scan_crypto, oop_sample_threads, oop_hw_watch).",
                ],
                "source": "cli_fallback",
            }
        if not in_scope:
            return {
                "bundleId": bid,
                "reason": "scope_disabled",
                "scopeEnabled": False,
                "installed": matched_app is not None,
                "osRunning": os_running,
                "likelyNotIdhBug": True,
                "hint": f"App {bid} is not in enabledBundles injection scope. Enable it via set_injection_scope (or Manager) and cold-relaunch.",
                "source": "cli_fallback",
            }
        return {
            "bundleId": bid,
            "reason": "app_not_running",
            "scopeEnabled": True,
            "installed": matched_app is not None,
            "osRunning": False,
            "likelyNotIdhBug": True,
            "hint": f"App {bid} is in enabledBundles but is not currently running on iOS. Launch it or call relaunch_app.",
            "source": "cli_fallback",
        }

    def _find_running_unregistered_scoped_apps(self, registered_bundles: set[str]) -> list[dict[str, Any]]:
        """Read-only scan for apps that are enabled in scope and running on iOS yet unregistered in IDH."""
        try:
            listing = self.client.call("list_installed_apps", {})
        except Exception:
            return []
        if not isinstance(listing, dict):
            return []
        raw_scope = listing.get("scope")
        raw_apps = listing.get("apps")
        if not isinstance(raw_scope, list) or not isinstance(raw_apps, list):
            return []
        scope_set = {x for x in raw_scope if isinstance(x, str)}
        flagged: list[dict[str, Any]] = []
        for item in raw_apps:
            if not isinstance(item, dict):
                continue
            bid = item.get("bundleId")
            if not isinstance(bid, str) or bid not in scope_set or bid in registered_bundles:
                continue
            if not item.get("running"):
                continue
            diag = self._diagnose_offline_process(bid)
            entry: dict[str, Any] = {
                "bundleId": bid,
                "name": item.get("name") or bid,
                "osRunning": True,
                "scopeEnabled": True,
            }
            if diag:
                entry["diagnosis"] = diag
            flagged.append(entry)
            if len(flagged) >= 3:
                break
        return flagged

    def select_process(self, bundle_id: str | None = None,
                       generation: str | None = None) -> ProcessTarget:
        items = self.targets()
        if bundle_id is not None:
            items = [item for item in items if item.bundle_id == bundle_id]
        if generation is not None:
            observed = items
            items = [item for item in observed if item.generation == generation]
            if not items and observed:
                raise DeviceError("stale_generation", "The selected process generation is no longer current", {
                    "processes": [{**p.arguments(), "pid": p.pid} for p in observed]})
        if not items:
            diag = self._diagnose_offline_process(bundle_id)
            if diag and isinstance(diag.get("hint"), str) and diag["hint"]:
                reason = diag.get("reason") or "not_online"
                raise DeviceError(
                    "not_online",
                    f"No matching registered process ({reason}): {diag['hint']}",
                    {"diagnosis": diag},
                )
            raise DeviceError("not_online", "No matching registered process")
        if len(items) != 1:
            raise DeviceError("multiple_processes", "Select one observed bundleId/processGeneration", {
                "processes": [{**p.arguments(), "pid": p.pid} for p in items]})
        return items[0]

    def catalogue(self, target: ProcessTarget | None = None, *, use_cache: bool = True) -> dict[str, Any]:
        ep = getattr(self.client, "endpoint", None)
        cache_key = (
            getattr(ep, "base_url", "") or "",
            target.bundle_id if target is not None else None,
            target.generation if target is not None else None,
            target.pid if target is not None else None,
        )
        now = time.monotonic()
        if use_cache:
            cached = self._catalogue_cache.get(cache_key)
            if cached is not None and (now - cached[0]) < self._CATALOGUE_TTL_SECONDS:
                return copy.deepcopy(cached[1])
        arguments = target.arguments() if target is not None else {}
        result = validate_catalogue(self.client.call("capabilities.list", arguments))
        if target is not None:
            source = result["source"]
            if (source.get("bundleId") != target.bundle_id or source.get("processGeneration") != target.generation
                    or source.get("pid") != target.pid):
                self._catalogue_cache.pop(cache_key, None)
                raise DeviceError("process_changed")
        self._catalogue_cache[cache_key] = (now, copy.deepcopy(result))
        return result

    def discover(self, *, bundle_id: str | None = None,
                 process_generation: str | None = None) -> dict[str, Any]:
        """Aggregate only actual catalogues; never invent process availability offline."""
        device = self.catalogue()
        operations = {item["name"]: copy.deepcopy(item) for item in device["operations"]}
        available, unavailable = [], []
        if bundle_id is not None or process_generation is not None:
            selected = [self.select_process(bundle_id, process_generation)]
        else:
            selected = self.targets()
        for target in selected:
            try:
                current = self.catalogue(target)
            except DeviceError as error:
                if error.code in {"not_online", "stale_generation", "process_changed", "pid_reused"}:
                    unavailable.append({**target.arguments(), "error": error.code})
                    continue
                raise
            available.append(current["source"])
            for item in current["operations"]:
                old = operations.get(item["name"])
                if old is not None and any(old.get(k) != item.get(k) for k in
                                           ("inputSchema", "readOnly", "requiresProcess")):
                    raise DeviceError("capability_catalogue_conflict", details={"operation": item["name"]})
                operations[item["name"]] = copy.deepcopy(item)
        source = dict(device["source"])
        source["processAvailable"] = bool(available)
        if available:
            source["scope"] = "device+process"
        return {"operations": list(operations.values()), "source": source,
                "processes": available, "unavailableProcesses": unavailable}

    def wait_for_process(self, bundle_id: str, *, previous_generations: set[str] | None = None,
                         timeout: float = 15.0, interval: float = 0.4) -> dict[str, Any]:
        """Poll registered processes until bundle_id is online (optionally with a new generation)."""
        deadline = time.monotonic() + max(0.1, timeout)
        started = time.monotonic()
        prior = set(previous_generations or ())
        last_error: str | None = None
        while True:
            try:
                matches = [t for t in self.targets() if t.bundle_id == bundle_id]
                fresh = [t for t in matches if not prior or t.generation not in prior]
                if fresh:
                    chosen = fresh[0]
                    return {
                        "online": True,
                        "elapsedSeconds": round(time.monotonic() - started, 2),
                        "process": {**chosen.arguments(), "pid": chosen.pid},
                    }
            except DeviceError as error:
                last_error = error.code
            if time.monotonic() >= deadline:
                diag = self._diagnose_offline_process(bundle_id)
                out: dict[str, Any] = {
                    "online": False,
                    "elapsedSeconds": round(time.monotonic() - started, 2),
                    "error": last_error or "timeout",
                }
                if diag:
                    out["diagnosis"] = diag
                    if isinstance(diag.get("hint"), str) and diag["hint"]:
                        out["hint"] = diag["hint"]
                return out
            time.sleep(max(0.05, interval))

    def invoke(self, operation: str, arguments: dict[str, Any] | None = None, *,
               allow_mutation: bool = False, resolve_unique_process: bool = False) -> dict[str, Any]:
        self._last_resolved_target = None
        if not isinstance(arguments, dict) and arguments is not None:
            raise DeviceError("invalid_arguments")
        args = dict(arguments or {})
        if operation == "capabilities.list":
            if set(args) - {"bundleId", "processGeneration"}:
                raise DeviceError("invalid_arguments")
            return validate_catalogue(self.client.call(operation, args))
        device = self.catalogue()
        entry = next((item for item in device["operations"] if item["name"] == operation), None)
        resolved_target: ProcessTarget | None = None
        if entry is None:
            bundle, generation = args.get("bundleId"), args.get("processGeneration")
            if not resolve_unique_process and (not isinstance(bundle, str) or not isinstance(generation, str)
                                               or not bundle or not generation):
                raise DeviceError("process_generation_required", "Pass an observed bundleId and processGeneration")
            target = self.select_process(bundle, generation)
            current = self.catalogue(target)
            entry = next((item for item in current["operations"] if item["name"] == operation), None)
            if entry is None:
                if operation in {"find_instances", "objc_build_gpb"}:
                    health = self.client.last_health or {}
                    pc = health.get("productContract") if isinstance(health, dict) else None
                    observed_cv = pc.get("contractVersion") if isinstance(pc, dict) else None
                    if observed_cv == 3:
                        raise DeviceError(
                            "unknown_operation",
                            f"Operation '{operation}' requires IOSDecryptHub 2.0.5+ (contractVersion 4) on iPhone "
                            "(observed contractVersion 3); upgrade the iOS package via https://ios.decrypthub.com/.",
                            details={
                                "operation": operation,
                                "requiredContractVersion": 4,
                                "observedContractVersion": 3,
                            },
                        )
                raise DeviceError("unknown_operation", details={"operation": operation})
            if entry.get("requiresProcess"):
                resolved_target = target
            args.update(target.arguments())
            # Mutating runtime operations carry an inner process_generation fence;
            # read-only operations like query_events use process_generation only as an optional filter.
            properties = entry["inputSchema"].get("properties", {})
            required_fields = entry["inputSchema"].get("required", [])
            if "process_generation" in required_fields or (entry["readOnly"] is False and "process_generation" in properties):
                inner = args.get("process_generation", target.generation)
                if inner != target.generation:
                    raise DeviceError("process_changed", "Inner and outer generation must match")
                args["process_generation"] = target.generation
        if entry["readOnly"] is False and allow_mutation is not True:
            raise DeviceError("mutation_confirmation_required", "Explicit confirmation is required", {
                "operation": operation})
        if allow_mutation is True:
            schema_props = entry.get("inputSchema", {}).get("properties", {})
            if isinstance(schema_props, dict) and "allow_mutation" in schema_props:
                args.setdefault("allow_mutation", True)
        if operation == "objc_call":
            _guard_objc_call_args(args)
        _guard_operation_inputs(operation, args)
        try:
            result = self.client.call(operation, args)
        except DeviceError as error:
            if error.code in {"stale_generation", "process_changed", "not_online", "pid_reused", "unknown_operation", "unknown_tool"}:
                self.invalidate_catalogue_cache()
            raise
        self._last_resolved_target = resolved_target
        return result

    def process_snapshot(self, bundle_id: str, section: str, *, generation: str | None = None,
                         board: str = "all", changes: dict[str, Any] | None = None) -> dict[str, Any]:
        """Generation-fenced process workflows shared by CLI and MCP callers."""
        if section not in {"process", "settings", "diagnostics", "webkit-probe"}:
            raise DeviceError("unknown_process_surface")
        if board not in {"all", "general", "crypto", "file", "sys", "dump"}:
            raise DeviceError("invalid_diagnostic_board")
        identity = self.invoke("get_process_identity", {"bundleId": bundle_id,
                               **({"processGeneration": generation} if generation is not None else {})})
        observed, pid = identity.get("processGeneration"), identity.get("pid")
        if (identity.get("ok") is not True or identity.get("bundleId") != bundle_id
                or not isinstance(observed, str) or not observed or type(pid) is not int or pid <= 0):
            raise DeviceError("invalid_process_identity")
        if generation is not None and observed != generation:
            raise DeviceError("process_changed")
        arguments = {"bundleId": bundle_id, "processGeneration": observed}
        if section == "process":
            payload = self.invoke("get_stats", arguments)
            process = payload.get("process")
            if not isinstance(process, dict) or process.get("bundleId") != bundle_id or process.get("pid") != pid:
                raise DeviceError("process_changed")
        elif section == "diagnostics":
            payload = self.invoke("get_diag", {**arguments, **({"board": board} if board != "all" else {})})
            if not isinstance(payload.get("diag"), str) or payload.get("board") != board:
                raise DeviceError("invalid_diagnostic_response")
        elif section == "webkit-probe":
            payload = self.invoke("get_webkit_probe", arguments) if changes is None else self.invoke(
                "set_webkit_probe", {**arguments, "process_generation": observed, **changes}, allow_mutation=True)
            if payload.get("taskScope") != "process" or payload.get("persisted") is not False:
                raise DeviceError("invalid_probe_response")
        elif section == "settings":
            payload = self.invoke("get_app_settings", {"bundleId": bundle_id})
            if payload.get("bundleId") != bundle_id:
                raise DeviceError("app_settings_target_mismatch")
            if not isinstance(payload.get("settings"), dict) or payload["settings"].get("schemaVersion") != 2:
                raise DeviceError("invalid_app_settings_snapshot")
        else:
            raise DeviceError("unknown_process_surface")
        after = self.invoke("get_process_identity", arguments)
        if (after.get("ok") is not True or after.get("processGeneration") != observed
                or after.get("pid") != pid or after.get("bundleId") != bundle_id):
            raise DeviceError("process_changed")
        return {"ok": True, "source": {"deviceId": self.client.endpoint.connection_id,
                "address": self.client.endpoint.base_url, "bundleId": bundle_id,
                "processGeneration": observed, "pid": pid, "agentBuild": identity.get("agentBuild")},
                "data": payload, "atomic": False, "processGenerationVerified": True, "readAt": _utc()}

    def read_archive(self, bundle_id: str, *, categories: list[int] | None = None,
                     on_page: Callable[[dict[str, Any]], None] | None = None,
                     cancelled: Callable[[], bool] | None = None,
                     budget: dict[str, int] | None = None,
                     collect: bool = True) -> dict[str, Any]:
        """Read exclusive-before pages with one fixed high-water boundary and hard budgets.

        Device storage is retention-limited and this is NOT an atomic database snapshot.
        Display filtering stays with the caller; this use case owns traversal and completeness.
        """
        if not isinstance(bundle_id, str) or not _BUNDLE.fullmatch(bundle_id):
            raise DeviceError("invalid_bundle_id")
        if categories is not None and (not isinstance(categories, list) or not categories
                or any(type(c) is not int or not 0 <= c <= 8 for c in categories)
                or len(set(categories)) != len(categories)):
            raise DeviceError("invalid_categories")
        limits = dict(ARCHIVE_BUDGET)
        if budget is not None:
            if (not isinstance(budget, dict) or set(budget) - set(limits)
                    or any(type(v) is not int or v <= 0 or v > limits[k] for k, v in budget.items())):
                raise DeviceError("invalid_export_budget")
            limits.update(budget)
        started, started_at = time.monotonic(), _utc()
        events, seen, before = [], set(), None
        pages = scanned = scanned_bytes = 0
        high_water = None
        while True:
            if cancelled is not None and cancelled():
                raise DeviceError("export_cancelled")
            if pages >= limits["maxPages"] or (time.monotonic() - started) * 1000 > limits["maxMs"]:
                raise DeviceError("export_budget_exceeded", "Archive read incomplete; no complete export was produced")
            args = {"bundle_id": bundle_id, "limit": 200}
            if before is not None:
                args["before"] = before
            if categories is not None:
                args["categories"] = categories
            # Dense records can exceed the per-response wire budget even while
            # the whole requested archive fits its unchanged total budget. A read
            # is safe to retry at the same cursor with a smaller page, never skip.
            while True:
                try:
                    reply = self.invoke("read_app_events", args)
                    break
                except DeviceError as error:
                    if error.code not in {"too_large", "device_response_too_large"} or args["limit"] <= 1:
                        raise
                    if cancelled is not None and cancelled():
                        raise DeviceError("export_cancelled") from error
                    if (time.monotonic() - started) * 1000 > limits["maxMs"]:
                        raise DeviceError("export_budget_exceeded") from error
                    args["limit"] //= 2
            if cancelled is not None and cancelled():
                raise DeviceError("export_cancelled")
            if (time.monotonic() - started) * 1000 > limits["maxMs"]:
                raise DeviceError("export_budget_exceeded")
            page, older = reply.get("events"), reply.get("hasOlder")
            if reply.get("ok") is False or not isinstance(page, list) or type(older) not in (bool, int) or older not in (0, 1):
                raise DeviceError("invalid_archive_page")
            ids = []
            for event in page:
                if (not isinstance(event, dict) or type(event.get("seq")) is not int
                        or not 0 < event["seq"] <= 9007199254740991
                        or (before is not None and event["seq"] >= before) or event["seq"] in seen):
                    raise DeviceError("invalid_archive_cursor", "Repeated or out-of-bound sequence")
                ids.append(event["seq"])
                seen.add(event["seq"])
            pages += 1
            scanned += len(page)
            scanned_bytes += len(json.dumps(page, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            if scanned > limits["maxRecords"] or scanned_bytes > limits["maxBytes"]:
                raise DeviceError("export_budget_exceeded")
            if pages == 1:
                high_water = max(ids) if ids else reply.get("latestSeq")
                if high_water is not None and (type(high_water) is not int or high_water < 0):
                    raise DeviceError("invalid_archive_page")
            if collect:
                events.extend(page)
            if on_page is not None:
                on_page({"type": "page", "events": page, "pages": pages, "scanned": scanned})
            if not older:
                break
            if not ids:
                raise DeviceError("invalid_archive_cursor", "Empty raw page cannot advance")
            before = min(ids)
        coverage = {"reachedOldestAvailable": True, "atomicSnapshot": False,
                    "firstPageHighWaterSeq": high_water, "scannedRecords": scanned,
                    "scannedBytes": scanned_bytes, "pages": pages,
                    "readStartedAt": started_at, "readFinishedAt": _utc()}
        return {"events": sorted(events, key=lambda e: e["seq"], reverse=True), "coverage": coverage}

    @staticmethod
    def _validate_output_path(output: str | Path) -> Path:
        if isinstance(output, str):
            if not output.strip():
                raise DeviceError("invalid_arguments", "output path must be a non-empty string")
        elif not isinstance(output, Path):
            raise DeviceError("invalid_arguments", "output path must be a path or string")
        return Path(output).expanduser().resolve()

    @staticmethod
    def _publish_temp_file(temporary: Path, destination: Path, *, force: bool) -> None:
        publish_temp_file(temporary, destination, force=force)

    def dump_memory_to_file(self, address: str | int, size: int, output: str | Path, *,
                            bundle_id: str | None = None, generation: str | None = None,
                            pid: int | None = None,
                            force: bool = False, chunk_size: int = 262144) -> dict[str, Any]:
        """Stream process memory in bounded chunks and write atomically to a local host file.

        Supports both injected mode (read_memory) and Mode-0 out-of-process mode when `pid >= 2`
        (oop_memory_read, no dylib injection required).
        """
        if isinstance(address, str):
            try:
                base_addr = int(address, 0)
            except ValueError as exc:
                raise DeviceError("invalid_arguments", f"Invalid address: {address}") from exc
        elif type(address) is int:
            base_addr = address
        else:
            raise DeviceError("invalid_arguments", "address must be a hex string or integer")
        if base_addr <= 0 or type(size) is not int or size <= 0 or size > _MAX_DUMP_MEMORY_BYTES:
            raise DeviceError("invalid_arguments", f"size must be between 1 and {_MAX_DUMP_MEMORY_BYTES} bytes")
        if type(chunk_size) is not int or chunk_size <= 0 or chunk_size > 262144:
            raise DeviceError("invalid_arguments", "chunk_size must be between 1 and 262144")
        if pid is not None and (type(pid) is not int or pid < 2):
            raise DeviceError("invalid_arguments", "pid must be an integer >= 2")

        destination = self._validate_output_path(output)
        if destination.exists() and not force:
            raise DeviceError("output_exists", f"Output exists: {destination} (pass force=True to replace)")
        use_oop = isinstance(pid, int) and pid >= 2
        target: ProcessTarget | None = None if use_oop else self.select_process(bundle_id, generation)
        use_base64 = True
        step = chunk_size
        remaining = size
        cursor = base_addr
        chunks = 0
        written = 0
        digest = hashlib.sha256()
        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent, prefix="." + destination.name + ".",
                                             suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                while remaining > 0:
                    want = min(remaining, step)
                    if use_oop:
                        reply = self.invoke("oop_memory_read", {"pid": pid, "addr": hex(cursor), "size": want})
                    else:
                        assert target is not None
                        req_args: dict[str, Any] = {
                            **target.arguments(),
                            "address": hex(cursor),
                            "size": want,
                        }
                        if use_base64:
                            req_args["encoding"] = "base64"
                            req_args["include_hexdump"] = False
                        try:
                            reply = self.invoke("read_memory", req_args)
                        except DeviceError as error:
                            # Smoothly fall back to 4KB hex reads on older agents that don't support encoding/256KB.
                            if use_base64 and error.code == "invalid_arguments":
                                use_base64 = False
                                step = min(step, 4096)
                                continue
                            raise
                    if "base64" in reply and isinstance(reply["base64"], str):
                        raw = base64.b64decode(reply["base64"])
                    elif "hex" in reply and isinstance(reply["hex"], str):
                        raw = bytes.fromhex(reply["hex"])
                    else:
                        raise DeviceError("invalid_memory_response", "memory read returned neither base64 nor hex")
                    if not raw:
                        break
                    handle.write(raw)
                    digest.update(raw)
                    written += len(raw)
                    cursor += len(raw)
                    remaining -= len(raw)
                    chunks += 1
                    if len(raw) < want and not reply.get("truncated") and not reply.get("short"):
                        break
                handle.flush()
                os.fsync(handle.fileno())
            self._publish_temp_file(temporary, destination, force=force)
            temporary = None
        except FileExistsError as error:
            raise DeviceError("output_exists", f"Output appeared during dump: {destination}") from error
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        result: dict[str, Any] = {
            "ok": True,
            "path": str(destination),
            "address": hex(base_addr),
            "requestedBytes": size,
            "bytes": written,
            "complete": written == size,
            "chunks": chunks,
            "sha256": digest.hexdigest(),
        }
        if use_oop:
            result["pid"] = pid
            result["mode"] = "oop_mach"
        else:
            assert target is not None
            result["bundleId"] = target.bundle_id
            result["processGeneration"] = target.generation
        return result

    def pull_sandbox_file(self, remote_path: str, output: str | Path, *,
                          bundle_id: str | None = None, generation: str | None = None,
                          force: bool = False, chunk_size: int = 262144) -> dict[str, Any]:
        """Download a sandbox file (e.g. from objc_export_data or spill_to_file) atomically to host."""
        if not isinstance(remote_path, str) or not remote_path.strip():
            raise DeviceError("invalid_arguments", "remote_path is required")
        if ".." in remote_path or "\x00" in remote_path:
            raise DeviceError(
                "invalid_arguments",
                "Invalid remote_path: path traversal ('..') or NUL byte is not allowed",
                {"operation": "idh_pull_file", "field": "remote_path"},
            )
        if type(chunk_size) is not int or chunk_size <= 0 or chunk_size > 1048576:
            raise DeviceError("invalid_arguments", "chunk_size must be between 1 and 1048576")
        destination = self._validate_output_path(output)
        if destination.exists() and not force:
            raise DeviceError("output_exists", f"Output exists: {destination} (pass force=True to replace)")
        target = self.select_process(bundle_id, generation)
        offset = 0
        chunks = 0
        written = 0
        digest = hashlib.sha256()
        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="wb", dir=destination.parent, prefix="." + destination.name + ".",
                                             suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                while True:
                    reply = self.invoke("read_file", {
                        **target.arguments(),
                        "path": remote_path,
                        "offset": offset,
                        "limit": chunk_size,
                        "encoding": "base64",
                    })
                    b64 = reply.get("base64")
                    if not isinstance(b64, str):
                        raise DeviceError(
                            "unsupported_remote_read_file",
                            "Remote read_file did not return base64; upgrade IOSDecryptHub to 2.0.5+ on the device",
                        )
                    raw = base64.b64decode(b64)
                    if raw:
                        handle.write(raw)
                        digest.update(raw)
                        written += len(raw)
                        offset += len(raw)
                    chunks += 1
                    if not reply.get("truncated"):
                        break
                    if not raw:
                        raise DeviceError("invalid_file_cursor", "read_file reported truncated=true with 0 bytes")
                handle.flush()
                os.fsync(handle.fileno())
            self._publish_temp_file(temporary, destination, force=force)
            temporary = None
        except FileExistsError as error:
            raise DeviceError("output_exists", f"Output appeared during pull: {destination}") from error
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        return {
            "ok": True,
            "path": str(destination),
            "remotePath": remote_path,
            "bytes": written,
            "chunks": chunks,
            "sha256": digest.hexdigest(),
            "bundleId": target.bundle_id,
            "processGeneration": target.generation,
        }

    def pull_image(self, output: str | Path, *, image: str | None = None,
                   bundle_id: str | None = None, generation: str | None = None,
                   pid: int | None = None,
                   force: bool = False, chunk_size: int = 262144,
                   offset: int = 0, size: int | None = None,
                   full_macho: bool = False) -> dict[str, Any]:
        """Stream a loaded Mach-O image's __TEXT region or full LC_SEGMENT_64 reconstruction to host.

        Supports both injected mode (`list_loaded_images` + `read_memory`) and Mode-0 out-of-process
        mode when `pid >= 2` (`oop_list_images` + `oop_memory_read`). Automatically repacks dyld
        shared-cache system libraries (`MH_DYLIB_IN_CACHE` / huge `__TEXT` fileoff) into compact
        local thin Mach-O 64 files.
        """
        if type(offset) is not int or offset < 0:
            raise DeviceError("invalid_arguments", "offset must be a non-negative integer")
        if type(chunk_size) is not int or not 1 <= chunk_size <= 262144:
            raise DeviceError("invalid_arguments", "chunk_size must be an integer in 1..262144")
        if pid is not None and (type(pid) is not int or pid < 2):
            raise DeviceError("invalid_arguments", "pid must be an integer >= 2")

        use_oop = isinstance(pid, int) and pid >= 2
        target: ProcessTarget | None = None
        if use_oop:
            oop_req: dict[str, Any] = {"pid": pid, "limit": 200}
            if image and image.strip() and image.strip().lower() != "main":
                oop_req["query"] = image.strip()
            listing = self.invoke("oop_list_images", oop_req)
            raw_images = listing.get("images")
            images: list[dict[str, Any]] = []
            if isinstance(raw_images, list):
                for item in raw_images:
                    if not isinstance(item, dict):
                        continue
                    load_addr = item.get("load_address") or item.get("loadAddress")
                    text_sz = item.get("text_size") if item.get("text_size") is not None else item.get("textSize")
                    images.append({
                        **item,
                        "load_address": load_addr,
                        "text_start": item.get("text_start") or load_addr,
                        "text_size": text_sz,
                    })
        else:
            target = self.select_process(bundle_id, generation)
            req: dict[str, Any] = {**target.arguments(), "scope": "all", "limit": 200}
            if image and image.strip() and image.strip().lower() != "main":
                req["query"] = image.strip()
            listing = self.invoke("list_loaded_images", req)
            raw_images = listing.get("images")
            images = [item for item in raw_images if isinstance(item, dict)] if isinstance(raw_images, list) else []

        if not images:
            raise DeviceError("image_not_found", f"No loaded image matched {image or 'main'}")
        chosen = None
        if not image or not image.strip() or image.strip().lower() == "main":
            chosen = next((item for item in images if item.get("main") is True), None)
            if chosen is None and use_oop:
                chosen = next((item for item in images if item.get("index") == 0), images[0])
        else:
            needle = image.strip().lower()
            chosen = next((item for item in images if str(item.get("name", "")).lower() == needle), None)
            if chosen is None and len(images) == 1:
                chosen = images[0]
            elif chosen is None:
                matches = [item for item in images if needle in str(item.get("path", "")).lower()]
                if len(matches) == 1:
                    chosen = matches[0]
                elif len(matches) > 1:
                    names = ", ".join(str(m.get("name", "?")) for m in matches[:8])
                    raise DeviceError("ambiguous_image", f"Multiple images matched '{image}': {names}")
        if not isinstance(chosen, dict):
            raise DeviceError("image_not_found", f"Image '{image or 'main'}' not found")
        if full_macho:
            return self._pull_full_macho(target, chosen, output, force=force, chunk_size=chunk_size, pid=pid)
        start_addr = chosen.get("text_start") or chosen.get("load_address")
        if not isinstance(start_addr, str) or not start_addr:
            raise DeviceError("invalid_image_bounds", "Selected image has no readable start address")
        try:
            start_int = int(start_addr, 0)
        except ValueError as exc:
            raise DeviceError("invalid_image_bounds", f"Invalid image start address: {start_addr}") from exc
        raw_text_size = chosen.get("text_size")
        if size is None and (type(raw_text_size) is not int or raw_text_size <= 0):
            # Older Mode-0 daemons without textSize in oop_list_images: inspect Mach-O __TEXT header directly.
            try:
                hdr_probe, _ = self._read_memory_bytes(target, start_int, 4096, pid=pid)
                if len(hdr_probe) >= 32:
                    m_magic, _, _, _, m_ncmds, m_szcmds, _, _ = struct.unpack("<IIIIIIII", hdr_probe[:32])
                    if m_magic == _MH_MAGIC_64:
                        hpos = 32
                        hlim = min(len(hdr_probe), 32 + m_szcmds)
                        for _ in range(m_ncmds):
                            if hpos + 8 > hlim:
                                break
                            hcmd, hsz = struct.unpack("<II", hdr_probe[hpos:hpos + 8])
                            if hsz < 8 or hpos + hsz > hlim:
                                break
                            if hcmd == 0x19 and hsz >= 72:
                                sname = hdr_probe[hpos + 8:hpos + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
                                if sname == "__TEXT":
                                    _, vmsz, _, fsz = struct.unpack("<QQQQ", hdr_probe[hpos + 24:hpos + 56])
                                    raw_text_size = int(vmsz or fsz)
                                    break
                            hpos += hsz
            except DeviceError:
                pass
        if size is not None:
            total_bytes = size
        elif type(raw_text_size) is int and raw_text_size > 0:
            if offset >= raw_text_size:
                raise DeviceError("invalid_arguments", f"offset {offset} exceeds image text_size {raw_text_size}")
            total_bytes = raw_text_size - offset
        else:
            raise DeviceError("invalid_image_bounds", "Selected image has no readable text_size; pass --size explicitly")
        if type(total_bytes) is not int or total_bytes <= 0:
            raise DeviceError("invalid_image_bounds", "Selected image has no readable text_size; pass --size explicitly")
        dumped = self.dump_memory_to_file(
            hex(start_int + offset),
            total_bytes,
            output,
            bundle_id=(target.bundle_id if target is not None else None),
            generation=(target.generation if target is not None else None),
            pid=pid,
            force=force,
            chunk_size=chunk_size,
        )
        return {
            **dumped,
            "image": chosen.get("name"),
            "imagePath": chosen.get("path"),
            "uuid": chosen.get("uuid"),
            "loadAddress": chosen.get("load_address"),
            "slide": chosen.get("slide"),
            "textStart": chosen.get("text_start"),
            "textEnd": chosen.get("text_end"),
            "offset": offset,
            "encrypted": chosen.get("encrypted"),
            "fullMacho": False,
        }

    @staticmethod
    def _repack_macho_header(
        hdr_bytes: bytes,
        ncmds: int,
        sizeofcmds: int,
        flags: int,
        seg_plans: list[dict[str, Any]],
    ) -> bytearray:
        """Rewrite Mach-O 64 header/load commands for compact repacked shared-cache segments."""
        hdr_len = min(len(hdr_bytes), 32 + sizeofcmds)
        patched = bytearray(hdr_bytes[:hdr_len])
        # Clear MH_DYLIB_IN_CACHE so offline loaders treat the repacked thin Mach-O normally.
        struct.pack_into("<I", patched, 24, flags & ~_MH_DYLIB_IN_CACHE)

        plan_by_pos: dict[int, dict[str, Any]] = {p["cmd_pos"]: p for p in seg_plans}
        mapped_spans: list[tuple[int, int, int]] = [
            (p["fileoff"], p["fileoff"] + p["actual_bytes"], p["new_fileoff"])
            for p in seg_plans
            if p.get("actual_bytes", 0) > 0
        ]

        def _remap_off(old_off: int, length: int = 0) -> int | None:
            if old_off == 0 and length == 0:
                return 0
            for old_lo, old_hi, new_lo in mapped_spans:
                if old_lo <= old_off < old_hi and (length <= 0 or old_off + length <= old_hi):
                    return new_lo + (old_off - old_lo)
            return None

        pos = 32
        for _ in range(ncmds):
            if pos + 8 > hdr_len:
                break
            cmd, cmdsize = struct.unpack_from("<II", patched, pos)
            if cmdsize < 8 or pos + cmdsize > hdr_len:
                break
            if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
                plan = plan_by_pos.get(pos)
                if plan is not None:
                    actual_bytes = int(plan.get("actual_bytes", 0))
                    new_foff = int(plan.get("new_fileoff", 0)) if actual_bytes > 0 else 0
                    old_foff = int(plan["fileoff"])
                    old_fsize = int(plan["filesize"])
                    raw_vm = int(plan["raw_vmaddr"])
                    vmsize = int(plan["vmsize"])
                    struct.pack_into("<QQ", patched, pos + 40, new_foff, actual_bytes)
                    nsects = struct.unpack_from("<I", patched, pos + 64)[0]
                    spos = pos + 72
                    for _si in range(nsects):
                        if spos + 80 > pos + cmdsize:
                            break
                        s_addr, s_size, s_off = struct.unpack_from("<QQI", patched, spos + 32)
                        if s_off != 0:
                            if actual_bytes <= 0:
                                new_s_off = 0
                            elif old_foff <= s_off < old_foff + old_fsize:
                                rel = s_off - old_foff
                                new_s_off = (new_foff + rel) if rel < actual_bytes else 0
                            elif raw_vm <= s_addr < raw_vm + vmsize:
                                rel = s_addr - raw_vm
                                new_s_off = (new_foff + rel) if rel < actual_bytes else 0
                            else:
                                new_s_off = 0
                            if new_s_off > 0xFFFFFFFF:
                                new_s_off = 0
                            struct.pack_into("<I", patched, spos + 48, new_s_off)
                        spos += 80
            elif cmd in (0x21, 0x2C) and cmdsize >= 20:  # LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
                struct.pack_into("<I", patched, pos + 16, 0)
            elif cmd == 0x2 and cmdsize >= 24:  # LC_SYMTAB
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", patched, pos + 8)
                new_sym = _remap_off(symoff, nsyms * 16) if nsyms else 0
                new_str = _remap_off(stroff, strsize) if strsize else 0
                if new_sym is None or new_str is None:
                    struct.pack_into("<IIII", patched, pos + 8, 0, 0, 0, 0)
                else:
                    struct.pack_into("<IIII", patched, pos + 8, new_sym, nsyms, new_str, strsize)
            elif cmd == 0xB and cmdsize >= 80:  # LC_DYSYMTAB
                pair_specs = ((32, 16), (40, 52), (48, 4), (56, 4), (64, 8), (72, 8))
                for rel_p, elem_sz in pair_specs:
                    t_off, t_cnt = struct.unpack_from("<II", patched, pos + rel_p)
                    mapped = _remap_off(t_off, t_cnt * elem_sz) if t_cnt else 0
                    if mapped is None:
                        struct.pack_into("<II", patched, pos + rel_p, 0, 0)
                    else:
                        struct.pack_into("<II", patched, pos + rel_p, mapped, t_cnt)
            elif cmd in (0x22, 0x80000022) and cmdsize >= 48:  # LC_DYLD_INFO / LC_DYLD_INFO_ONLY
                vals = list(struct.unpack_from("<10I", patched, pos + 8))
                for idx_p in range(0, 10, 2):
                    d_off, d_sz = vals[idx_p], vals[idx_p + 1]
                    mapped = _remap_off(d_off, d_sz) if d_sz else 0
                    if mapped is None:
                        vals[idx_p], vals[idx_p + 1] = 0, 0
                    else:
                        vals[idx_p] = mapped
                struct.pack_into("<10I", patched, pos + 8, *vals)
            elif cmd in (0x1D, 0x26, 0x29, 0x80000033, 0x80000034) and cmdsize >= 16:
                d_off, d_sz = struct.unpack_from("<II", patched, pos + 8)
                mapped = _remap_off(d_off, d_sz) if d_sz else 0
                if mapped is None:
                    struct.pack_into("<II", patched, pos + 8, 0, 0)
                else:
                    struct.pack_into("<II", patched, pos + 8, mapped, d_sz)
            pos += cmdsize
        return patched

    def _repack_shared_cache_macho(
        self,
        target: ProcessTarget | None,
        chosen: dict[str, Any],
        destination: Path,
        *,
        load_addr: int,
        slide: int,
        hdr_bytes: bytes,
        ncmds: int,
        sizeofcmds: int,
        flags: int,
        segments: list[dict[str, Any]],
        original_file_end: int,
        force: bool = False,
        chunk_size: int = 262144,
        pid: int | None = None,
    ) -> dict[str, Any]:
        """Compactly repack a dyld shared-cache Mach-O 64 image by laying out segments sequentially."""
        ordered = sorted(segments, key=lambda s: (0 if s["name"] == "__TEXT" else 1, s["cmd_pos"]))
        seg_plans: list[dict[str, Any]] = []
        skipped_segments: list[dict[str, Any]] = []
        written_segments: list[dict[str, Any]] = []
        total_written = 0
        cursor = 0
        temporary: Path | None = None
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w+b", dir=destination.parent, prefix="." + destination.name + ".",
                                             suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                for seg in ordered:
                    plan = dict(seg)
                    if seg["name"] == "__LINKEDIT" and seg["filesize"] > _SHARED_CACHE_MAX_LINKEDIT_BYTES:
                        plan["new_fileoff"] = 0
                        plan["actual_bytes"] = 0
                        seg_plans.append(plan)
                        skipped_segments.append({
                            "name": "__LINKEDIT",
                            "error": "shared_cache_linkedit_skipped",
                            "originalSize": seg["filesize"],
                            "readBytes": 0,
                        })
                        continue
                    if seg["name"] == "__TEXT":
                        new_foff = 0
                    else:
                        new_foff = (cursor + 0xFFF) & ~0xFFF
                    if new_foff + seg["filesize"] > _MAX_DUMP_MEMORY_BYTES:
                        plan["new_fileoff"] = 0
                        plan["actual_bytes"] = 0
                        seg_plans.append(plan)
                        skipped_segments.append({
                            "name": seg["name"],
                            "error": "exceeds_repack_cap",
                            "originalSize": seg["filesize"],
                            "readBytes": 0,
                        })
                        continue
                    handle.seek(new_foff)
                    seg_va = seg["vmaddr"]
                    seg_rem = seg["filesize"]
                    seg_got = 0
                    seg_err: str | None = None
                    _page_step = 4096
                    while seg_rem > 0:
                        want = min(seg_rem, chunk_size)
                        try:
                            raw, _ = self._read_memory_bytes(target, seg_va + seg_got, want, pid=pid)
                        except DeviceError as exc:
                            if want > _page_step:
                                while seg_rem > 0:
                                    step_want = min(seg_rem, _page_step)
                                    try:
                                        page_raw, _ = self._read_memory_bytes(target, seg_va + seg_got, step_want, pid=pid)
                                    except DeviceError as page_exc:
                                        seg_err = page_exc.message
                                        break
                                    if not page_raw:
                                        break
                                    handle.write(page_raw)
                                    seg_got += len(page_raw)
                                    seg_rem -= len(page_raw)
                                    if len(page_raw) < step_want:
                                        seg_err = exc.message
                                        break
                                break
                            seg_err = exc.message
                            break
                        if not raw:
                            break
                        handle.write(raw)
                        seg_got += len(raw)
                        seg_rem -= len(raw)
                    plan["new_fileoff"] = new_foff
                    plan["actual_bytes"] = seg_got
                    seg_plans.append(plan)
                    total_written += seg_got
                    if seg_got > 0:
                        end_pos = new_foff + seg_got
                        if end_pos > cursor:
                            cursor = end_pos
                        written_segments.append({
                            "name": seg["name"],
                            "fileoff": hex(new_foff),
                            "originalFileoff": hex(seg["fileoff"]),
                            "bytes": seg_got,
                            "expected": seg["filesize"],
                        })
                    if seg_err:
                        skipped_segments.append({"name": seg["name"], "error": seg_err, "readBytes": seg_got})

                patched_hdr = self._repack_macho_header(hdr_bytes, ncmds, sizeofcmds, flags, seg_plans)
                handle.seek(0)
                handle.write(patched_hdr)
                final_size = max(cursor, len(patched_hdr))
                handle.truncate(final_size)
                handle.flush()
                os.fsync(handle.fileno())
                handle.seek(0)
                digest = hashlib.sha256()
                while True:
                    blk = handle.read(262144)
                    if not blk:
                        break
                    digest.update(blk)
            self._publish_temp_file(temporary, destination, force=force)
            temporary = None
        except FileExistsError as error:
            raise DeviceError("output_exists", f"Output appeared during pull: {destination}") from error
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        result: dict[str, Any] = {
            "ok": True,
            "path": str(destination),
            "image": chosen.get("name"),
            "imagePath": chosen.get("path"),
            "uuid": chosen.get("uuid"),
            "loadAddress": hex(load_addr),
            "slide": hex(slide),
            "bytes": final_size,
            "readBytes": total_written,
            "originalFileEnd": hex(original_file_end),
            "repackedSharedCache": True,
            "sha256": digest.hexdigest(),
            "segments": written_segments,
            "skippedSegments": skipped_segments,
            "fullMacho": True,
        }
        if isinstance(pid, int) and pid >= 2:
            result["pid"] = pid
            result["mode"] = "oop_mach"
        elif target is not None:
            result["bundleId"] = target.bundle_id
            result["processGeneration"] = target.generation
        return result

    def _pull_full_macho(self, target: ProcessTarget | None, chosen: dict[str, Any], output: str | Path, *,
                         force: bool = False, chunk_size: int = 262144, pid: int | None = None) -> dict[str, Any]:
        """Reconstruct a complete thin Mach-O 64 image across all readable LC_SEGMENT_64 segments (IDH-13)."""
        load_str = chosen.get("load_address") or chosen.get("loadAddress") or chosen.get("text_start")
        if not isinstance(load_str, str) or not load_str:
            raise DeviceError("invalid_image_bounds", "Selected image has no load_address")
        load_addr = int(load_str, 0)
        slide_val = chosen.get("slide")
        slide = int(slide_val, 0) if isinstance(slide_val, str) and slide_val else (int(slide_val) if isinstance(slide_val, int) else 0)
        destination = self._validate_output_path(output)
        if destination.exists() and not force:
            raise DeviceError("output_exists", f"Output exists: {destination} (pass force=True to replace)")
        hdr_bytes, _ = self._read_memory_bytes(target, load_addr, 4096, pid=pid)
        if len(hdr_bytes) < 32:
            raise DeviceError("invalid_image_bounds", "Failed to read Mach-O header")
        magic, _cputype, _cpusub, _filetype, ncmds, sizeofcmds, flags, _res = struct.unpack("<IIIIIIII", hdr_bytes[:32])
        if magic != _MH_MAGIC_64:
            raise DeviceError("invalid_image_bounds", f"Expected MH_MAGIC_64 (0xfeedfacf), got {hex(magic)}")
        total_hdr = 32 + sizeofcmds
        if total_hdr > len(hdr_bytes):
            hdr_bytes, _ = self._read_memory_bytes(target, load_addr, min(total_hdr, 262144), pid=pid)
        segments: list[dict[str, Any]] = []
        cryptid_off: int | None = None
        pos = 32
        max_file_end = 0
        for _ in range(ncmds):
            if pos + 8 > len(hdr_bytes):
                break
            cmd, cmdsize = struct.unpack("<II", hdr_bytes[pos:pos + 8])
            if cmdsize < 8 or pos + cmdsize > len(hdr_bytes):
                break
            if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
                segname = hdr_bytes[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
                vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", hdr_bytes[pos + 24:pos + 56])
                if segname != "__PAGEZERO" and filesize > 0:
                    segments.append({
                        "cmd_pos": pos,
                        "name": segname,
                        "raw_vmaddr": vmaddr,
                        "vmsize": vmsize,
                        "vmaddr": (vmaddr + slide) if slide else (load_addr if segname == "__TEXT" else vmaddr),
                        "fileoff": fileoff,
                        "filesize": filesize,
                    })
                    if fileoff + filesize > max_file_end:
                        max_file_end = fileoff + filesize
            elif cmd == 0x2C and cmdsize >= 24:  # LC_ENCRYPTION_INFO_64
                cryptid_off = pos + 16
            pos += cmdsize
        if not segments or max_file_end <= 0:
            raise DeviceError("invalid_image_bounds", f"Unusable Mach-O segment layout (size={max_file_end})")
        # Recalculate slide from __TEXT vmaddr if slide wasn't provided
        text_seg = next((s for s in segments if s["name"] == "__TEXT"), None)
        if not slide and text_seg is not None:
            slide = load_addr - text_seg["raw_vmaddr"]
            for s in segments:
                s["vmaddr"] = s["raw_vmaddr"] + slide

        # Detect dyld shared cache system libraries (MH_DYLIB_IN_CACHE or huge __TEXT fileoff >= 16 MiB)
        # and compactly repack LC_SEGMENT_64 segments instead of failing the 512 MiB cap or writing a sparse file.
        is_shared_cache = (
            bool(flags & _MH_DYLIB_IN_CACHE)
            or (text_seg is not None and text_seg["fileoff"] >= _SHARED_CACHE_FILEOFF_THRESHOLD)
            or max_file_end > _MAX_DUMP_MEMORY_BYTES
        )
        if is_shared_cache:
            return self._repack_shared_cache_macho(
                target,
                chosen,
                destination,
                load_addr=load_addr,
                slide=slide,
                hdr_bytes=hdr_bytes,
                ncmds=ncmds,
                sizeofcmds=sizeofcmds,
                flags=flags,
                segments=segments,
                original_file_end=max_file_end,
                force=force,
                chunk_size=chunk_size,
                pid=pid,
            )

        temporary: Path | None = None
        written_segments: list[dict[str, Any]] = []
        skipped_segments: list[dict[str, Any]] = []
        total_written = 0
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w+b", dir=destination.parent, prefix="." + destination.name + ".",
                                             suffix=".tmp", delete=False) as handle:
                temporary = Path(handle.name)
                handle.truncate(max_file_end)
                for seg in segments:
                    seg_va = seg["vmaddr"]
                    seg_foff = seg["fileoff"]
                    seg_rem = seg["filesize"]
                    seg_got = 0
                    handle.seek(seg_foff)
                    seg_err: str | None = None
                    _page_step = 4096
                    while seg_rem > 0:
                        want = min(seg_rem, chunk_size)
                        try:
                            raw, _ = self._read_memory_bytes(target, seg_va + seg_got, want, pid=pid)
                        except DeviceError as exc:
                            if want > _page_step:
                                while seg_rem > 0:
                                    step_want = min(seg_rem, _page_step)
                                    try:
                                        page_raw, _ = self._read_memory_bytes(target, seg_va + seg_got, step_want, pid=pid)
                                    except DeviceError as page_exc:
                                        seg_err = page_exc.message
                                        break
                                    if not page_raw:
                                        break
                                    handle.write(page_raw)
                                    seg_got += len(page_raw)
                                    seg_rem -= len(page_raw)
                                    if len(page_raw) < step_want:
                                        seg_err = exc.message
                                        break
                                break
                            seg_err = exc.message
                            break
                        if not raw:
                            break
                        handle.write(raw)
                        seg_got += len(raw)
                        seg_rem -= len(raw)
                    total_written += seg_got
                    if seg_got > 0:
                        written_segments.append({"name": seg["name"], "fileoff": hex(seg_foff), "bytes": seg_got, "expected": seg["filesize"]})
                    if seg_err:
                        skipped_segments.append({"name": seg["name"], "error": seg_err, "readBytes": seg_got})
                # Zero out cryptid in reconstructed binary since __TEXT was read live (decrypted)
                if cryptid_off is not None and cryptid_off + 4 <= max_file_end:
                    handle.seek(cryptid_off)
                    handle.write(b"\x00\x00\x00\x00")
                handle.flush()
                os.fsync(handle.fileno())
                handle.seek(0)
                digest = hashlib.sha256()
                while True:
                    blk = handle.read(262144)
                    if not blk:
                        break
                    digest.update(blk)
            self._publish_temp_file(temporary, destination, force=force)
            temporary = None
        except FileExistsError as error:
            raise DeviceError("output_exists", f"Output appeared during pull: {destination}") from error
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass
        result: dict[str, Any] = {
            "ok": True,
            "path": str(destination),
            "image": chosen.get("name"),
            "imagePath": chosen.get("path"),
            "uuid": chosen.get("uuid"),
            "loadAddress": hex(load_addr),
            "slide": hex(slide),
            "bytes": max_file_end,
            "readBytes": total_written,
            "repackedSharedCache": False,
            "sha256": digest.hexdigest(),
            "segments": written_segments,
            "skippedSegments": skipped_segments,
            "fullMacho": True,
        }
        if isinstance(pid, int) and pid >= 2:
            result["pid"] = pid
            result["mode"] = "oop_mach"
        elif target is not None:
            result["bundleId"] = target.bundle_id
            result["processGeneration"] = target.generation
        return result

    def _read_memory_bytes(self, target: ProcessTarget | None, address: int, size: int, *,
                           pid: int | None = None) -> tuple[bytes, dict[str, Any]]:
        if isinstance(pid, int) and pid >= 2:
            reply = self.invoke("oop_memory_read", {"pid": pid, "addr": hex(address), "size": size})
        else:
            if target is None:
                raise DeviceError("process_generation_required", "Target process or Mode-0 pid is required")
            req: dict[str, Any] = {
                **target.arguments(),
                "address": hex(address),
                "size": size,
                "encoding": "base64",
                "include_hexdump": False,
            }
            try:
                reply = self.invoke("read_memory", req)
            except DeviceError as error:
                if error.code != "invalid_arguments":
                    raise
                reply = self.invoke("read_memory", {
                    **target.arguments(),
                    "address": hex(address),
                    "size": size,
                })
        if "base64" in reply and isinstance(reply["base64"], str):
            raw = base64.b64decode(reply["base64"])
        elif "hex" in reply and isinstance(reply["hex"], str):
            raw = bytes.fromhex(reply["hex"])
        else:
            raise DeviceError("invalid_memory_response", "memory read returned neither base64 nor hex")
        return raw, reply

    @staticmethod
    def _parse_int_offset(value: Any, *, field: str) -> int:
        if type(value) is int:
            return value
        if isinstance(value, str) and value.strip():
            try:
                return int(value.strip(), 0)
            except ValueError as exc:
                raise DeviceError("invalid_arguments", f"{field} must be an integer or hex string: {value}") from exc
        raise DeviceError("invalid_arguments", f"{field} must be an integer or hex string")

    def _resolve_chain_start(self, target: ProcessTarget, address: str | int) -> tuple[int, dict[str, Any] | None]:
        if type(address) is int:
            if address <= 0:
                raise DeviceError("invalid_arguments", "address must be positive")
            return address, None
        if not isinstance(address, str) or not address.strip():
            raise DeviceError("invalid_arguments", "address must be a non-empty hex string, integer, or image+offset")
        text = address.strip()
        try:
            parsed = int(text, 0)
            if parsed <= 0:
                raise DeviceError("invalid_arguments", "address must be positive")
            return parsed, None
        except ValueError:
            pass
        match = re.fullmatch(r"([^+\s]+)\s*\+\s*([+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+))", text)
        if not match:
            raise DeviceError("invalid_arguments", f"Invalid address or image+offset: {address}")
        image_name, raw_off = match.group(1), match.group(2)
        rel_offset = int(raw_off, 0)
        req: dict[str, Any] = {**target.arguments(), "scope": "all", "limit": 200}
        if image_name.lower() != "main":
            req["query"] = image_name
        listing = self.invoke("list_loaded_images", req)
        images = listing.get("images")
        if not isinstance(images, list) or not images:
            raise DeviceError("image_not_found", f"No loaded image matched '{image_name}'")
        chosen = None
        if image_name.lower() == "main":
            chosen = next((item for item in images if isinstance(item, dict) and item.get("main") is True), None)
        else:
            needle = image_name.lower()
            chosen = next((item for item in images if isinstance(item, dict) and str(item.get("name", "")).lower() == needle), None)
            if chosen is None and len(images) == 1:
                chosen = images[0]
            elif chosen is None:
                matches = [item for item in images if isinstance(item, dict) and needle in str(item.get("path", "")).lower()]
                if len(matches) == 1:
                    chosen = matches[0]
                elif len(matches) > 1:
                    names = ", ".join(str(m.get("name", "?")) for m in matches[:8])
                    raise DeviceError("ambiguous_image", f"Multiple images matched '{image_name}': {names}")
        if not isinstance(chosen, dict):
            raise DeviceError("image_not_found", f"Image '{image_name}' not found")
        base_str = chosen.get("load_address") or chosen.get("text_start")
        if not isinstance(base_str, str) or not base_str:
            raise DeviceError("invalid_image_bounds", f"Image '{image_name}' has no load_address")
        base_addr = int(base_str, 0)
        resolved = base_addr + rel_offset
        if resolved <= 0:
            raise DeviceError("invalid_arguments", f"Resolved address out of range: {hex(resolved)}")
        return resolved, {
            "image": chosen.get("name"),
            "loadAddress": hex(base_addr),
            "slide": chosen.get("slide"),
            "offset": hex(rel_offset),
            "resolvedAddress": hex(resolved),
        }

    def quick_triage(self, *, bundle_id: str | None = None, generation: str | None = None) -> dict[str, Any]:
        """Single read-only call summarizing device processes, active hooks, stats, and app images."""
        targets, health = self._targets_and_health()
        device_version = (
            str(health.get("productVersion") or health.get("version") or "").strip() or None
            if isinstance(health, dict)
            else None
        )
        processes = [{**p.arguments(), "pid": p.pid} for p in targets]
        focused: ProcessTarget | None = None
        warnings: list[dict[str, Any]] = []
        if bundle_id is not None or generation is not None:
            focused = self.select_process(bundle_id, generation)
        elif len(targets) == 1:
            focused = targets[0]

        stats: dict[str, Any] | None = None
        hooks: Any = None
        app_images: list[dict[str, Any]] | None = None
        capability_count: int | None = None

        if focused is not None:
            base_args = focused.arguments()
            try:
                cat = self.catalogue(focused)
                available_ops = {op["name"] for op in cat["operations"]}
                capability_count = len(available_ops)
            except DeviceError as error:
                available_ops = set()
                warnings.append({"step": "capabilities.list", "code": error.code, "message": error.message})

            if not available_ops or "get_stats" in available_ops:
                try:
                    stats = self.invoke("get_stats", base_args)
                except DeviceError as error:
                    warnings.append({"step": "get_stats", "code": error.code, "message": error.message})

            if not available_ops or "list_hooks" in available_ops:
                try:
                    hooks = self.invoke("list_hooks", base_args)
                except DeviceError as error:
                    warnings.append({"step": "list_hooks", "code": error.code, "message": error.message})

            if not available_ops or "list_loaded_images" in available_ops:
                try:
                    img_res = self.invoke("list_loaded_images", {**base_args, "scope": "app", "limit": 20})
                    raw_images = img_res.get("images")
                    if isinstance(raw_images, list):
                        app_images = [
                            {k: item.get(k) for k in ("name", "main", "load_address", "slide", "text_size", "uuid", "encrypted") if k in item}
                            for item in raw_images[:20] if isinstance(item, dict)
                        ]
                except DeviceError as error:
                    warnings.append({"step": "list_loaded_images", "code": error.code, "message": error.message})
        else:
            try:
                capability_count = len(self.catalogue()["operations"])
            except DeviceError as error:
                warnings.append({"step": "capabilities.list", "code": error.code, "message": error.message})

        recommended_next: list[str] = []
        unregistered_scoped: list[dict[str, Any]] = []
        if not processes:
            unregistered_scoped = self._find_running_unregistered_scoped_apps(set())
            if unregistered_scoped:
                names = ", ".join(item["bundleId"] for item in unregistered_scoped)
                first_hint = (
                    (unregistered_scoped[0].get("diagnosis") or {}).get("hint")
                    if isinstance(unregistered_scoped[0].get("diagnosis"), dict)
                    else None
                )
                recommended_next.append(
                    f"Running enabled-scope app(s) did not register an IDH Agent ({names}). "
                    + (
                        str(first_hint)
                        if first_hint
                        else "Upstream jailbreak injection (DYLD_INSERT_LIBRARIES=systemhook.dylib / ElleKit) likely did not enter the process (jailbreak hiding / Choicy / RootHide blacklist / __RESTRICT / palera1n spawn hook — NOT an IDH bug). Check hiding settings or use Mode-0 oop_* operations."
                    )
                )
            else:
                recommended_next.append("No injected App is online. Enable the target App in IOSDecryptHub Manager and launch it, or inspect archived history via idh_export_events / idh_call_operation(operation='read_app_events'). If an enabled App is already running yet never registers, upstream jailbreak injection may be suppressed by jailbreak hiding (Choicy/Shadow/RootHide blacklist), __RESTRICT, or palera1n spawn hook — use Mode-0 oop_* tools to inspect without breaking hiding.")
        elif focused is None:
            recommended_next.append("Multiple Apps are online; pass bundleId (and optionally processGeneration) to focus on one target.")
        else:
            recommended_next.append(f"Target {focused.bundle_id} (pid={focused.pid}) is online. Use idh_call_operation directly (single-process generation is auto-bound when omitted) or idh_read_memory_chain / idh_batch_operations for multi-step inspection.")
            recommended_next.append("Call idh_list_skills / idh_get_skill before complex protocol, signature, or static-crypto analysis.")

        update_notice = mcp_update_notice(device_version=device_version)
        if update_notice is not None:
            recommended_next.append(update_notice["summary"])

        versions_info: dict[str, Any] = {
            "cli": __version__,
            "vmpCore": current_vmp_core_version(),
        }
        if device_version:
            versions_info["device"] = device_version

        return {
            "ok": True,
            "source": {"address": self.client.endpoint.base_url},
            "versions": versions_info,
            **({"updateNotice": update_notice} if update_notice is not None else {}),
            "processCount": len(processes),
            "processes": processes,
            "focusedProcess": ({**focused.arguments(), "pid": focused.pid} if focused is not None else None),
            **({"runningUnregisteredScopedApps": unregistered_scoped} if unregistered_scoped else {}),
            "capabilityCount": capability_count,
            "stats": stats,
            "hooks": hooks,
            "appImages": app_images,
            "warnings": warnings,
            "recommendedNext": recommended_next,
            "readAt": _utc(),
        }

    def read_memory_chain(self, address: str | int, *, offsets: list[int | str] | None = None,
                          size: int = 64, strip_pac: bool = True,
                          bundle_id: str | None = None, generation: str | None = None) -> dict[str, Any]:
        """Follow a pointer dereference chain (ARM64 64-bit) and decode the final memory window."""
        if type(size) is not int or not 1 <= size <= 4096:
            raise DeviceError("invalid_arguments", "size must be an integer between 1 and 4096")
        raw_offsets = list(offsets or [])
        if len(raw_offsets) > 8:
            raise DeviceError("invalid_arguments", "offsets supports at most 8 pointer hops")
        parsed_offsets = [self._parse_int_offset(off, field=f"offsets[{i}]") for i, off in enumerate(raw_offsets)]
        target = self.select_process(bundle_id, generation)
        current, image_resolution = self._resolve_chain_start(target, address)
        hops: list[dict[str, Any]] = []
        for idx, off in enumerate(parsed_offsets):
            hop_addr = current + off
            if hop_addr <= 0:
                return {
                    "ok": False,
                    "code": "invalid_pointer",
                    "error": f"Hop {idx} computed non-positive address {hex(hop_addr)}",
                    "stoppedAtHop": idx,
                    "resolvedProcess": {**target.arguments(), "pid": target.pid},
                    **({"imageResolution": image_resolution} if image_resolution else {}),
                    "hops": hops,
                }
            try:
                ptr_bytes, _ = self._read_memory_bytes(target, hop_addr, 8)
            except DeviceError as error:
                return {
                    "ok": False,
                    "code": error.code,
                    "error": f"Hop {idx} read failed at {hex(hop_addr)}: {error.message}",
                    "stoppedAtHop": idx,
                    "resolvedProcess": {**target.arguments(), "pid": target.pid},
                    **({"imageResolution": image_resolution} if image_resolution else {}),
                    "hops": hops,
                }
            if len(ptr_bytes) < 8:
                return {
                    "ok": False,
                    "code": "short_pointer_read",
                    "error": f"Hop {idx} at {hex(hop_addr)} returned only {len(ptr_bytes)} bytes",
                    "stoppedAtHop": idx,
                    "resolvedProcess": {**target.arguments(), "pid": target.pid},
                    **({"imageResolution": image_resolution} if image_resolution else {}),
                    "hops": hops,
                }
            raw_ptr = struct.unpack("<Q", ptr_bytes[:8])[0]
            pac_stripped = False
            resolved_ptr = raw_ptr
            if strip_pac and raw_ptr != 0 and (raw_ptr >> 39) != 0 and (raw_ptr >> 39) != 0x1FFFFFF:
                # iOS ARM64e uses T0SZ=25 (39-bit user VA [38:0], PAC in [63:39]) (IDH-03).
                candidate = raw_ptr & 0x0000007FFFFFFFFF
                if candidate != 0:
                    resolved_ptr = candidate
                    pac_stripped = True
            hops.append({
                "hop": idx,
                "offset": hex(off),
                "readAddress": hex(hop_addr),
                "rawPtr": hex(raw_ptr),
                "resolvedPtr": hex(resolved_ptr),
                "pacStripped": pac_stripped,
            })
            if resolved_ptr == 0:
                return {
                    "ok": False,
                    "code": "null_pointer",
                    "error": f"Hop {idx} at {hex(hop_addr)} dereferenced NULL pointer",
                    "stoppedAtHop": idx,
                    "resolvedProcess": {**target.arguments(), "pid": target.pid},
                    **({"imageResolution": image_resolution} if image_resolution else {}),
                    "hops": hops,
                }
            current = resolved_ptr

        try:
            final_bytes, raw_reply = self._read_memory_bytes(target, current, size)
        except DeviceError as error:
            return {
                "ok": False,
                "code": error.code,
                "error": f"Final read failed at {hex(current)}: {error.message}",
                "resolvedProcess": {**target.arguments(), "pid": target.pid},
                **({"imageResolution": image_resolution} if image_resolution else {}),
                "hops": hops,
                "finalAddress": hex(current),
                "requestedSize": size,
            }
        preview = "".join(chr(b) if 32 <= b < 127 else "." for b in final_bytes)
        nul = final_bytes.find(0)
        head = final_bytes[:nul if nul != -1 else len(final_bytes)][:128]
        cstring = head.decode("ascii") if head and all(32 <= b < 127 for b in head) else None
        decoded: dict[str, Any] = {}
        if len(final_bytes) >= 4:
            decoded["u32"] = struct.unpack("<I", final_bytes[:4])[0]
        if len(final_bytes) >= 8:
            val64 = struct.unpack("<Q", final_bytes[:8])[0]
            decoded["u64"] = val64
            decoded["u64Hex"] = hex(val64)
        if cstring is not None:
            decoded["cString"] = cstring
        return {
            "ok": True,
            "resolvedProcess": {**target.arguments(), "pid": target.pid},
            **({"imageResolution": image_resolution} if image_resolution else {}),
            "hops": hops,
            "finalAddress": hex(current),
            "requestedSize": size,
            "bytesRead": len(final_bytes),
            "truncated": bool(raw_reply.get("truncated")) or len(final_bytes) < size,
            "hex": final_bytes.hex(),
            "asciiPreview": preview,
            "decoded": decoded,
        }

    def batch_operations(self, steps: list[dict[str, Any]], *, bundle_id: str | None = None,
                         generation: str | None = None, allow_mutation: bool = False,
                         stop_on_error: bool = True, resolve_unique_process: bool = False) -> dict[str, Any]:
        """Execute up to 16 sequential IDH operations in one round-trip while preserving all safety gates."""
        if not isinstance(steps, list) or not 1 <= len(steps) <= 16:
            raise DeviceError("invalid_arguments", "steps must be a list of 1 to 16 operations")
        shared_target: ProcessTarget | None = None
        if bundle_id is not None or generation is not None:
            shared_target = self.select_process(bundle_id, generation)
        elif resolve_unique_process:
            targets = self.targets()
            if len(targets) == 1:
                shared_target = targets[0]

        device_ops_by_name: dict[str, dict[str, Any]] = {}
        try:
            dev_catalogue = self.catalogue(None)
            for item in dev_catalogue.get("operations", []):
                if isinstance(item, dict) and isinstance(item.get("name"), str):
                    device_ops_by_name[item["name"]] = item
        except DeviceError:
            device_ops_by_name = {}

        results: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        stopped_early = False
        for idx, step in enumerate(steps):
            if not isinstance(step, dict) or not isinstance(step.get("operation"), str) or not step["operation"].strip():
                raise DeviceError("invalid_arguments", f"steps[{idx}].operation must be a non-empty string")
            op_name = step["operation"].strip()
            if op_name in {"idh_batch_operations", "batch_operations"}:
                raise DeviceError("invalid_arguments", "Recursive batch_operations is not allowed")
            raw_args = step.get("arguments", {})
            if not isinstance(raw_args, dict):
                raise DeviceError("invalid_arguments", f"steps[{idx}].arguments must be an object")
            step_args = dict(raw_args)
            if shared_target is not None:
                device_entry = device_ops_by_name.get(op_name)
                if device_entry is not None:
                    props = device_entry.get("inputSchema", {}).get("properties", {})
                    if isinstance(props, dict):
                        if "bundleId" in props:
                            step_args.setdefault("bundleId", shared_target.bundle_id)
                        if "processGeneration" in props and step_args.get("bundleId") == shared_target.bundle_id:
                            step_args.setdefault("processGeneration", shared_target.generation)
                else:
                    step_args.setdefault("bundleId", shared_target.bundle_id)
                    if step_args.get("bundleId") == shared_target.bundle_id:
                        step_args.setdefault("processGeneration", shared_target.generation)
            step_mutation = (step.get("allow_mutation") is True) or (allow_mutation is True)
            try:
                out = self.invoke(
                    op_name,
                    step_args,
                    allow_mutation=step_mutation,
                    resolve_unique_process=resolve_unique_process,
                )
                succeeded += 1
                results.append({"index": idx, "operation": op_name, "ok": True, "result": out})
            except DeviceError as error:
                failed += 1
                results.append({
                    "index": idx,
                    "operation": op_name,
                    "ok": False,
                    "error": {
                        "code": error.code,
                        "message": error.message,
                        **({"details": error.details} if error.details is not None else {}),
                    },
                })
                if stop_on_error:
                    stopped_early = idx < len(steps) - 1
                    break
        return {
            "ok": failed == 0,
            "total": len(steps),
            "executed": len(results),
            "succeeded": succeeded,
            "failed": failed,
            "stoppedEarly": stopped_early,
            **({"resolvedProcess": {**shared_target.arguments(), "pid": shared_target.pid}} if shared_target is not None else {}),
            "results": results,
        }

    def pull_live_trace(
        self,
        trace_id: str,
        output: str | Path,
        *,
        bundle_id: str | None = None,
        generation: str | None = None,
        force: bool = False,
        page_size: int = 512,
        resolve_unique_process: bool = False,
    ) -> dict[str, Any]:
        """Drain all pages of a completed live/control QBDI trace to a local JSONL file + .meta.json."""
        if not isinstance(trace_id, str) or not trace_id.strip():
            raise DeviceError("invalid_arguments", "trace_id must be a non-empty string")
        if type(page_size) is not int or not 1 <= page_size <= 1024:
            raise DeviceError("invalid_arguments", "page_size must be an integer in 1..1024")
        dest = self._validate_output_path(output)
        if dest.exists() and not force:
            raise DeviceError("output_exists", f"Output file already exists: {dest} (pass force=true to overwrite)")
        if not resolve_unique_process and (not bundle_id or not generation):
            raise DeviceError("process_generation_required", "Pass an observed bundleId and processGeneration")
        target = self.select_process(bundle_id, generation)

        offset = 0
        pages = 0
        total_written = 0
        first_meta: dict[str, Any] | None = None
        hasher = hashlib.sha256()
        tmp_path: Path | None = None
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".idh-trace-", suffix=".jsonl.tmp", dir=str(dest.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as handle:
                while True:
                    page = self.invoke(
                        "trace_live_read",
                        {
                            **target.arguments(),
                            "trace_id": trace_id,
                            "offset": offset,
                            "limit": page_size,
                        },
                    )
                    if page.get("ok") is False:
                        raise DeviceError("trace_read_failed", str(page.get("error") or "trace_live_read failed"))
                    state = str(page.get("state") or "")
                    if state in {"armed", "running"}:
                        raise DeviceError("trace_not_ready", f"Trace {trace_id} is still {state}")
                    if first_meta is None:
                        first_meta = {k: v for k, v in page.items() if k != "instructions"}
                    insns = page.get("instructions") or []
                    if not isinstance(insns, list):
                        raise DeviceError("invalid_trace_page", "trace_live_read returned non-list instructions")
                    pages += 1
                    for idx, raw in enumerate(insns):
                        if not isinstance(raw, dict):
                            continue
                        norm = normalize_trace_row(raw, offset + idx)
                        if "q0_q31" not in norm and isinstance(raw.get("q0_q31"), list):
                            norm["q0_q31"] = raw["q0_q31"]
                        if "nzcv" not in norm and raw.get("nzcv") is not None:
                            norm["nzcv"] = raw["nzcv"]
                        if "flags" not in norm and isinstance(raw.get("flags"), int) and not isinstance(raw.get("flags"), bool):
                            norm["flags"] = raw["flags"]
                        if "x0" not in norm and "regs" not in norm and raw.get("x0") is not None:
                            norm["x0"] = raw["x0"]
                        line = (json.dumps(norm, ensure_ascii=False) + "\n").encode("utf-8")
                        handle.write(line)
                        hasher.update(line)
                        total_written += 1
                    next_offset = page.get("nextOffset")
                    if next_offset is None or not insns:
                        break
                    if type(next_offset) is not int or next_offset <= offset:
                        raise DeviceError("invalid_trace_page", "trace_live_read nextOffset did not advance")
                    offset = next_offset
                handle.flush()
                os.fsync(handle.fileno())
            self._publish_temp_file(tmp_path, dest, force=force)
            tmp_path = None
        except FileExistsError as error:
            raise DeviceError("output_exists", f"Output appeared during trace pull: {dest}") from error
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

        digest = hasher.hexdigest()
        meta_path = Path(str(dest) + ".meta.json")
        meta_payload = {
            **(first_meta or {}),
            "traceId": trace_id,
            "pulledAt": _utc(),
            "resolvedProcess": {**target.arguments(), "pid": target.pid},
            "path": str(dest),
            "count": total_written,
            "pages": pages,
            "sha256": digest,
        }
        meta_tmp: Path | None = None
        try:
            mfd, mtmp_name = tempfile.mkstemp(prefix=".idh-trace-meta-", suffix=".json.tmp", dir=str(dest.parent))
            meta_tmp = Path(mtmp_name)
            with os.fdopen(mfd, "w", encoding="utf-8") as mf:
                mf.write(json.dumps(meta_payload, ensure_ascii=False, indent=2))
                mf.flush()
                os.fsync(mf.fileno())
            os.replace(meta_tmp, meta_path)
            meta_tmp = None
        except OSError as error:
            raise DeviceError("file_write_failed", str(error)) from error
        finally:
            if meta_tmp is not None:
                try:
                    meta_tmp.unlink(missing_ok=True)
                except OSError:
                    pass
        return {
            "ok": True,
            "traceId": trace_id,
            "path": str(dest),
            "metaPath": str(meta_path),
            "sha256": digest,
            "count": total_written,
            "pages": pages,
            "state": (first_meta or {}).get("state"),
            "stopReason": (first_meta or {}).get("stopReason"),
            "recordMem": bool((first_meta or {}).get("recordMem")),
            "recordSimd": bool((first_meta or {}).get("recordSimd")),
            "recordingTruncated": bool((first_meta or {}).get("recordingTruncated")),
            "resolvedProcess": {**target.arguments(), "pid": target.pid},
        }

    @staticmethod
    def analyze_trace(
        path: str | Path,
        *,
        mode: str = "vmp",
        other_path: str | Path | None = None,
        register: str | None = None,
        mem_addr: str | None = None,
        mem_size: int = 8,
        before_seq: int | None = None,
        max_scan: int = 16384,
        include_address_deps: bool = False,
        track_simd: bool = False,
    ) -> dict[str, Any]:
        """Run local PC-side VMP analysis (dispatcher/LUT/crypto, memory-aware backward slice, or diff)."""
        if mode not in {"vmp", "slice", "diff"}:
            raise DeviceError("invalid_arguments", "mode must be 'vmp', 'slice', or 'diff'")
        try:
            rows = load_trace_file(path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise DeviceError("trace_file_error", f"Failed to load trace {path}: {exc}") from exc
        if mode == "vmp":
            return {"ok": True, "mode": "vmp", "path": str(path), **analyze_vmp_rows(rows)}
        if mode == "slice":
            try:
                sliced = slice_trace_rows(
                    rows,
                    register=register,
                    mem_addr=mem_addr,
                    mem_size=mem_size,
                    before_seq=before_seq,
                    max_scan=max_scan,
                    include_address_deps=include_address_deps,
                    track_simd=track_simd,
                )
            except ValueError as exc:
                raise DeviceError("invalid_arguments", str(exc)) from exc
            return {"ok": True, "mode": "slice", "path": str(path), **sliced}
        if not other_path:
            raise DeviceError("invalid_arguments", "mode='diff' requires other_path")
        try:
            rows_b = load_trace_file(other_path)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            raise DeviceError("trace_file_error", f"Failed to load comparison trace {other_path}: {exc}") from exc
        return {
            "ok": True,
            "mode": "diff",
            "path": str(path),
            "otherPath": str(other_path),
            **diff_trace_rows(rows, rows_b),
        }

    @staticmethod
    def analyze_binary(path: str | Path) -> dict[str, Any]:
        """Run local PC-side ELF/Mach-O VMP static analysis (x30 dispatchers, indirect branches, syscalls, white-box LUTs)."""
        try:
            from .binary_vmp import analyze_binary_vmp
            return {"ok": True, **analyze_binary_vmp(path)}
        except ImportError as exc:
            raise DeviceError("missing_dependency", f"analyze-binary requires optional packages (capstone/pyelftools): {exc}") from exc
        except (OSError, ValueError) as exc:
            raise DeviceError("binary_analysis_error", str(exc)) from exc
