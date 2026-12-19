"""Reusable IDH use cases for the command line and protocol adapters.

This module speaks domain operations only. MCP formatting belongs to device_mcp.
"""
from __future__ import annotations

import copy
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .device_api import DeviceClient, DeviceError, validate_catalogue
from .archive_policy import ARCHIVE_BUDGET
from .archive_export import export_archive_file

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


class ApplicationService:
    def __init__(self, client: DeviceClient):
        self.client = client

    def targets(self) -> list[ProcessTarget]:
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
            if set(args) - {"bundleId", "output", "categories", "force", "query", "afterSeq", "untilSeq", "sinceTsMs", "untilTsMs"}:
                raise DeviceError("invalid_arguments")
            bundle = args.get("bundleId")
            if not isinstance(bundle, str):
                raise DeviceError("invalid_bundle_id")
            return export_archive_file(self, bundle, output=args.get("output"), categories=args.get("categories"),
                force=args.get("force", False), query=args.get("query", ""), after_seq=args.get("afterSeq", 0),
                until_seq=args.get("untilSeq"), since_ts_ms=args.get("sinceTsMs"), until_ts_ms=args.get("untilTsMs"))
        return self.invoke(operation, arguments, allow_mutation=allow_mutation,
                           resolve_unique_process=resolve_unique_process)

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
            raise DeviceError("not_online", "No matching registered process")
        if len(items) != 1:
            raise DeviceError("multiple_processes", "Select one observed bundleId/processGeneration", {
                "processes": [{**p.arguments(), "pid": p.pid} for p in items]})
        return items[0]

    def catalogue(self, target: ProcessTarget | None = None) -> dict[str, Any]:
        arguments = target.arguments() if target is not None else {}
        result = validate_catalogue(self.client.call("capabilities.list", arguments))
        if target is not None:
            source = result["source"]
            if (source.get("bundleId") != target.bundle_id or source.get("processGeneration") != target.generation
                    or source.get("pid") != target.pid):
                raise DeviceError("process_changed")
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
                return {
                    "online": False,
                    "elapsedSeconds": round(time.monotonic() - started, 2),
                    "error": last_error or "timeout",
                }
            time.sleep(max(0.05, interval))

    def invoke(self, operation: str, arguments: dict[str, Any] | None = None, *,
               allow_mutation: bool = False, resolve_unique_process: bool = False) -> dict[str, Any]:
        if not isinstance(arguments, dict) and arguments is not None:
            raise DeviceError("invalid_arguments")
        args = dict(arguments or {})
        if operation == "capabilities.list":
            if set(args) - {"bundleId", "processGeneration"}:
                raise DeviceError("invalid_arguments")
            return validate_catalogue(self.client.call(operation, args))
        device = self.catalogue()
        entry = next((item for item in device["operations"] if item["name"] == operation), None)
        if entry is None:
            bundle, generation = args.get("bundleId"), args.get("processGeneration")
            if not resolve_unique_process and (not isinstance(bundle, str) or not isinstance(generation, str)
                                               or not bundle or not generation):
                raise DeviceError("process_generation_required", "Pass an observed bundleId and processGeneration")
            target = self.select_process(bundle, generation)
            current = self.catalogue(target)
            entry = next((item for item in current["operations"] if item["name"] == operation), None)
            if entry is None:
                raise DeviceError("unknown_operation", details={"operation": operation})
            args.update(target.arguments())
            # Some runtime operations also carry the original inner generation fence.
            properties = entry["inputSchema"].get("properties", {})
            if "process_generation" in properties:
                inner = args.get("process_generation", target.generation)
                if inner != target.generation:
                    raise DeviceError("process_changed", "Inner and outer generation must match")
                args["process_generation"] = target.generation
        if entry["readOnly"] is False and allow_mutation is not True:
            raise DeviceError("mutation_confirmation_required", "Explicit confirmation is required", {
                "operation": operation})
        return self.client.call(operation, args)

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
