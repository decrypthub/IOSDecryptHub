"""The CLI-owned MCP adapter over reusable, non-MCP application services."""
from __future__ import annotations

import base64
import copy
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from . import __version__
from .application import ApplicationService
from .device_api import DeviceError
from .mcp_protocol import protocol_version
from .prompts import PromptStore
from .selfupdate import mcp_update_notice
from decrypthub_vmp_core.mcp_tools import (
    LiveBridge,
    VMP_TOOL_NAMES,
    dispatch_vmp_tool,
    vmp_tool_definitions,
)

_CONFIRMATION = {"type": "boolean", "description": "CLI-local confirmation of the user's explicit state-changing request. Not sent to the phone."}


_MCP_PRETTY_THRESHOLD = 4096
_MCP_RESPONSE_BUDGET = 49152  # 48 KiB response budget guard against chat context overflow (IDH-06)


def _validate_arguments_error(value: Any, schema: dict[str, Any], path: str = "$") -> str | None:
    """Validate the deliberately small schemas of our stable CLI tools with actionable errors."""
    kind = schema.get("type")
    if isinstance(kind, list):
        if any(_validate_arguments_error(value, {**schema, "type": sub_kind}, path) is None for sub_kind in kind):
            return None
        return f"{path}: expected one of types {', '.join(kind)}"
    if kind == "object":
        if not isinstance(value, dict):
            return f"{path}: expected object"
        missing = [k for k in schema.get("required", []) if k not in value]
        if missing:
            return f"{path}: missing required argument(s): {', '.join(missing)}"
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(value) - set(properties))
            if unknown:
                allowed = ", ".join(sorted(properties))
                return f"{path}: unknown argument(s): {', '.join(unknown)} (allowed: {allowed})"
        for k, v in value.items():
            if k in properties:
                err = _validate_arguments_error(v, properties[k], f"{path}.{k}")
                if err is not None:
                    return err
        return None
    if kind == "array":
        if not isinstance(value, list):
            return f"{path}: expected array"
        min_items = schema.get("minItems", 0)
        if len(value) < min_items:
            return f"{path}: array must have at least {min_items} item(s)"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return f"{path}: array must have at most {schema['maxItems']} item(s)"
        if schema.get("uniqueItems") and any(v in value[:i] for i, v in enumerate(value)):
            return f"{path}: array items must be unique"
        item_schema = schema.get("items", {})
        for idx, item in enumerate(value):
            err = _validate_arguments_error(item, item_schema, f"{path}[{idx}]")
            if err is not None:
                return err
        return None
    if kind == "string" and not isinstance(value, str):
        return f"{path}: expected string"
    if kind == "boolean" and type(value) is not bool:
        return f"{path}: expected boolean"
    if kind == "integer" and type(value) is not int:
        return f"{path}: expected integer"
    if "enum" in schema and value not in schema["enum"]:
        return f"{path}: value must be one of {schema['enum']}"
    if "minimum" in schema and value < schema["minimum"]:
        return f"{path}: value {value} is below minimum {schema['minimum']}"
    if "maximum" in schema and value > schema["maximum"]:
        return f"{path}: value {value} exceeds maximum {schema['maximum']}"
    return None


def _valid_arguments(value: Any, schema: dict[str, Any]) -> bool:
    return _validate_arguments_error(value, schema) is None


def mcp_result(data: dict[str, Any], *, error: bool = False) -> dict[str, Any]:
    compact = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    # IDH-06: compact JSON for large payloads (>4 KiB), pretty only for small replies;
    # spill >48 KiB non-error payloads to disk so LLM chat context never overflows.
    out_data = data
    if not error and len(compact.encode("utf-8")) > _MCP_RESPONSE_BUDGET:
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="idh-mcp-spill-", suffix=".json", delete=False) as fp:
                fp.write(compact)
                spill_path = fp.name
            summary: dict[str, Any] = {
                "ok": data.get("ok", True),
                "truncated": True,
                "originalBytes": len(compact.encode("utf-8")),
                "budgetBytes": _MCP_RESPONSE_BUDGET,
                "spilledPath": spill_path,
                "hint": "Response exceeded 48 KiB MCP context budget; full JSON written to spilledPath. Use offset/limit or filter parameters to paginate.",
            }
            omitted_keys: list[str] = []
            list_budget_left = 12000  # Shared UTF-8 byte budget across all list previews
            preview_list_keys: list[str] = []
            for k, v in data.items():
                if k in summary:
                    continue
                if isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v.encode("utf-8")) <= 256):
                    summary[k] = v
                elif isinstance(v, list):
                    summary[f"{k}Count"] = len(v)
                    preview_items = []
                    for item in v[:20]:
                        s_item_bytes = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
                        if s_item_bytes > list_budget_left:
                            break
                        preview_items.append(item)
                        list_budget_left -= s_item_bytes
                    if preview_items:
                        summary[k] = preview_items
                        preview_list_keys.append(k)
                    elif v:
                        omitted_keys.append(k)
                else:
                    omitted_keys.append(k)
            if omitted_keys:
                summary["omittedKeys"] = omitted_keys
            out_data = summary
            compact = json.dumps(out_data, ensure_ascii=False, separators=(",", ":"))
            while len(compact.encode("utf-8")) > _MCP_RESPONSE_BUDGET and preview_list_keys:
                drop_key = preview_list_keys.pop()
                summary.pop(drop_key, None)
                if drop_key not in omitted_keys:
                    omitted_keys.append(drop_key)
                summary["omittedKeys"] = omitted_keys
                compact = json.dumps(summary, ensure_ascii=False, separators=(",", ":"))
        except OSError:
            pass
    text = compact
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": out_data, "isError": error}


def mcp_error(error: DeviceError) -> dict[str, Any]:
    return mcp_result({"ok": False, "error": {"code": error.code, "message": error.message,
                       **({"details": error.details} if error.details is not None else {})}}, error=True)


def operation_tool(operation: dict[str, Any], *, confirmation: bool = True) -> dict[str, Any]:
    schema = copy.deepcopy(operation["inputSchema"])
    properties, required = dict(schema.get("properties", {})), list(schema.get("required", []))
    if operation["requiresProcess"]:
        # Process-scoped operations already require bundleId + processGeneration;
        # ApplicationService.invoke mirrors processGeneration into the agent's inner
        # process_generation fence automatically, so hide the duplicate schema field.
        if "process_generation" in required or (not operation["readOnly"] and "process_generation" in properties):
            required = [key for key in required if key != "process_generation"]
            properties.pop("process_generation", None)
        properties.update({"bundleId": {"type": "string", "description": "Bundle ID from idh_list_processes"},
                           "processGeneration": {"type": "string", "description": "Exact observed process generation; never reuse after a restart"}})
        required += [key for key in ("bundleId", "processGeneration") if key not in required]
    if confirmation and not operation["readOnly"]:
        properties["allow_mutation"] = _CONFIRMATION
        if "allow_mutation" not in required:
            required.append("allow_mutation")
    schema["properties"] = properties
    if required:
        schema["required"] = required
    return {"name": operation["name"], "description": operation["description"], "inputSchema": schema,
            "annotations": {"readOnlyHint": operation["readOnly"],
                            "destructiveHint": not operation["readOnly"], "openWorldHint": True}}


class DeviceMCPServer:
    def __init__(self, application: ApplicationService, prompts: PromptStore | None = None):
        self.application = application
        self.prompts = prompts or PromptStore()

    def handle(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
            return self._error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")
        if "id" not in message:
            # Notifications never dispatch mutating capabilities.
            return None
        identity = message["id"]
        if type(identity) not in (str, int):
            return self._error(None, -32600, "Invalid request ID")
        method = message["method"]
        params = message.get("params", {})
        if not isinstance(params, dict):
            return self._error(identity, -32602, "Invalid params")
        try:
            if method == "initialize":
                requested = params.get("protocolVersion")
                base_instructions = "START WITH idh_quick_triage for a single read-only overview of online processes, stats, active hooks, and app images. For multi-hop pointer dereferencing (image+offset or absolute addr + offsets[]), use idh_read_memory_chain. For multi-step queries/hooks in one round-trip, use idh_batch_operations. Use idh_call_operation for any of the 90+ device/process operations (single online process bundleId/processGeneration is auto-resolved when omitted; explicit stale generation still fails closed; invalid_arguments/unknown_operation errors inline the expected schema or similar operation names). Use idh_list_capabilities to browse the full catalogue. Before non-trivial reverse-engineering or forensic tasks, call idh_list_skills and read the matching playbook via idh_get_skill. State-changing operations require explicit allow_mutation=true; this confirmation is local to the CLI. No MCP is sent to the phone."
                notice = mcp_update_notice()
                if notice is not None:
                    cmds = notice.get("recommendedCommands") or []
                    cmd_hint = f" (run: {', '.join(cmds)})" if cmds else ""
                    base_instructions += f" [UPDATE NOTICE] {notice['summary']}{cmd_hint}"
                result = {"protocolVersion": protocol_version(requested),
                          "serverInfo": {"name": "idh", "version": __version__},
                          "capabilities": {"tools": {"listChanged": False}},
                          "instructions": base_instructions}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                # This list is deliberately stable even when Apps start/stop. Clients may cache it.
                result = {"tools": [self._process_tool(), *self._discovery_tools(), *self._workflow_tools(), *self._vmp_tools(), *self._skill_tools()]}
            elif method == "tools/call":
                name, args = params.get("name"), params.get("arguments", {})
                if not isinstance(name, str) or not isinstance(args, dict):
                    return self._error(identity, -32602, "Invalid tool arguments")
                tool = next((t for t in [self._process_tool(), *self._discovery_tools(), *self._workflow_tools(), *self._vmp_tools(), *self._skill_tools()]
                             if t["name"] == name), None)
                if tool is None:
                    return self._error(identity, -32602, "Unknown CLI tool; use idh_list_capabilities and idh_call_operation")
                validation_error = _validate_arguments_error(args, tool["inputSchema"])
                if validation_error is not None:
                    return self._error(identity, -32602, f"Invalid tool arguments: {validation_error}")
                try:
                    if name == "idh_list_processes":
                        if args:
                            raise DeviceError("invalid_arguments", status=400)
                        result = mcp_result({"processes": [{**p.arguments(), "pid": p.pid} for p in self.application.targets()],
                                             "source": {"address": self.application.client.endpoint.base_url}})
                    elif name == "idh_list_capabilities":
                        allowed_keys = {"query", "names", "match", "detail", "offset", "limit"}
                        if (set(args) - allowed_keys
                                or not isinstance(args.get("query", ""), str)
                                or args.get("detail", "summary") not in {"summary", "full"}
                                or args.get("match", "contains") not in {"contains", "name_contains", "exact"}):
                            raise DeviceError("invalid_arguments", status=400)
                        catalogue = self.application.discover()
                        raw_names = args.get("names")
                        exact_names: set[str] | None = None
                        if raw_names is not None:
                            if not isinstance(raw_names, list) or not all(isinstance(x, str) and x for x in raw_names):
                                raise DeviceError("invalid_arguments", status=400)
                            exact_names = set(raw_names)
                        needle = args.get("query", "").casefold()
                        match_mode = args.get("match", "contains")
                        matched_ops = []
                        found_names: set[str] = set()
                        for operation in catalogue["operations"]:
                            op_name = operation["name"]
                            if exact_names is not None:
                                if op_name not in exact_names:
                                    continue
                                found_names.add(op_name)
                            if needle:
                                if match_mode == "exact":
                                    if op_name.casefold() != needle:
                                        continue
                                elif match_mode == "name_contains":
                                    if needle not in op_name.casefold():
                                        continue
                                else:
                                    if needle not in (op_name + " " + operation["description"]).casefold():
                                        continue
                            value = {key: operation[key] for key in ("name", "description", "readOnly", "requiresProcess")}
                            if args.get("detail") == "full":
                                value["inputSchema"] = operation_tool(operation, confirmation=False)["inputSchema"]
                            matched_ops.append(value)
                        total_matched = len(matched_ops)
                        offset = args.get("offset", 0)
                        limit = args.get("limit")
                        if type(offset) is not int or offset < 0:
                            raise DeviceError("invalid_arguments", status=400)
                        if limit is not None and (type(limit) is not int or limit < 1):
                            raise DeviceError("invalid_arguments", status=400)
                        page = matched_ops[offset:] if limit is None else matched_ops[offset:offset + limit]
                        has_more = (offset + len(page)) < total_matched
                        payload = {
                            **catalogue,
                            "operations": page,
                            "count": len(page),
                            "total": total_matched,
                            "offset": offset,
                            "has_more": has_more,
                            "next_offset": (offset + len(page)) if has_more else None,
                            "detail": args.get("detail", "summary"),
                        }
                        if exact_names is not None:
                            missing = [n for n in raw_names if n not in found_names]
                            if missing:
                                payload["missingNames"] = missing
                        result = mcp_result(payload)
                    elif name == "idh_call_operation":
                        if (set(args) - {"operation", "arguments", "allow_mutation"}
                                or not isinstance(args.get("operation"), str)
                                or not isinstance(args.get("arguments", {}), dict)):
                            raise DeviceError("invalid_arguments", status=400)
                        op_name = args["operation"]
                        op_args = dict(args.get("arguments", {}))
                        omitted_generation = not op_args.get("processGeneration")
                        try:
                            payload = self.application.invoke(
                                op_name,
                                op_args,
                                allow_mutation=args.get("allow_mutation", False),
                                resolve_unique_process=True,
                            )
                        except DeviceError as error:
                            raise self._enrich_call_error(error, op_name) from error
                        resolved_target = getattr(self.application, "_last_resolved_target", None)
                        if omitted_generation and resolved_target is not None and isinstance(payload, dict) and "_resolvedProcess" not in payload:
                            payload = {**payload, "_resolvedProcess": {**resolved_target.arguments(), "pid": resolved_target.pid}}
                        result = mcp_result(payload)
                    elif name == "idh_quick_triage":
                        result = mcp_result(self.application.quick_triage(
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                        ))
                    elif name == "idh_read_memory_chain":
                        payload = self.application.read_memory_chain(
                            args["address"],
                            offsets=args.get("offsets"),
                            size=args.get("size", 64),
                            strip_pac=args.get("stripPac", True),
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                        )
                        result = mcp_result(payload, error=(payload.get("ok") is False))
                    elif name == "idh_batch_operations":
                        payload = self.application.batch_operations(
                            args["steps"],
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            allow_mutation=args.get("allow_mutation", False),
                            stop_on_error=args.get("stop_on_error", True),
                            resolve_unique_process=True,
                        )
                        # IDH-17: enrich failed batch step errors with expectedSchema / similarOperations.
                        for step_res in payload.get("results", []):
                            if isinstance(step_res, dict) and step_res.get("ok") is False and isinstance(step_res.get("error"), dict):
                                err_obj = step_res["error"]
                                enriched = self._enrich_call_error(
                                    DeviceError(
                                        str(err_obj.get("code") or "error"),
                                        str(err_obj.get("message") or ""),
                                        err_obj.get("details"),
                                    ),
                                    str(step_res.get("operation") or ""),
                                )
                                if enriched.details is not None:
                                    err_obj["details"] = enriched.details
                        result = mcp_result(payload, error=(payload.get("ok") is False))
                    elif name == "idh_pull_file":
                        if args.get("allow_mutation") is not True:
                            raise DeviceError("mutation_confirmation_required", "Local file write requires allow_mutation=true", status=400)
                        payload = self.application.pull_sandbox_file(
                            args["remote_path"],
                            args["output"],
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            force=args.get("force", False),
                            chunk_size=args.get("chunk_size", 262144),
                        )
                        result = mcp_result(payload)
                    elif name == "idh_pull_image":
                        if args.get("allow_mutation") is not True:
                            raise DeviceError("mutation_confirmation_required", "Local file write requires allow_mutation=true", status=400)
                        want_full = (
                            args["full_macho"]
                            if "full_macho" in args
                            else (args.get("offset") is None and args.get("size") is None)
                        )
                        payload = self.application.pull_image(
                            args["output"],
                            image=args.get("image"),
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            pid=args.get("pid"),
                            force=args.get("force", False),
                            chunk_size=args.get("chunk_size", 262144),
                            offset=args.get("offset", 0),
                            size=args.get("size"),
                            full_macho=want_full,
                        )
                        result = mcp_result(payload)
                    elif name == "idh_dump_memory":
                        if args.get("allow_mutation") is not True:
                            raise DeviceError("mutation_confirmation_required", "Local file write requires allow_mutation=true", status=400)
                        payload = self.application.dump_memory_to_file(
                            args["address"],
                            args["size"],
                            args["output"],
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            pid=args.get("pid"),
                            force=args.get("force", False),
                            chunk_size=args.get("chunk_size", 262144),
                        )
                        result = mcp_result(payload)
                    elif name == "idh_pull_trace":
                        if args.get("allow_mutation") is not True:
                            raise DeviceError("mutation_confirmation_required", "Local trace file write requires allow_mutation=true", status=400)
                        payload = self.application.pull_live_trace(
                            args["trace_id"],
                            args["output"],
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            force=args.get("force", False),
                            page_size=args.get("page_size", 512),
                            resolve_unique_process=True,
                        )
                        result = mcp_result(payload)
                    elif name == "idh_analyze_trace":
                        payload = self.application.analyze_trace(
                            args["path"],
                            mode=args.get("mode", "vmp"),
                            other_path=args.get("other_path"),
                            register=args.get("register"),
                            mem_addr=args.get("mem_addr"),
                            mem_size=args.get("mem_size", 8),
                            before_seq=args.get("before_seq"),
                            max_scan=args.get("max_scan", 16384),
                            include_address_deps=args.get("include_address_deps", False),
                            track_simd=args.get("track_simd", False),
                        )
                        result = mcp_result(payload)
                    elif name in VMP_TOOL_NAMES:
                        try:
                            payload = dispatch_vmp_tool(name, args, bridge=self._build_vmp_live_bridge(args))
                        except Exception as exc:
                            raise DeviceError("vmp_tool_error", str(exc), status=400) from exc
                        result = mcp_result(payload, error=(payload.get("ok") is False))
                    elif name in {"idh_process_snapshot", "idh_export_events"}:
                        forwarded = dict(args)
                        allow_mutation = forwarded.pop("allow_mutation", False)
                        result = mcp_result(self.application.execute(
                            name, forwarded, allow_mutation=allow_mutation,
                            resolve_unique_process=(name == "idh_process_snapshot"),
                        ))
                    elif name == "idh_list_skills":
                        if args:
                            raise DeviceError("invalid_arguments", status=400)
                        skills = self.prompts.list_skills()
                        result = mcp_result({"skills": skills, "count": len(skills),
                                             "updatedAt": self.prompts.index().get("updated_at", "")})
                    elif name == "idh_get_skill":
                        skill_name = args["name"]
                        body = self.prompts.get_skill(skill_name)
                        if body is None:
                            raise DeviceError("skill_not_found", f"Unknown skill: {skill_name}", status=404)
                        result = mcp_result({"name": skill_name, "content": body})
                    else:
                        raise DeviceError("unknown_cli_tool", "Discover domain operations using idh_list_capabilities and call idh_call_operation", status=404)
                except DeviceError as error:
                    result = mcp_error(error)
            else:
                return self._error(identity, -32601, "Method not found")
        except DeviceError as error:
            return self._error(identity, -32000, error.message, {"code": error.code, "details": error.details})
        return {"jsonrpc": "2.0", "id": identity, "result": result}

    @staticmethod
    def _process_tool() -> dict[str, Any]:
        return {"name": "idh_list_processes", "description": "List the selected device's actual live process identities. Empty means no Agent is online, not an offline device. Read stored events by bundle without a live process.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}}

    @staticmethod
    def _discovery_tools() -> list[dict[str, Any]]:
        return [
            {"name": "idh_list_capabilities", "description": "Discover the selected device's actual current operation catalogue. Re-run after Apps start/stop; no process operations are invented while offline. Prefer names=['op1','op2'] with detail='full' (or offset/limit paging) instead of fetching all 104 full schemas at once.",
             "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
                 "names": {"type": "array", "minItems": 1, "maxItems": 50, "items": {"type": "string"},
                           "description": "Exact operation name(s) to fetch, e.g. [\"read_memory\", \"unhook\"]"},
                 "query": {"type": "string", "description": "Filter string (interpreted according to `match`)"},
                 "match": {"type": "string", "enum": ["contains", "name_contains", "exact"],
                           "description": "How `query` matches: contains (default name+description), name_contains (name substring only), or exact (exact operation name)"},
                 "detail": {"type": "string", "enum": ["summary", "full"],
                            "description": "summary (default, bounded metadata) or full (includes inputSchema)"},
                 "offset": {"type": "integer", "minimum": 0, "description": "Paging offset into matched operations (default 0)"},
                 "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Max operations to return per page"}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_call_operation", "description": "Execute one currently discovered device operation by its exact operation name and schema. For requiresProcess operations pass the observed bundleId/processGeneration in arguments. readOnly=false requires explicit allow_mutation=true; confirmation is never forwarded to the device.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                 "required": ["operation", "arguments"], "properties": {"operation": {"type": "string"},
                     "arguments": {"type": "object"}, "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}},
        ]

    def _enrich_call_error(self, error: DeviceError, operation: str) -> DeviceError:
        """Attach expected schema, similar operations, or offline-injection hints so Agents self-correct in one turn."""
        if error.code == "not_online":
            details: dict[str, Any] = dict(error.details) if isinstance(error.details, dict) else {}
            if "diagnosis" not in details and "hint" not in details:
                details["hint"] = (
                    "No registered IDH Agent matched. Call get_process_identity(bundleId) or list_installed_apps to check "
                    "whether the app is running without upstream jailbreak injection (e.g., jailbreak hiding / Choicy / "
                    "RootHide blacklist / __RESTRICT / palera1n spawn hook skipping DYLD_INSERT_LIBRARIES=systemhook.dylib "
                    "— NOT an IDH bug). To preserve jailbreak hiding, use Mode-0 zero-injection oop_* operations."
                )
            return DeviceError(error.code, error.message, details or None, status=error.status)
        if error.code not in {"invalid_arguments", "unknown_operation", "mutation_confirmation_required", "process_generation_required"}:
            return error
        try:
            catalogue = self.application.discover()
            operations = catalogue.get("operations", [])
        except Exception:
            return error
        details: dict[str, Any] = dict(error.details) if isinstance(error.details, dict) else {}
        if error.code == "unknown_operation":
            needle = operation.casefold()
            tokens = [tok for tok in needle.replace("-", "_").split("_") if tok]
            scored: list[tuple[int, dict[str, Any]]] = []
            for item in operations:
                name = str(item.get("name", ""))
                lower = name.casefold()
                score = 0
                if needle in lower or lower in needle:
                    score += 10
                score += sum(2 for tok in tokens if tok in lower)
                if score > 0:
                    scored.append((score, item))
            scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
            if scored:
                details["similarOperations"] = [
                    {"name": item["name"], "description": item.get("description", ""), "readOnly": item.get("readOnly", True)}
                    for _, item in scored[:8]
                ]
        else:
            match = next((item for item in operations if item.get("name") == operation), None)
            if match is not None:
                tool_def = operation_tool(match, confirmation=False)
                details["expectedSchema"] = tool_def["inputSchema"]
                details["readOnly"] = bool(match.get("readOnly", True))
                if not match.get("readOnly", True):
                    details["hint"] = "Set allow_mutation=true on idh_call_operation for state-changing operations."
        return DeviceError(error.code, error.message, details or None, status=error.status)

    @staticmethod
    def _workflow_tools() -> list[dict[str, Any]]:
        return [
            {"name": "idh_quick_triage", "description": "START HERE: one read-only call summarizing online processes, focused target stats, active dynamic hooks, app Mach-O images (ASLR base/slide/UUID), and recommended next steps. Never mutates device state.",
             "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
                 "bundleId": {"type": "string", "description": "Optional bundle ID to focus when multiple apps are online"},
                 "processGeneration": {"type": "string", "description": "Optional exact process generation"}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_read_memory_chain", "description": "Follow an ARM64 64-bit pointer dereference chain (up to 8 hops) starting from an absolute hex address OR ASLR-safe 'image+offset' (e.g. 'main+0x12340'), optionally stripping PAC bits, and return every hop plus decoded hex/ASCII/u32/u64/cString at the final target. Replaces multi-turn read_memory loops and Frida pointer-walk scripts.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                 "required": ["address"], "properties": {
                     "address": {"type": ["string", "integer"], "description": "Start address (hex/int) or ASLR-safe 'image+offset' (e.g. 'main+0x1a20')"},
                     "offsets": {"type": "array", "maxItems": 8,
                                 "items": {"type": ["integer", "string"]},
                                 "description": "Pointer hop offsets in order (e.g. [16, '0x20', 8]); omit or [] for a single direct decoded read"},
                     "size": {"type": "integer", "minimum": 1, "maximum": 4096, "description": "Bytes to read at final address (default 64, max 4096)"},
                     "stripPac": {"type": "boolean", "description": "Strip ARM64e PAC/TBI upper tag bits on pointer hops (default true)"},
                     "bundleId": {"type": "string", "description": "Optional when only one process is online"},
                     "processGeneration": {"type": "string", "description": "Optional when only one process is online; explicit stale values still fail closed"}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_batch_operations", "description": "Execute 1..16 sequential IDH operations in one round-trip, sharing one resolved process generation across steps. Preserves all safety gates: any mutating step requires allow_mutation=true (step-level or top-level).",
             "inputSchema": {"type": "object", "additionalProperties": False,
                 "required": ["steps"], "properties": {
                     "steps": {"type": "array", "minItems": 1, "maxItems": 16, "items": {
                         "type": "object", "additionalProperties": False, "required": ["operation"],
                         "properties": {
                             "operation": {"type": "string"},
                             "arguments": {"type": "object"},
                             "allow_mutation": _CONFIRMATION,
                         }}},
                     "bundleId": {"type": "string", "description": "Optional shared bundleId (auto-resolved when only one process is online)"},
                     "processGeneration": {"type": "string", "description": "Optional shared processGeneration"},
                     "stop_on_error": {"type": "boolean", "description": "Stop executing remaining steps on first failure (default true)"},
                     "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}},
            {"name": "idh_process_snapshot", "description": "Read a generation-fenced process, diagnostics or complete settings snapshot through the shared application workflow. bundleId/processGeneration may be omitted when exactly one process is online. Not an atomic runtime snapshot. Note: section='process' returns get_stats where byCategory counts retained in-memory DHLogStore events (both built-in and dynamic hooks — dynamic hooks land in 'other'), which is distinct from list_hooks per-slot hit counts.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["section"], "properties": {
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "section": {"type": "string", "enum": ["process", "diagnostics", "settings"]},
                    "board": {"type": "string", "enum": ["all", "general", "crypto", "file", "sys", "dump"]}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_export_events", "description": "Export the selected App's retention-limited stored archive to an atomic local JSON file. Shares fixed-boundary traversal and budgets; returns a path, hash, count and coverage, not unbounded raw data. Note: afterSeq/untilSeq filter archive row seq by default; pass seqField='agent' when filtering with live query_events seq numbers. Requires explicit local-file write confirmation.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["bundleId", "allow_mutation"], "properties": {
                    "bundleId": {"type": "string"}, "output": {"type": "string"},
                    "categories": {"type": "array", "uniqueItems": True, "minItems": 1,
                                   "description": "Category IDs: 0=digest, 1=hmac, 2=sym, 3=asym, 4=file, 5=sys, 6=net, 7=keychain, 8=other",
                                   "items": {"type": "integer", "minimum": 0, "maximum": 8}},
                    "force": {"type": "boolean"}, "query": {"type": "string"},
                    "afterSeq": {"type": "integer", "minimum": 0}, "untilSeq": {"type": "integer", "minimum": 0},
                    "seqField": {"type": "string", "enum": ["archive", "agent"],
                                 "description": "Sequence space for afterSeq/untilSeq: 'archive' (default stored row seq) or 'agent' (live process agentSeq from query_events)"},
                    "sinceTsMs": {"type": "integer", "minimum": 0}, "untilTsMs": {"type": "integer", "minimum": 0},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_pull_file", "description": "Download a decrypted dump, spill_to_file capture, or sandbox file from the iOS App container to a local PC path (atomic write + SHA-256). Requires allow_mutation=true.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["remote_path", "output", "allow_mutation"], "properties": {
                    "remote_path": {"type": "string", "description": "App container path (e.g. from start_dump/dump_status or spill_to_file)"},
                    "output": {"type": "string", "description": "Local destination path on PC"},
                    "force": {"type": "boolean", "description": "Overwrite existing local file (default false)"},
                    "chunk_size": {"type": "integer", "minimum": 1, "maximum": 1048576, "description": "Chunk size in bytes (default 262144)"},
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_pull_image", "description": "Stream a loaded Mach-O image from live iOS process memory to a local PC file for offline vmp_* analysis/emulation. Supports injected mode or Mode-0 out-of-process `pid` mode, and automatically repacks dyld shared-cache libraries into compact thin Mach-O 64 files. Defaults to full_macho=true (reconstructing all readable LC_SEGMENT_64 segments __TEXT/__DATA_CONST/__DATA/__LINKEDIT with cryptid=0) when offset and size are omitted; pass full_macho=false or offset/size to dump __TEXT only. Requires allow_mutation=true.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["output", "allow_mutation"], "properties": {
                    "output": {"type": "string", "description": "Local destination Mach-O path on PC"},
                    "image": {"type": "string", "description": "Image name or 'main' (default main)"},
                    "full_macho": {"type": "boolean", "description": "Reconstruct full Mach-O across all LC_SEGMENT_64 segments (default true when offset/size are omitted; false when offset/size are set)"},
                    "offset": {"type": "integer", "minimum": 0, "description": "Byte offset inside __TEXT when full_macho=false"},
                    "size": {"type": "integer", "minimum": 1, "description": "Byte length when full_macho=false"},
                    "force": {"type": "boolean", "description": "Overwrite existing local file (default false)"},
                    "chunk_size": {"type": "integer", "minimum": 1, "maximum": 262144},
                    "pid": {"type": "integer", "minimum": 2, "maximum": 2147483647, "description": "Optional iOS PID for Mode-0 out-of-process pulling (no injection required)"},
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_dump_memory", "description": "Stream an arbitrary live memory region (up to 512 MiB) from the iOS target directly to a local PC file (atomic write + SHA-256). Supports injected mode or Mode-0 out-of-process `pid` mode. Requires allow_mutation=true.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["address", "size", "output", "allow_mutation"], "properties": {
                    "address": {"type": ["string", "integer"], "description": "Start address (hex string or int)"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 536870912, "description": "Byte count (up to 512 MiB)"},
                    "output": {"type": "string", "description": "Local destination path on PC"},
                    "force": {"type": "boolean", "description": "Overwrite existing local file (default false)"},
                    "chunk_size": {"type": "integer", "minimum": 1, "maximum": 262144},
                    "pid": {"type": "integer", "minimum": 2, "maximum": 2147483647, "description": "Optional iOS PID for Mode-0 out-of-process memory dump (no injection required)"},
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_pull_trace", "description": "Drain all pages of a completed live/control QBDI trace (trace_live_read) into a local atomic JSONL file + .meta.json sidecar with SHA-256 so up to 65536 instructions (with registers and optional mem[]) stay on PC disk instead of flooding chat context. Requires allow_mutation=true for local file write.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["trace_id", "output", "allow_mutation"], "properties": {
                    "trace_id": {"type": "string", "description": "Completed traceId from trace_live_arm / trace_control_arm"},
                    "output": {"type": "string", "description": "Local destination JSONL path on PC"},
                    "force": {"type": "boolean", "description": "Overwrite existing output file (default false)"},
                    "page_size": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Instructions per trace_live_read page (default 512)"},
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_analyze_trace", "description": "Pure PC-side VMP trace analyzer over any pulled IDH JSONL/JSON trace (never contacts the phone). mode='vmp' detects indirect-branch VMP dispatchers, folds handler execution sequences, finds read-only lookup-table candidates (S-box/T-table/white-box AES), VM state register-file hotspots and crypto-density windows; mode='slice' performs memory-aware backward taint slicing from register or mem_addr across str->ldr hops; mode='diff' compares two traces (path vs other_path) reporting first PC divergence, first register/memory data divergence and divergent memory writes.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["path"], "properties": {
                    "path": {"type": "string", "description": "Local trace JSONL/JSON file path"},
                    "mode": {"type": "string", "enum": ["vmp", "slice", "diff"], "description": "Analysis mode (default 'vmp')"},
                    "other_path": {"type": "string", "description": "Comparison trace file path (required for mode='diff')"},
                    "register": {"type": "string", "description": "Seed register x0..x30/w0..w30/sp for mode='slice'"},
                    "mem_addr": {"type": "string", "description": "Seed memory address (hex) for mode='slice'"},
                    "mem_size": {"type": "integer", "minimum": 1, "maximum": 64, "description": "Seed memory byte width for mode='slice' (default 8)"},
                    "before_seq": {"type": "integer", "minimum": 0, "description": "Upper sequence bound for mode='slice'"},
                    "max_scan": {"type": "integer", "minimum": 1, "maximum": 131072, "description": "Max backward instructions scanned in mode='slice' (default 16384)"},
                    "include_address_deps": {"type": "boolean", "description": "Also taint base/index registers on memory ops in mode='slice' (default false)"},
                    "track_simd": {"type": "boolean", "description": "Propagate taint across ARMv8 crypto/NEON v0..v31/q0..q31 registers in mode='slice' (default false)"}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}},
        ]

    @staticmethod
    def _vmp_tools() -> list[dict[str, Any]]:
        tools = copy.deepcopy(vmp_tool_definitions(platform="ios"))
        # IDH-01 / Phase 3: expose optional iOS targeting fields (`pid`, `bundleId`, `processGeneration`)
        # on live-bridge VMP tools while keeping decrypthub-vmp-core platform-neutral.
        pid_prop = {
            "type": "integer",
            "minimum": 2,
            "maximum": 2147483647,
            "description": "Optional iOS PID for Mode-0 out-of-process Mach memory reads (no dylib injection required)",
        }
        bundle_prop = {"type": "string", "description": "Optional IDH bundleId for live bridge operations"}
        gen_prop = {"type": "string", "description": "Optional IDH processGeneration for live bridge operations"}
        for tool in tools:
            if tool.get("name") in {"vmp_snapshot_for_emu", "vmp_emu_run", "vmp_emu_dispatch", "vmp_emu_diff", "vmp_probe_crypto", "vmp_verify_oracle"}:
                props = tool.get("inputSchema", {}).get("properties")
                if isinstance(props, dict):
                    if "pid" not in props:
                        props["pid"] = copy.deepcopy(pid_prop)
                    if "bundleId" not in props:
                        props["bundleId"] = copy.deepcopy(bundle_prop)
                    if "processGeneration" not in props:
                        props["processGeneration"] = copy.deepcopy(gen_prop)
        return tools

    def _build_vmp_live_bridge(self, tool_args: dict[str, Any]) -> LiveBridge:
        bundle_id = tool_args.get("bundleId") or tool_args.get("bundle_id")
        generation = tool_args.get("processGeneration") or tool_args.get("process_generation")
        explicit_pid = tool_args.get("pid")
        use_oop = isinstance(explicit_pid, int) and explicit_pid >= 2
        oop_batch_supported = True
        inj_batch_supported = True

        def _proc_args(extra: dict[str, Any] | None = None) -> dict[str, Any]:
            out: dict[str, Any] = dict(extra or {})
            if isinstance(bundle_id, str) and bundle_id:
                out["bundleId"] = bundle_id
            if isinstance(generation, str) and generation:
                out["processGeneration"] = generation
            return out

        def _decode_mem_payload(obj: Any) -> bytes | None:
            if not isinstance(obj, dict):
                return None
            b64 = obj.get("base64") or obj.get("data_base64")
            if isinstance(b64, str) and b64:
                try:
                    return base64.b64decode(b64)
                except Exception:
                    pass
            hx = obj.get("hex") or obj.get("data")
            if isinstance(hx, str) and hx:
                try:
                    return bytes.fromhex(hx.replace(" ", "").replace("\n", ""))
                except ValueError:
                    pass
            return None

        def _parse_int(val: Any, default: int = 0) -> int:
            if type(val) is int:
                return val
            if isinstance(val, str) and val.strip():
                try:
                    return int(val.strip(), 0)
                except ValueError:
                    return default
            return default

        _READ_MEM_CHUNK_CAP = 262144

        def _read_mem_once(addr: int, chunk_sz: int) -> bytes | None:
            # Prefer Mode-0 out-of-process Mach read when an explicit pid is given (no injection needed)
            if use_oop:
                try:
                    res = self.application.invoke(
                        "oop_memory_read",
                        {"pid": explicit_pid, "addr": hex(addr), "size": int(chunk_sz)},
                        allow_mutation=False,
                    )
                    raw = _decode_mem_payload(res)
                    if raw is not None:
                        return raw
                except Exception:
                    if not bundle_id and not generation:
                        return None
            # IDH-01: read_memory strict schema requires "address" (NOT "addr")!
            op_args = _proc_args({"address": hex(addr), "size": int(chunk_sz), "encoding": "base64", "include_hexdump": False})
            try:
                res = self.application.invoke("read_memory", op_args, allow_mutation=False, resolve_unique_process=True)
            except Exception:
                return None
            return _decode_mem_payload(res)

        def _read_mem(va: int, size: int) -> bytes | None:
            total = int(size)
            if total <= 0:
                return b""
            if total <= _READ_MEM_CHUNK_CAP:
                return _read_mem_once(va, total)
            buf = bytearray()
            remaining = total
            cur = va
            while remaining > 0:
                want = min(remaining, _READ_MEM_CHUNK_CAP)
                part = _read_mem_once(cur, want)
                if part is None:
                    return bytes(buf) if buf else None
                if not part:
                    break
                buf.extend(part)
                cur += len(part)
                remaining -= len(part)
                if len(part) < want:
                    break
            return bytes(buf)

        def _read_mem_batch(ranges: list[tuple[int, int]]) -> list[bytes | None]:
            nonlocal oop_batch_supported, inj_batch_supported
            if not ranges:
                return []
            out: list[bytes | None] = [None] * len(ranges)
            idx = 0
            n = len(ranges)
            while idx < n:
                va0, sz0 = int(ranges[idx][0]), int(ranges[idx][1])
                if sz0 <= 0 or sz0 > 65536:
                    out[idx] = _read_mem(va0, sz0) if sz0 > 0 else b""
                    idx += 1
                    continue
                chunk_indices: list[int] = []
                chunk_pairs: list[tuple[int, int]] = []
                total_bytes = 0
                while idx < n and len(chunk_pairs) < 16:
                    va, sz = int(ranges[idx][0]), int(ranges[idx][1])
                    if sz <= 0 or sz > 65536:
                        break
                    if chunk_pairs and total_bytes + sz > 65536:
                        break
                    chunk_indices.append(idx)
                    chunk_pairs.append((va, sz))
                    total_bytes += sz
                    idx += 1
                batch_ok = False
                if use_oop and oop_batch_supported:
                    try:
                        res = self.application.invoke(
                            "oop_memory_read_batch",
                            {
                                "pid": explicit_pid,
                                "ranges": [{"addr": hex(va), "size": sz} for va, sz in chunk_pairs],
                            },
                            allow_mutation=False,
                        )
                        items = res.get("results") if isinstance(res, dict) else None
                        if isinstance(items, list) and len(items) == len(chunk_pairs):
                            for ci, entry in zip(chunk_indices, items):
                                if isinstance(entry, dict) and entry.get("ok") is not False:
                                    out[ci] = _decode_mem_payload(entry)
                            batch_ok = True
                    except Exception:
                        oop_batch_supported = False
                elif not use_oop and inj_batch_supported:
                    try:
                        res = self.application.invoke(
                            "read_memory_batch",
                            _proc_args({
                                "ranges": [{"address": hex(va), "size": sz} for va, sz in chunk_pairs],
                                "encoding": "base64",
                            }),
                            allow_mutation=False,
                            resolve_unique_process=True,
                        )
                        items = res.get("results") if isinstance(res, dict) else None
                        if isinstance(items, list) and len(items) == len(chunk_pairs):
                            for ci, entry in zip(chunk_indices, items):
                                if isinstance(entry, dict) and entry.get("ok") is not False:
                                    out[ci] = _decode_mem_payload(entry)
                            batch_ok = True
                    except Exception:
                        inj_batch_supported = False
                if not batch_ok:
                    for ci, (va, sz) in zip(chunk_indices, chunk_pairs):
                        out[ci] = _read_mem(va, sz)
            return out

        def _list_maps() -> list[dict[str, Any]]:
            maps: list[dict[str, Any]] = []
            if use_oop:
                images_raw: list[dict[str, Any]] = []
                offset = 0
                seen_img_bases: set[tuple[int, str]] = set()
                for _ in range(32):
                    try:
                        req_img: dict[str, Any] = {"pid": explicit_pid, "limit": 200}
                        if offset > 0:
                            req_img["offset"] = offset
                        resp = self.application.invoke("oop_list_images", req_img, allow_mutation=False)
                    except Exception:
                        break
                    page = resp.get("images") if isinstance(resp, dict) else None
                    if not isinstance(page, list) or not page:
                        break
                    added = 0
                    for item in page:
                        if not isinstance(item, dict):
                            continue
                        la = _parse_int(item.get("loadAddress") or item.get("load_address"), 0)
                        pth = str(item.get("path") or item.get("name") or "")
                        key = (la, pth)
                        if key in seen_img_bases:
                            continue
                        seen_img_bases.add(key)
                        images_raw.append(item)
                        added += 1
                    has_more = bool(resp.get("hasMore") or resp.get("has_more"))
                    next_off = resp.get("nextOffset") if resp.get("nextOffset") is not None else resp.get("next_offset")
                    if not has_more or added == 0:
                        break
                    if isinstance(next_off, int) and next_off > offset:
                        offset = next_off
                    else:
                        offset += len(page)

                img_spans: list[tuple[int, int, str, int, str | None]] = []
                for item in images_raw:
                    start = _parse_int(item.get("loadAddress") or item.get("load_address"), 0)
                    tsize = _parse_int(item.get("textSize") if item.get("textSize") is not None else item.get("text_size"), 0)
                    end = start + tsize if tsize > 0 else start
                    path = str(item.get("path") or item.get("name") or "")
                    slide = _parse_int(item.get("slide"), 0)
                    uid = item.get("uuid") if isinstance(item.get("uuid"), str) and item.get("uuid") else None
                    img_spans.append((start, end, path, slide, uid))

                regions_raw: list[dict[str, Any]] = []
                reg_off = 0
                seen_reg_starts: set[tuple[int, int]] = set()
                for _ in range(32):
                    try:
                        req_reg: dict[str, Any] = {"pid": explicit_pid, "limit": 256}
                        if reg_off > 0:
                            req_reg["offset"] = reg_off
                        resp_r = self.application.invoke("oop_vm_regions", req_reg, allow_mutation=False)
                    except Exception:
                        break
                    rpage = resp_r.get("regions") if isinstance(resp_r, dict) else None
                    if not isinstance(rpage, list) or not rpage:
                        break
                    added_r = 0
                    for reg in rpage:
                        if not isinstance(reg, dict):
                            continue
                        rs = _parse_int(reg.get("start"), 0)
                        re_ = _parse_int(reg.get("end"), 0)
                        rkey = (rs, re_)
                        if rkey in seen_reg_starts:
                            continue
                        seen_reg_starts.add(rkey)
                        regions_raw.append(reg)
                        added_r += 1
                    has_more_r = bool(resp_r.get("hasMore") or resp_r.get("has_more"))
                    next_off_r = resp_r.get("nextOffset") if resp_r.get("nextOffset") is not None else resp_r.get("next_offset")
                    if not has_more_r or added_r == 0:
                        break
                    if isinstance(next_off_r, int) and next_off_r > reg_off:
                        reg_off = next_off_r
                    else:
                        reg_off += len(rpage)

                covered_img_starts: set[int] = set()
                for reg in regions_raw:
                    rs = _parse_int(reg.get("start"), 0)
                    re_ = _parse_int(reg.get("end"), 0)
                    perms = str(reg.get("perms") or "---")
                    matched_path = ""
                    matched_slide = 0
                    matched_uuid: str | None = None
                    for istart, iend, ipath, islide, iuuid in img_spans:
                        if istart and (rs == istart or (iend > istart and istart <= rs < iend)):
                            matched_path = ipath
                            matched_slide = islide
                            matched_uuid = iuuid
                            covered_img_starts.add(istart)
                            break
                    maps.append({
                        "start": hex(rs),
                        "end": hex(re_),
                        "perms": perms,
                        "path": matched_path,
                        "slide": matched_slide,
                        "uuid": matched_uuid,
                    })
                for istart, iend, ipath, islide, iuuid in img_spans:
                    if istart and istart not in covered_img_starts:
                        maps.append({
                            "start": hex(istart),
                            "end": hex(iend),
                            "perms": "r-x",
                            "path": ipath,
                            "slide": islide,
                            "uuid": iuuid,
                        })
                return maps

            offset = 0
            seen_bases: set[tuple[int, str]] = set()
            for _ in range(32):
                try:
                    resp = self.application.invoke(
                        "list_loaded_images",
                        _proc_args({"scope": "all", "offset": offset, "limit": 500}),
                        allow_mutation=False,
                        resolve_unique_process=True,
                    )
                except Exception:
                    break
                page = resp.get("images") if isinstance(resp, dict) else None
                if not isinstance(page, list) or not page:
                    break
                added = 0
                for item in page:
                    if not isinstance(item, dict):
                        continue
                    start = _parse_int(item.get("text_start") or item.get("load_address"), 0)
                    end = _parse_int(item.get("text_end"), 0)
                    if end <= start:
                        tsize = _parse_int(item.get("text_size"), 0)
                        end = start + tsize if tsize > 0 else start
                    path = str(item.get("path") or item.get("name") or "")
                    key = (start, path)
                    if key in seen_bases:
                        continue
                    seen_bases.add(key)
                    added += 1
                    slide = _parse_int(item.get("slide"), 0)
                    uid = item.get("uuid") if isinstance(item.get("uuid"), str) and item.get("uuid") else None
                    maps.append({
                        "start": hex(start),
                        "end": hex(end),
                        "perms": "r-x",
                        "path": path,
                        "slide": slide,
                        "uuid": uid,
                    })
                has_more = bool(resp.get("has_more") or resp.get("hasMore"))
                next_off = resp.get("next_offset") if resp.get("next_offset") is not None else resp.get("nextOffset")
                if not has_more or added == 0:
                    break
                if isinstance(next_off, int) and next_off > offset:
                    offset = next_off
                else:
                    offset += len(page)
            return maps

        def _marshal_objc_arg(val: Any) -> Any:
            if isinstance(val, dict) and "type" in val:
                return val
            if val is None:
                return {"type": "null"}
            if type(val) is bool:
                return {"type": "bool", "value": val}
            if type(val) is int:
                return {"type": "int", "value": val}
            if type(val) is float:
                return {"type": "double", "value": val}
            if isinstance(val, (bytes, bytearray)):
                return {"type": "data", "hex": bytes(val).hex()}
            if isinstance(val, str):
                if val.startswith("h_") and re.match(r"^h_\d+_[0-9a-fA-F]{6,}$", val):
                    return {"type": "handle", "value": val}
                return {"type": "string", "value": val}
            return {"type": "string", "value": str(val)}

        def _rpc_call(spec: dict[str, Any]) -> dict[str, Any]:
            if not isinstance(spec, dict):
                return {"ok": False, "error": "rpc_call spec must be a dict", "ret": None, "result": None, "outMemWrites": []}
            kind = str(spec.get("kind") or "native").lower()
            try:
                if kind == "objc":
                    cls_name = spec.get("class") or spec.get("className")
                    sel_name = spec.get("selector")
                    is_cls = bool(spec.get("isClassMethod", spec.get("class_method", False)))
                    op_args: dict[str, Any] = _proc_args({
                        "selector": sel_name,
                        "class_method": is_cls,
                    })
                    if isinstance(cls_name, str) and cls_name:
                        op_args["class"] = cls_name
                    recv = spec.get("object") or spec.get("handle") or spec.get("receiver")
                    if not is_cls and isinstance(recv, str) and recv:
                        if recv.startswith("h_"):
                            op_args["handle"] = recv
                        elif recv.startswith("0x") or recv.startswith("0X"):
                            op_args["object"] = recv
                    raw_args = spec.get("args")
                    if isinstance(raw_args, list) and raw_args:
                        op_args["args"] = [_marshal_objc_arg(a) for a in raw_args]
                    if spec.get("retain") is True:
                        op_args["retain"] = True
                    res = self.application.invoke(
                        "objc_call",
                        op_args,
                        allow_mutation=True,
                        resolve_unique_process=True,
                    )
                    ret_val: Any = None
                    if isinstance(res, dict):
                        if res.get("return_type") == "v" or res.get("returned_nil") is True:
                            ret_val = None
                        elif isinstance(res.get("data_base64"), str) and res["data_base64"]:
                            ret_val = base64.b64decode(res["data_base64"])
                        elif isinstance(res.get("data_hex"), str) and res["data_hex"]:
                            ret_val = bytes.fromhex(res["data_hex"])
                        elif "result" in res:
                            ret_val = res["result"]
                        elif "value" in res:
                            ret_val = res["value"]
                        elif "description" in res:
                            ret_val = res["description"]
                        elif "retval" in res:
                            ret_val = res["retval"]
                    return {
                        "ok": True,
                        "kind": "objc",
                        "ret": ret_val,
                        "result": ret_val,
                        "outMemWrites": [],
                        "raw": res,
                    }

                if kind == "native":
                    op_args = _proc_args({"allow_mutation": True})
                    for key in ("module", "image", "symbol", "rva", "vmaddr"):
                        if spec.get(key) is not None:
                            op_args[key] = spec[key]
                    if spec.get("addr") is not None:
                        a = spec["addr"]
                        op_args["addr"] = hex(a) if type(a) is int else str(a)
                    elif spec.get("address") is not None:
                        a = spec["address"]
                        op_args["addr"] = hex(a) if type(a) is int else str(a)
                    if spec.get("args") is not None:
                        op_args["args"] = [
                            (hex(x) if type(x) is int else x)
                            for x in list(spec["args"])[:8]
                        ]
                    if spec.get("float_args") is not None:
                        op_args["float_args"] = [float(x) for x in list(spec["float_args"])[:8]]
                    buf_list: list[dict[str, Any]] = []
                    if isinstance(spec.get("buffers"), list):
                        for b in spec["buffers"]:
                            if isinstance(b, dict) and "arg" in b:
                                hx = b.get("hex")
                                if hx is None and isinstance(b.get("size"), int) and b["size"] >= 0:
                                    hx = "00" * b["size"]
                                elif hx is None and isinstance(b.get("bytes"), (bytes, bytearray)):
                                    hx = bytes(b["bytes"]).hex()
                                if isinstance(hx, str):
                                    buf_list.append({"arg": int(b["arg"]), "hex": hx})
                    if buf_list:
                        op_args["buffers"] = buf_list
                    if spec.get("sret_size") is not None:
                        op_args["sret_size"] = int(spec["sret_size"])
                    if spec.get("return_float") is not None:
                        op_args["return_float"] = bool(spec["return_float"])

                    res = self.application.invoke(
                        "native_call",
                        op_args,
                        allow_mutation=True,
                        resolve_unique_process=True,
                    )
                    ret_val = 0
                    if isinstance(res, dict):
                        if isinstance(res.get("retval"), str):
                            ret_val = _parse_int(res["retval"], 0)
                        elif type(res.get("retval_dec")) is int:
                            ret_val = res["retval_dec"]
                    out_writes: list[dict[str, Any]] = []
                    if isinstance(res, dict):
                        for bitem in res.get("buffers") or ():
                            if isinstance(bitem, dict):
                                out_writes.append({
                                    "arg": bitem.get("arg"),
                                    "length": bitem.get("length"),
                                    "hex": str(bitem.get("afterHex") or ""),
                                })
                        if isinstance(res.get("sretHex"), str):
                            out_writes.append({
                                "arg": "sret",
                                "addr": res.get("sretAddress"),
                                "length": res.get("sretSize"),
                                "hex": res["sretHex"],
                            })
                    return {
                        "ok": True,
                        "kind": "native",
                        "ret": ret_val,
                        "result": ret_val,
                        "retvalHex": res.get("retval") if isinstance(res, dict) else hex(ret_val),
                        "retX1": res.get("ret_x1") if isinstance(res, dict) else None,
                        "retD0": res.get("ret_d0") if isinstance(res, dict) else None,
                        "outMemWrites": out_writes,
                        "raw": res,
                    }

                return {"ok": False, "error": f"unsupported rpc_call kind: {kind!r}", "ret": None, "result": None, "outMemWrites": []}
            except Exception as exc:
                return {"ok": False, "error": str(exc), "ret": None, "result": None, "outMemWrites": []}

        _OBJC_TARGET_RE = re.compile(r"^([+-])\[([^\s\]]+)\s+([^\]]+)\]$")

        def _live_oracle(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
            target_sym = tool_args.get("symbol")
            out_size = int(tool_args.get("out_size", 32))
            arg_tpl = tool_args.get("arg_template")

            objc_match = _OBJC_TARGET_RE.match(target_sym.strip()) if isinstance(target_sym, str) else None
            if objc_match:
                is_cls = objc_match.group(1) == "+"
                cls_name = objc_match.group(2)
                sel_name = objc_match.group(3)
                if isinstance(arg_tpl, list) and arg_tpl:
                    objc_args: list[Any] = []
                    for item in arg_tpl:
                        tok = item if isinstance(item, str) else (item.get("placeholder") if isinstance(item, dict) else None)
                        if tok in {"$payload_ptr", "$payload"}:
                            objc_args.append(payload)
                        elif tok == "$payload_len":
                            objc_args.append(len(payload))
                        elif tok == "$ts":
                            objc_args.append(int(ts))
                        elif tok == "$nonce":
                            objc_args.append(int(nonce))
                        elif tok == "$device_id":
                            objc_args.append(str(device_id))
                        elif isinstance(item, dict) and "type" in item:
                            objc_args.append(item)
                        else:
                            objc_args.append(item)
                else:
                    objc_args = [payload, int(ts), int(nonce), str(device_id)]
                objc_spec: dict[str, Any] = {
                    "kind": "objc",
                    "class": cls_name,
                    "selector": sel_name,
                    "isClassMethod": is_cls,
                    "args": objc_args,
                }
                if not is_cls:
                    recv = tool_args.get("object") or tool_args.get("handle") or tool_args.get("receiver")
                    if isinstance(recv, str) and recv:
                        objc_spec["receiver"] = recv
                resp = _rpc_call(objc_spec)
                if not resp.get("ok"):
                    raise RuntimeError(f"iOS ObjC live oracle failed: {resp.get('error')}")
                rv = resp.get("ret")
                if isinstance(rv, (bytes, bytearray)):
                    return bytes(rv)
                if isinstance(rv, str):
                    s = rv.strip()
                    try:
                        return bytes.fromhex(s)
                    except ValueError:
                        return s.encode("utf-8")
                raise RuntimeError(f"iOS ObjC live oracle returned non-bytes result: {rv!r}")

            template = arg_tpl if isinstance(arg_tpl, list) and arg_tpl else [
                "$payload_ptr", "$payload_len", "$ts", "$nonce", "$device_id", "$out_ptr",
            ]
            call_args: list[int] = []
            call_bufs: list[dict[str, Any]] = []
            out_arg_idx: int | None = None
            for idx_a, item in enumerate(template[:8]):
                tok = item if isinstance(item, str) else (item.get("placeholder") if isinstance(item, dict) else None)
                if tok == "$payload_ptr":
                    call_args.append(0)
                    call_bufs.append({"arg": idx_a, "hex": payload.hex()})
                elif tok == "$payload_len":
                    call_args.append(len(payload))
                elif tok == "$ts":
                    call_args.append(int(ts))
                elif tok == "$nonce":
                    call_args.append(int(nonce))
                elif tok == "$device_id":
                    call_args.append(0)
                    call_bufs.append({"arg": idx_a, "hex": (str(device_id).encode("utf-8") + b"\x00").hex()})
                elif tok == "$out_ptr":
                    call_args.append(0)
                    call_bufs.append({"arg": idx_a, "hex": "00" * max(1, out_size)})
                    out_arg_idx = idx_a
                elif isinstance(item, int):
                    call_args.append(item)
                elif isinstance(item, str):
                    call_args.append(_parse_int(item, 0))
                elif isinstance(item, dict):
                    akind = str(item.get("type") or "").lower()
                    if akind == "bytes":
                        call_args.append(0)
                        call_bufs.append({"arg": idx_a, "hex": str(item.get("hex") or "")})
                    elif akind == "cstr":
                        call_args.append(0)
                        call_bufs.append({"arg": idx_a, "hex": (str(item.get("value") or "").encode("utf-8") + b"\x00").hex()})
                    elif akind == "outbuf":
                        osz = max(1, int(item.get("size", out_size)))
                        call_args.append(0)
                        call_bufs.append({"arg": idx_a, "hex": "00" * osz})
                        out_arg_idx = idx_a
                    elif akind == "int":
                        call_args.append(_parse_int(item.get("value"), 0))
                    else:
                        call_args.append(0)
                else:
                    call_args.append(0)

            nc_spec: dict[str, Any] = {"kind": "native", "args": call_args, "buffers": call_bufs}
            img_name = tool_args.get("image") or tool_args.get("module")
            if isinstance(img_name, str) and img_name.strip():
                nc_spec["image"] = img_name.strip()
            use_vmaddr = bool(tool_args.get("binary")) and not tool_args.get("is_runtime_addr")
            if tool_args.get("vmaddr") is not None:
                va_v = tool_args["vmaddr"]
                nc_spec["vmaddr"] = hex(va_v) if type(va_v) is int else str(va_v)
            elif tool_args.get("rva") is not None:
                rva_v = tool_args["rva"]
                nc_spec["rva"] = hex(rva_v) if type(rva_v) is int else str(rva_v)
            elif isinstance(target_sym, int):
                nc_spec["vmaddr" if use_vmaddr else "addr"] = hex(target_sym)
            elif isinstance(target_sym, str) and target_sym.strip():
                tsym = target_sym.strip()
                if tsym.startswith("0x") or tsym.startswith("0X"):
                    nc_spec["vmaddr" if use_vmaddr else "addr"] = tsym
                else:
                    nc_spec["symbol"] = tsym
            else:
                raise RuntimeError("vmp_verify_oracle live_oracle requires `symbol`")

            resp = _rpc_call(nc_spec)
            if not resp.get("ok"):
                raise RuntimeError(f"iOS native_call live oracle failed: {resp.get('error')}")
            writes = resp.get("outMemWrites") or []
            if out_arg_idx is not None:
                for w in writes:
                    if isinstance(w, dict) and w.get("arg") == out_arg_idx:
                        return bytes.fromhex(str(w.get("hex") or ""))
            if writes:
                return bytes.fromhex(str(writes[-1].get("hex") or ""))
            return b""

        def _pull_module(name: str) -> bytes | None:
            if not isinstance(name, str) or not name.strip():
                return None
            tmp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(prefix="idh-vmp-mod-", suffix=".macho", delete=False) as fp:
                    tmp_path = Path(fp.name)
                self.application.pull_image(
                    tmp_path,
                    image=name.strip(),
                    bundle_id=(bundle_id if isinstance(bundle_id, str) and bundle_id else None),
                    generation=(generation if isinstance(generation, str) and generation else None),
                    pid=(explicit_pid if use_oop else None),
                    force=True,
                    full_macho=True,
                )
                return tmp_path.read_bytes()
            except Exception:
                return None
            finally:
                if tmp_path is not None:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass

        return LiveBridge(
            platform="ios",
            read_mem=_read_mem,
            read_mem_batch=_read_mem_batch,
            list_maps=_list_maps,
            live_oracle=_live_oracle,
            rpc_call=_rpc_call,
            pull_module=_pull_module,
        )

    @staticmethod
    def _skill_tools() -> list[dict[str, Any]]:
        return [
            {"name": "idh_list_skills", "description": "List bundled and hot-updated iOS reverse-engineering and forensic playbooks (CLI-local, read-only, never contacts the phone).",
             "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}},
            {"name": "idh_get_skill", "description": "Read a specific iOS reverse-engineering or forensic skill playbook by name before non-trivial analysis (CLI-local, read-only).",
             "inputSchema": {"type": "object", "additionalProperties": False,
                 "required": ["name"], "properties": {"name": {"type": "string", "description": "Skill name from idh_list_skills"}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}},
        ]

    @staticmethod
    def _error(identity, code, message, data=None):
        return {"jsonrpc": "2.0", "id": identity, "error": {"code": code, "message": message,
                **({"data": data} if data is not None else {})}}
