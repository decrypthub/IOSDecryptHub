"""The CLI-owned MCP adapter over reusable, non-MCP application services."""
from __future__ import annotations

import base64
import copy
import json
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
            for k, v in data.items():
                if k in summary:
                    continue
                if isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 256):
                    summary[k] = v
                elif isinstance(v, list):
                    summary[f"{k}Count"] = len(v)
                    preview_items = []
                    budget_left = 12000
                    for item in v[:20]:
                        s_item = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                        if len(s_item) > budget_left:
                            break
                        preview_items.append(item)
                        budget_left -= len(s_item)
                    if preview_items:
                        summary[k] = preview_items
            out_data = summary
            compact = json.dumps(out_data, ensure_ascii=False, separators=(",", ":"))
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
                        if omitted_generation and isinstance(payload, dict) and "_resolvedProcess" not in payload:
                            try:
                                targets = self.application.targets()
                                matched = [t for t in targets if not op_args.get("bundleId") or t.bundle_id == op_args.get("bundleId")]
                                if len(matched) == 1:
                                    payload = {**payload, "_resolvedProcess": {**matched[0].arguments(), "pid": matched[0].pid}}
                            except DeviceError:
                                pass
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
                        payload = self.application.pull_image(
                            args["output"],
                            image=args.get("image"),
                            bundle_id=args.get("bundleId"),
                            generation=args.get("processGeneration"),
                            force=args.get("force", False),
                            chunk_size=args.get("chunk_size", 262144),
                            offset=args.get("offset", 0),
                            size=args.get("size"),
                            full_macho=args.get("full_macho", False),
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
            {"name": "idh_list_capabilities", "description": "Discover the selected device's actual current operation catalogue. Re-run after Apps start/stop; no process operations are invented while offline. Prefer names=['op1','op2'] with detail='full' (or offset/limit paging) instead of fetching all 99 full schemas at once.",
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
        """Attach expected schema or similar operation hints so Agents self-correct in one turn."""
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
            {"name": "idh_pull_image", "description": "Stream a loaded Mach-O image from live iOS process memory to a local PC file for offline vmp_* analysis/emulation. Set full_macho=true to reconstruct all readable LC_SEGMENT_64 segments (__TEXT, __DATA_CONST, __DATA, __LINKEDIT) with cryptid=0; default dumps __TEXT. Requires allow_mutation=true.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["output", "allow_mutation"], "properties": {
                    "output": {"type": "string", "description": "Local destination Mach-O path on PC"},
                    "image": {"type": "string", "description": "Image name or 'main' (default main)"},
                    "full_macho": {"type": "boolean", "description": "Reconstruct full Mach-O across all LC_SEGMENT_64 segments (default false)"},
                    "offset": {"type": "integer", "minimum": 0, "description": "Byte offset inside __TEXT when full_macho=false"},
                    "size": {"type": "integer", "minimum": 1, "description": "Byte length when full_macho=false"},
                    "force": {"type": "boolean", "description": "Overwrite existing local file (default false)"},
                    "chunk_size": {"type": "integer", "minimum": 1, "maximum": 262144},
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "allow_mutation": _CONFIRMATION}},
             "annotations": {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_dump_memory", "description": "Stream an arbitrary live memory region (up to 512 MiB) from the iOS target directly to a local PC file (atomic write + SHA-256). Requires allow_mutation=true.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["address", "size", "output", "allow_mutation"], "properties": {
                    "address": {"type": ["string", "integer"], "description": "Start address (hex string or int)"},
                    "size": {"type": "integer", "minimum": 1, "maximum": 536870912, "description": "Byte count (up to 512 MiB)"},
                    "output": {"type": "string", "description": "Local destination path on PC"},
                    "force": {"type": "boolean", "description": "Overwrite existing local file (default false)"},
                    "chunk_size": {"type": "integer", "minimum": 1, "maximum": 262144},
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
        # IDH-01: expose optional iOS Mode-0 `pid` on live-bridge VMP tools while keeping decrypthub-vmp-core neutral.
        pid_prop = {
            "type": "integer",
            "minimum": 2,
            "maximum": 2147483647,
            "description": "Optional iOS PID for Mode-0 out-of-process Mach memory reads (no dylib injection required)",
        }
        for tool in tools:
            if tool.get("name") in {"vmp_snapshot_for_emu", "vmp_emu_run", "vmp_emu_dispatch", "vmp_emu_diff", "vmp_probe_crypto", "vmp_verify_oracle"}:
                props = tool.get("inputSchema", {}).get("properties")
                if isinstance(props, dict) and "pid" not in props:
                    props["pid"] = copy.deepcopy(pid_prop)
        return tools

    def _build_vmp_live_bridge(self, tool_args: dict[str, Any]) -> LiveBridge:
        bundle_id = tool_args.get("bundleId")
        generation = tool_args.get("processGeneration")
        explicit_pid = tool_args.get("pid")

        def _read_mem(va: int, size: int) -> bytes | None:
            # Prefer Mode-0 out-of-process Mach read when an explicit pid is given (no injection needed)
            if isinstance(explicit_pid, int) and explicit_pid >= 2:
                try:
                    res = self.application.invoke(
                        "oop_memory_read",
                        {"pid": explicit_pid, "addr": hex(va), "size": int(size)},
                        allow_mutation=False,
                    )
                    if isinstance(res, dict) and isinstance(res.get("base64"), str) and res["base64"]:
                        return base64.b64decode(res["base64"])
                except Exception:
                    if not bundle_id and not generation:
                        return None
            # IDH-01: read_memory strict schema requires "address" (NOT "addr")!
            op_args: dict[str, Any] = {"address": hex(va), "size": int(size), "encoding": "base64", "include_hexdump": False}
            if isinstance(bundle_id, str) and bundle_id:
                op_args["bundleId"] = bundle_id
            if isinstance(generation, str) and generation:
                op_args["processGeneration"] = generation
            try:
                res = self.application.invoke("read_memory", op_args, allow_mutation=False, resolve_unique_process=True)
            except Exception:
                return None
            if isinstance(res, dict):
                b64 = res.get("base64") or res.get("data_base64")
                if isinstance(b64, str) and b64:
                    try:
                        return base64.b64decode(b64)
                    except Exception:
                        pass
                hx = res.get("hex") or res.get("data")
                if isinstance(hx, str) and hx:
                    try:
                        return bytes.fromhex(hx.replace(" ", "").replace("\n", ""))
                    except ValueError:
                        pass
            return None

        return LiveBridge(platform="ios", read_mem=_read_mem)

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
