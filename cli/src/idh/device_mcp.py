"""The CLI-owned MCP adapter over reusable, non-MCP application services."""
from __future__ import annotations

import copy
import json
from typing import Any

from . import __version__
from .application import ApplicationService
from .device_api import DeviceError
from .mcp_protocol import protocol_version
from .prompts import PromptStore

_CONFIRMATION = {"type": "boolean", "description": "CLI-local confirmation of the user's explicit state-changing request. Not sent to the phone."}


_MCP_PRETTY_THRESHOLD = 4096


def _validate_arguments_error(value: Any, schema: dict[str, Any], path: str = "$") -> str | None:
    """Validate the deliberately small schemas of our stable CLI tools with actionable errors."""
    kind = schema.get("type")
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
    compact = json.dumps(data, ensure_ascii=False)
    text = json.dumps(data, ensure_ascii=False, indent=2) if len(compact) > _MCP_PRETTY_THRESHOLD else compact
    return {"content": [{"type": "text", "text": text}],
            "structuredContent": data, "isError": error}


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
                result = {"protocolVersion": protocol_version(requested),
                          "serverInfo": {"name": "idh", "version": __version__},
                          "capabilities": {"tools": {"listChanged": False}},
                          "instructions": "Use idh_list_capabilities for the current device/process capability catalogue and idh_list_processes for actual bundleId/processGeneration. Before non-trivial reverse-engineering or forensic tasks, call idh_list_skills and read the matching playbook via idh_get_skill. Discovery and skill tools remain available when no Agent is online; call discovery again after an App starts. Execute device operations through idh_call_operation. State-changing operations require explicit allow_mutation=true; this confirmation is local to the CLI. No MCP is sent to the phone."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                # This list is deliberately stable even when Apps start/stop. Clients may cache it.
                result = {"tools": [self._process_tool(), *self._discovery_tools(), *self._workflow_tools(), *self._skill_tools()]}
            elif method == "tools/call":
                name, args = params.get("name"), params.get("arguments", {})
                if not isinstance(name, str) or not isinstance(args, dict):
                    return self._error(identity, -32602, "Invalid tool arguments")
                tool = next((t for t in [self._process_tool(), *self._discovery_tools(), *self._workflow_tools(), *self._skill_tools()]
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
                        result = mcp_result(self.application.invoke(args["operation"], args.get("arguments", {}),
                                            allow_mutation=args.get("allow_mutation", False)))
                    elif name in {"idh_process_snapshot", "idh_export_events"}:
                        forwarded = dict(args)
                        allow_mutation = forwarded.pop("allow_mutation", False)
                        result = mcp_result(self.application.execute(name, forwarded, allow_mutation=allow_mutation))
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
            {"name": "idh_list_capabilities", "description": "Discover the selected device's actual current operation catalogue. Re-run after Apps start/stop; no process operations are invented while offline. Prefer names=['op1','op2'] with detail='full' (or offset/limit paging) instead of fetching all 95 full schemas at once.",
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

    @staticmethod
    def _workflow_tools() -> list[dict[str, Any]]:
        return [
            {"name": "idh_process_snapshot", "description": "Read a generation-fenced process, diagnostics or complete settings snapshot through the shared application workflow. Not an atomic runtime snapshot. Note: section='process' returns get_stats where byCategory counts retained in-memory DHLogStore events (both built-in and dynamic hooks — dynamic hooks land in 'other'), which is distinct from list_hooks per-slot hit counts.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["bundleId", "processGeneration", "section"], "properties": {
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
        ]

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
