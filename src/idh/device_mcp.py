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


def _valid_arguments(value: Any, schema: dict[str, Any]) -> bool:
    """Validate the deliberately small schemas of our five stable CLI tools."""
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict) or any(k not in value for k in schema.get("required", [])):
            return False
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False and set(value) - set(properties):
            return False
        return all(k not in properties or _valid_arguments(v, properties[k]) for k, v in value.items())
    if kind == "array":
        if not isinstance(value, list) or len(value) < schema.get("minItems", 0):
            return False
        if schema.get("uniqueItems") and any(v in value[:i] for i, v in enumerate(value)):
            return False
        return all(_valid_arguments(v, schema.get("items", {})) for v in value)
    if kind == "string" and not isinstance(value, str):
        return False
    if kind == "boolean" and type(value) is not bool:
        return False
    if kind == "integer" and type(value) is not int:
        return False
    if "enum" in schema and value not in schema["enum"]:
        return False
    return not (("minimum" in schema and value < schema["minimum"])
                or ("maximum" in schema and value > schema["maximum"]))


def mcp_result(data: dict[str, Any], *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
            "structuredContent": data, "isError": error}


def mcp_error(error: DeviceError) -> dict[str, Any]:
    return mcp_result({"ok": False, "error": {"code": error.code, "message": error.message,
                       **({"details": error.details} if error.details is not None else {})}}, error=True)


def operation_tool(operation: dict[str, Any], *, confirmation: bool = True) -> dict[str, Any]:
    schema = copy.deepcopy(operation["inputSchema"])
    properties, required = dict(schema.get("properties", {})), list(schema.get("required", []))
    if operation["requiresProcess"]:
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
                if not _valid_arguments(args, tool["inputSchema"]):
                    return self._error(identity, -32602, "Invalid tool arguments")
                try:
                    if name == "idh_list_processes":
                        if args:
                            raise DeviceError("invalid_arguments", status=400)
                        result = mcp_result({"processes": [{**p.arguments(), "pid": p.pid} for p in self.application.targets()],
                                             "source": {"address": self.application.client.endpoint.base_url}})
                    elif name == "idh_list_capabilities":
                        if (set(args) - {"query", "detail"} or not isinstance(args.get("query", ""), str)
                                or args.get("detail", "summary") not in {"summary", "full"}):
                            raise DeviceError("invalid_arguments", status=400)
                        catalogue = self.application.discover()
                        needle = args.get("query", "").casefold()
                        operations = []
                        for operation in catalogue["operations"]:
                            if needle and needle not in (operation["name"] + " " + operation["description"]).casefold():
                                continue
                            value = {key: operation[key] for key in ("name", "description", "readOnly", "requiresProcess")}
                            if args.get("detail") == "full":
                                value["inputSchema"] = operation_tool(operation, confirmation=False)["inputSchema"]
                            operations.append(value)
                        result = mcp_result({**catalogue, "operations": operations,
                                             "count": len(operations), "detail": args.get("detail", "summary")})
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
            {"name": "idh_list_capabilities", "description": "Discover the selected device's actual current operation catalogue. Re-run after Apps start/stop; no process operations are invented while offline. Summary is bounded metadata; detail=full includes schemas with required process identity fields.",
             "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
                 "query": {"type": "string"}, "detail": {"type": "string", "enum": ["summary", "full"]}}},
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
            {"name": "idh_process_snapshot", "description": "Read a generation-fenced process, diagnostics or complete settings snapshot through the shared application workflow. Not an atomic runtime snapshot.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["bundleId", "processGeneration", "section"], "properties": {
                    "bundleId": {"type": "string"}, "processGeneration": {"type": "string"},
                    "section": {"type": "string", "enum": ["process", "diagnostics", "settings"]},
                    "board": {"type": "string", "enum": ["all", "general", "crypto", "file", "sys", "dump"]}}},
             "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}},
            {"name": "idh_export_events", "description": "Export the selected App's retention-limited stored archive to an atomic local JSON file. Shares fixed-boundary traversal and budgets; returns a path, hash, count and coverage, not unbounded raw data. Requires explicit local-file write confirmation.",
             "inputSchema": {"type": "object", "additionalProperties": False,
                "required": ["bundleId", "allow_mutation"], "properties": {
                    "bundleId": {"type": "string"}, "output": {"type": "string"},
                    "categories": {"type": "array", "uniqueItems": True, "minItems": 1,
                                   "items": {"type": "integer", "minimum": 0, "maximum": 8}},
                    "force": {"type": "boolean"}, "query": {"type": "string"},
                    "afterSeq": {"type": "integer", "minimum": 0}, "untilSeq": {"type": "integer", "minimum": 0},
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
