"""Standalone offline MCP stdio server exposing the shared `vmp_*` tools.

Used both for isolated AI-Agent closed-loop evaluation (e.g., driving Claude Code with
`--strict-mcp-config` without touching a live Host daemon) and as offline fallback when
no live Android/iOS device daemon is running.
"""
from __future__ import annotations

import json
import sys
from typing import Any

from .mcp_tools import VMP_TOOL_NAMES, dispatch_vmp_tool, vmp_tool_definitions

PROTOCOL_VERSION = "2024-11-05"


def handle_mcp_request(msg: Any) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "decrypthub-vmp-core", "version": "1.0.0"},
                "instructions": (
                    "DecryptHub PC-side VMP Analysis & Unicorn Emulation MCP Server. "
                    "Workflow: (1) vmp_analyze_binary to triage symbols, x30 dispatchers, br xN VMs, syscalls, "
                    "white-box LUTs; (2) vmp_disasm (modes: disasm/bytes/symbols/strings) to read ARM64 code, "
                    "relocated .data.rel.ro jump tables, and strings; (3) PREFER fast iterative dynamic probes "
                    "with vmp_emu_run (hook_pcs breakpoints + pointer deref to dump decrypted VM bytecode, "
                    "intermediate hashes, and host-bridge calls), vmp_emu_dispatch (opcode->handler map + "
                    "handlerDisasm), vmp_emu_diff, and vmp_probe_crypto over long mental execution of assembly; "
                    "(4) vmp_analyze_trace (vmp/slice/diff) to fold traces; "
                    "(5) write candidate Python script and verify 100% parity with vmp_verify_oracle."
                ),
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": vmp_tool_definitions()}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(name, str) or name not in VMP_TOOL_NAMES:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {name!r}"},
            }
        try:
            payload = dispatch_vmp_tool(name, args, bridge=None)
            is_err = payload.get("ok") is False
        except Exception as exc:  # noqa: BLE001
            payload = {"ok": False, "error": str(exc), "tool": name}
            is_err = True
        text = json.dumps(payload, ensure_ascii=False, indent=2)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_err,
            },
        }
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method!r}"}}


def serve_stdio() -> int:
    for name in ("stdin", "stdout", "stderr"):
        s = getattr(sys, name, None)
        if s is not None and hasattr(s, "reconfigure"):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = handle_mcp_request(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve_stdio())
