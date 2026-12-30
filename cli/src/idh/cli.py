from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import tempfile
import threading
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from . import __version__, connections
from .device_api import DEVICE_RPC_TIMEOUT_SECONDS, DeviceClient, DeviceError
from .application import ApplicationService
from .archive_export import export_archive_file
from .device_mcp import DeviceMCPServer
from .doctor import format_doctor_report, run_doctor
from .config import (
    clear_endpoints,
    config_path,
    load_saved_endpoints,
    load_selected,
    remove_endpoint,
    save_endpoint,
    save_selected,
)
from .gateway import (
    GatewayServer,
    TransparentProxy,
    inventory,
    is_mutating_tool,
    resolve_target,
    serve_stdio,
)
from .http_mcp import MCPHTTPClient, MCPTransportError

from .models import AppEndpoint
from .prompts import PromptStore, maybe_update_prompts
from .selfupdate import (
    check_for_update,
    detect_install_method,
    maybe_auto_update,
    run_upgrade,
)
from .settings import load_settings, update_settings
from .status import status
from .usbmux import resolve_endpoint

PROBE_TIMEOUT = 3.0


class UsageError(Exception):
    """The command line is missing a selector or a credential."""











def _device_client(endpoint: AppEndpoint, *, rpc_timeout: float | None = None) -> DeviceClient:
    if rpc_timeout is not None:
        return DeviceClient(resolve_endpoint(endpoint), rpc_timeout=rpc_timeout)
    return DeviceClient(resolve_endpoint(endpoint))


def _serve_device_session(endpoint: AppEndpoint) -> int:
    application = ApplicationService(_device_client(endpoint))
    serve_stdio(DeviceMCPServer(application).handle)
    return 0


def _use_ensure_ascii(args: argparse.Namespace | None = None) -> bool:
    if args is not None:
        explicit = getattr(args, "ensure_ascii", None)
        if explicit is not None:
            return bool(explicit)
    # On Windows non-TTY pipes (e.g. subprocess.run(..., text=True) with CP936/GBK),
    # pure ASCII JSON (\uXXXX escapes) prevents UnicodeDecodeError while remaining 100% identical to json.loads().
    try:
        is_tty = sys.stdout.isatty()
    except Exception:
        is_tty = False
    return sys.platform == "win32" and not is_tty


def _print_json(value: object, args: argparse.Namespace | None = None) -> None:
    print(json.dumps(value, ensure_ascii=_use_ensure_ascii(args), indent=2))


def _add_endpoint_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--endpoint",
        action="append",
        default=[],
        metavar="URL",
        help="add an HTTP endpoint manually; repeatable",
    )
    parser.add_argument("--no-saved", action="store_true", help="ignore addresses saved by idh connect for this run")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="idh", description="IOSDecryptHub connection & MCP gateway")
    parser.add_argument("--version", action="version", version=f"idh {__version__}")
    parser.add_argument(
        "--no-auto-update",
        action="store_true",
        help="disable auto-update for this run",
    )
    parser.add_argument(
        "--force-update",
        action="store_true",
        help="force an auto-update check for this run",
    )
    parser.add_argument(
        "--ensure-ascii",
        action="store_true",
        default=None,
        help="escape non-ASCII characters in JSON stdout (enabled by default on Windows non-TTY pipes)",
    )
    subparsers = parser.add_subparsers(dest="command")

    connect = subparsers.add_parser("connect", help="save and connect a device address")
    connect.add_argument("endpoint", nargs="?", help="device address (192.168.100.65:8088), usb, or usb:<udid>")
    connect.add_argument("--timeout", type=float, default=PROBE_TIMEOUT, help="HTTP probe timeout in seconds")
    connect.add_argument("--force", action="store_true", help="save the address even when the device is unreachable")
    connect.add_argument("--json", action="store_true", help="output JSON")

    disconnect = subparsers.add_parser("disconnect", help="remove a saved device address")
    disconnect.add_argument("endpoint", nargs="?", help="device address to remove")
    disconnect.add_argument("--all", action="store_true", help="remove all saved addresses")

    devices = subparsers.add_parser("devices", help="list saved devices and --endpoint targets")
    devices.add_argument("--json", action="store_true", help="output JSON")
    _add_endpoint_options(devices)

    reconnect = subparsers.add_parser("reconnect", help="re-probe a saved device and reconnect it")
    reconnect.add_argument("target", nargs="?", help="address or connection id; omit for the selected/only saved device")
    reconnect.add_argument("--timeout", type=float, default=5.0, help="HTTP probe timeout in seconds")
    reconnect.add_argument("--json", action="store_true", help="output JSON")

    inventory_parser = subparsers.add_parser("status", help="read-only connection and live App facts for desktop Agents")
    inventory_parser.add_argument("--target", help="optional target_id / address to narrow status output")
    inventory_parser.add_argument("--json", action="store_true")
    inventory_parser.add_argument("--timeout", type=float, default=PROBE_TIMEOUT)
    _add_endpoint_options(inventory_parser)

    tools = subparsers.add_parser("tools", help="discover actual device capabilities or independent TrollStore tools")
    tools.add_argument("--target", help="current target_id returned by status or devices")
    tools.add_argument("--bundle-id", "--process", dest="bundle_id", help="explicitly inspect capabilities of an online App bundle")
    tools.add_argument("--process-generation", help="exact observed process generation")
    tools.add_argument("--json", action="store_true")
    tools.add_argument("--full", action="store_true", help="print the complete capability schemas as JSON")
    _add_endpoint_options(tools)

    mcp = subparsers.add_parser("mcp", help="provide CLI-owned MCP over IDH application services")
    mcp.add_argument("--target", help="select a device connection or independent TrollStore app")
    mcp.add_argument("--device-session", action="store_true", help="use exactly one explicit device API endpoint")
    _add_endpoint_options(mcp)

    call = subparsers.add_parser("call", help="execute a domain operation on the selected device")
    call.add_argument("target", nargs="?", help="address, connection id, or app bundle; omit with one online connection")
    call.add_argument("tool_name", nargs="?", help="domain operation name (TrollStore: its MCP tool name)")
    call.add_argument("--target", dest="target_flag", help="explicit device target_id / address (same syntax as `idh tools --target`)")
    call.add_argument("--arguments", default="{}", metavar="JSON", help="operation arguments as a JSON object")
    call.add_argument("--allow-mutation", action="store_true", help="allow tools that mutate remote state")
    call.add_argument("--json", action="store_true", help="output the domain result (or independent TrollStore MCP result)")
    call.add_argument("--ensure-ascii", action="store_true", default=argparse.SUPPRESS, help="escape non-ASCII characters in JSON stdout (auto on Windows pipes)")
    call.add_argument("--bundle-id", help="select an application on the device")
    call.add_argument("--process-generation", help="exact observed process generation")
    call.add_argument("--wait", action="store_true", help="after relaunch_app, wait for the new process generation to register")
    call.add_argument("--wait-timeout", type=float, default=15.0, help="seconds to wait when --wait is set (default: 15)")
    call.add_argument("--timeout", type=float, default=None, help="override device RPC timeout in seconds (1..120)")
    _add_endpoint_options(call)

    export = subparsers.add_parser("export", help="export retained events to a local JSON file")
    export.add_argument("target", nargs="?", help="target_id from `idh devices`; omit with a single online device")
    export.add_argument("--bundle-id", help="App bundle for stored device archives; no live Agent is required")
    export.add_argument("--output", "-o", metavar="PATH", help="output path (default: timestamped file in the current directory)")
    export.add_argument("--force", action="store_true", help="replace an existing output file")
    export.add_argument(
        "--category",
        choices=("all", "digest", "hmac", "sym", "asym", "file", "sys", "net", "keychain", "other"),
        default="all",
        help="event category (default: all)",
    )
    export.add_argument("--query", default="", help="keyword filter")
    export.add_argument("--after-seq", type=int, default=0, help="export events after this seq")
    export.add_argument("--until-seq", type=int, help="inclusive upper seq bound")
    export.add_argument("--since-ts-ms", type=int, help="minimum event timestamp in epoch milliseconds")
    export.add_argument("--until-ts-ms", type=int, help="maximum event timestamp in epoch milliseconds")
    export.add_argument("--page-size", type=int, default=10, help="TrollStore page size (1-100); stored device archive traversal uses bounded native pages")
    export.add_argument(
        "--max-blob-bytes",
        type=int,
        default=64 * 1024,
        help="TrollStore process-export field budget; stored device archives preserve recorded fields",
    )
    export.add_argument("--include-dumps", action="store_true", help="include hexdumps in addition to hex")
    _add_endpoint_options(export)

    update = subparsers.add_parser("update", help="check for and upgrade idh to the latest version")
    update.add_argument("--check-only", action="store_true", help="only check the latest PyPI version, do not upgrade")
    update.add_argument("--yes", "-y", action="store_true", help="upgrade without confirmation")

    settings = subparsers.add_parser("settings", help="view or change idh settings")
    settings.add_argument("--json", action="store_true", help="output settings as JSON")
    settings.add_argument("--auto-update", choices=("on", "off"), help="enable/disable automatic idh updates")
    settings.add_argument("--update-interval", type=float, metavar="SECONDS", help="seconds between auto-update checks")
    settings.add_argument("--prompt-interval", type=float, metavar="SECONDS", help="seconds between prompt/skill refreshes")
    settings.add_argument("--prompt-registry", metavar="URL", help="prompt/skill registry index URL")

    doctor = subparsers.add_parser("doctor", help="diagnose local runtime, USB, device contract, and MCP readiness")
    doctor.add_argument("--json", action="store_true", help="output diagnostics as JSON")
    doctor.add_argument("--check-update", action="store_true", help="query PyPI live for the latest idh version")
    doctor.add_argument("--timeout", type=float, default=PROBE_TIMEOUT, help="HTTP/USB probe timeout in seconds")
    _add_endpoint_options(doctor)

    skills = subparsers.add_parser("skills", help="list or read bundled/hot-updated reverse-engineering skills")
    skills.add_argument("name", nargs="?", help="skill name to print; omit to list all skills")
    skills.add_argument("--json", action="store_true", help="output skills as JSON")

    dump_mem = subparsers.add_parser("dump-memory", help="stream process memory in chunks to a local binary file")
    dump_mem.add_argument("address", help="start address in hex or decimal (e.g. 0x109229d80)")
    dump_mem.add_argument("size", type=int, help="number of bytes to dump (up to 512MB)")
    dump_mem.add_argument("--output", "-o", required=True, metavar="PATH", help="local output file path")
    dump_mem.add_argument("--force", action="store_true", help="replace an existing output file")
    dump_mem.add_argument("--target", help="device target_id / address")
    dump_mem.add_argument("--bundle-id", help="target App bundle ID")
    dump_mem.add_argument("--process-generation", help="exact observed process generation")
    dump_mem.add_argument("--chunk-size", type=int, default=262144, help="bytes per read_memory chunk (default 262144)")
    dump_mem.add_argument("--json", action="store_true", help="output metadata as JSON")
    _add_endpoint_options(dump_mem)

    pull_file = subparsers.add_parser("pull-file", help="download a sandbox file (e.g. objc_export_data output) to host")
    pull_file.add_argument("remote_path", help="relative sandbox path (Documents/Library/tmp/...)")
    pull_file.add_argument("--output", "-o", required=True, metavar="PATH", help="local output file path")
    pull_file.add_argument("--force", action="store_true", help="replace an existing output file")
    pull_file.add_argument("--target", help="device target_id / address")
    pull_file.add_argument("--bundle-id", help="target App bundle ID")
    pull_file.add_argument("--process-generation", help="exact observed process generation")
    pull_file.add_argument("--chunk-size", type=int, default=262144, help="bytes per read_file chunk (default 262144, max 1048576)")
    pull_file.add_argument("--json", action="store_true", help="output metadata as JSON")
    _add_endpoint_options(pull_file)

    pull_img = subparsers.add_parser("pull-image", help="stream a loaded Mach-O image's __TEXT region to host")
    pull_img.add_argument("image", nargs="?", default="main", help="loaded image name/substring (default: main executable)")
    pull_img.add_argument("--output", "-o", required=True, metavar="PATH", help="local output file path")
    pull_img.add_argument("--offset", type=int, default=0, help="optional byte offset into the image __TEXT region (default: 0)")
    pull_img.add_argument("--size", type=int, help="optional byte length override (defaults to remaining image text_size)")
    pull_img.add_argument("--force", action="store_true", help="replace an existing output file")
    pull_img.add_argument("--target", help="device target_id / address")
    pull_img.add_argument("--bundle-id", help="target App bundle ID")
    pull_img.add_argument("--process-generation", help="exact observed process generation")
    pull_img.add_argument("--chunk-size", type=int, default=262144, help="bytes per read_memory chunk (default 262144)")
    pull_img.add_argument("--json", action="store_true", help="output metadata as JSON")
    _add_endpoint_options(pull_img)

    pull_trace = subparsers.add_parser("pull-trace", help="stream all pages of a completed live/control QBDI trace to a local JSONL file")
    pull_trace.add_argument("trace_id", help="completed traceId from trace_live_arm / trace_control_arm")
    pull_trace.add_argument("--output", "-o", required=True, metavar="PATH", help="local output JSONL path")
    pull_trace.add_argument("--force", action="store_true", help="replace an existing output file")
    pull_trace.add_argument("--page-size", type=int, default=512, help="instructions per trace_live_read page (default 512, max 1024)")
    pull_trace.add_argument("--target", help="device target_id / address")
    pull_trace.add_argument("--bundle-id", help="target App bundle ID")
    pull_trace.add_argument("--process-generation", help="exact observed process generation")
    pull_trace.add_argument("--json", action="store_true", help="output metadata as JSON")
    _add_endpoint_options(pull_trace)

    analyze_trace = subparsers.add_parser("analyze-trace", help="run local PC-side VMP analysis (dispatcher/LUT, memory-aware backward slice, or diff) on a pulled trace")
    analyze_trace.add_argument("path", help="local trace JSONL/JSON path")
    analyze_trace.add_argument("--mode", choices=["vmp", "slice", "diff"], default="vmp", help="analysis mode (default: vmp)")
    analyze_trace.add_argument("--other", dest="other_path", help="second trace path for --mode diff")
    analyze_trace.add_argument("--register", help="seed register (x0..x30/w0..w30/sp) for --mode slice")
    analyze_trace.add_argument("--mem-addr", help="seed memory address (hex) for --mode slice")
    analyze_trace.add_argument("--mem-size", type=int, default=8, help="seed memory byte width for --mode slice (default 8)")
    analyze_trace.add_argument("--before-seq", type=int, help="upper sequence bound for --mode slice")
    analyze_trace.add_argument("--max-scan", type=int, default=16384, help="max backward instructions scanned in --mode slice")
    analyze_trace.add_argument("--include-address-deps", action="store_true", help="also taint memory base/index registers in --mode slice")
    analyze_trace.add_argument("--track-simd", action="store_true", help="also propagate taint through NEON/ARMv8-crypto vector registers (v0..v31/q0..q31)")

    analyze_bin = subparsers.add_parser("analyze-binary", help="run local PC-side offline ELF/Mach-O VMP & crypto static indexer (x30 dispatchers, white-box LUTs, syscalls)")
    analyze_bin.add_argument("path", help="local Mach-O or ELF ARM64 binary path")

    emu_run = subparsers.add_parser("emu-run", help="execute an ARM64 function offline in Unicorn with optional VMP trace & live AES key-schedule scanning")
    emu_run.add_argument("path", help="local Mach-O or ELF ARM64 binary path")
    emu_run.add_argument("target", help="symbol name or hex address to invoke")
    emu_run.add_argument("--args", default="[]", help="JSON list of integer register args x0..x7 (default [])")
    emu_run.add_argument("--max-insns", type=int, default=2000000, help="instruction budget (default 2000000)")
    emu_run.add_argument("--trace-out", help="optional JSONL output path to save executed instructions (+ memory accesses)")
    emu_run.add_argument("--record-mem", action="store_true", help="record memory reads/writes in --trace-out")
    emu_run.add_argument("--tracer-pid", type=int, default=0, help="synthetic TracerPid returned by /proc/self/status")
    return parser


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    values = list(argv)
    if values and values[0] == "--devices":
        return ["devices", *values[1:]]
    return values


def _print_inventory(data: dict[str, object]) -> None:
    devices = data.get("devices", [])
    if not devices:
        print("no saved or specified IOSDecryptHub devices")
        print("run: idh connect <device IP>:8088")
        return
    online_count = 0
    total = 0
    for device in devices:
        print(f"{device['name']}")
        for app in device["apps"]:
            total += 1
            status = app["properties"].get("status", "unknown")
            online = status == "online"
            online_count += 1 if online else 0
            flag = "✓" if online else "✗"
            print(f"  [{app['index']}] {flag} {app['app']}  {app['device']}:{app['port']}")
            print(f"      target: {app['id']}")
            if app.get("kind") == "device":
                print(f"      Device API: {app.get('deviceApi')}")
                print("      MCP: provided by CLI (idh mcp)")
            else:
                print(f"      MCP: {app['mcp']}")
    print(f"\n{online_count}/{total} online")


def _run_connect(args: argparse.Namespace) -> int:
    if not args.endpoint:
        endpoints = load_saved_endpoints()
        data = inventory(endpoints)
        if args.json:
            _print_json(data, args)
        else:
            print(f"config: {config_path()}")
            _print_inventory(data)
        return 0
    try:
        if args.endpoint == "usb" or args.endpoint.startswith("usb:"):
            endpoint = connections.pick_usb_endpoint(args.endpoint[4:] or None)
        else:
            endpoint = AppEndpoint.from_url(args.endpoint)
    except ValueError as exc:
        print(f"idh: {exc}", file=sys.stderr)
        return 2
    probed = connections.probe_endpoint(resolve_endpoint(endpoint), timeout=max(0.1, args.timeout))
    online = probed.properties.get("status") == "online"
    if not online and not args.force:
        if probed.properties.get("error") == "contract_mismatch":
            req_raw = probed.properties.get("required_contract_json") or "{}"
            obs_raw = probed.properties.get("observed_contract_json") or "{}"
            try:
                req = json.loads(req_raw)
            except json.JSONDecodeError:
                req = {}
            try:
                obs = json.loads(obs_raw)
            except json.JSONDecodeError:
                obs = {}
            print(
                f"idh: CONTRACT_MISMATCH on {endpoint.base_url} "
                f"(required contract={req.get('contractVersion')}, observed={obs.get('contractVersion')}); "
                "update IOSDecryptHub on iPhone and run `idh update` on desktop together",
                file=sys.stderr,
            )
            return 1
        print(
            f"idh: cannot reach {endpoint.base_url}; make sure the target app is running, or use --force to save",
            file=sys.stderr,
        )
        return 1
    added = save_endpoint(probed)
    result = {
        "saved": True,
        "added": added,
        "config": str(config_path()),
        "endpoint": probed.as_dict(),
    }
    if args.json:
        _print_json(result, args)
    else:
        state = "connected and saved" if online else "device unreachable, saved anyway"
        duplicate = " (already exists)" if not added else ""
        print(f"{state}{duplicate}: {endpoint.base_url}")
        if online and probed.kind == "device":
            print(f"  Device: idhjd  apps {probed.properties.get('app_count', '0')}")
            print(f"  Device API: {probed.device_url}")
            print("  MCP: provided by CLI (idh mcp)")
        elif online:
            print(f"  App: {probed.app_name}  {probed.bundle_id or '-'}")
            print(f"  MCP: {probed.connection_id}")
    return 0


def _run_disconnect(args: argparse.Namespace) -> int:
    if args.all:
        count = clear_endpoints()
        print(f"removed {count} saved connection(s)")
        return 0
    if not args.endpoint:
        print("idh: disconnect needs an address, or use --all", file=sys.stderr)
        return 2
    selected = load_selected()
    selected_entry = next((e for e in connections.saved_devices() if e.connection_id == selected), None)
    removed_selection = selected_entry is not None and connections.address_matches(selected_entry, args.endpoint)
    try:
        removed = remove_endpoint(args.endpoint)
    except ValueError as exc:
        print(f"idh: {exc}", file=sys.stderr)
        return 2
    if not removed:
        print(f"idh: no saved connection found: {args.endpoint}", file=sys.stderr)
        return 1
    # 删掉的正是当前选中：指针交给剩下的第一台设备，否则 `idh reconnect` 无参数时会指向已删除的地址
    if removed_selection:
        remaining = next(iter(connections.saved_devices()), None)
        save_selected(remaining.connection_id if remaining else "")
    print(f"removed: {AppEndpoint.from_url(args.endpoint).base_url}")
    return 0



def _run_reconnect(args: argparse.Namespace) -> int:
    entry = connections.resolve_saved_device(args.target, command="reconnect")
    probed = connections.reconnect_endpoint(entry, timeout=max(0.1, args.timeout))
    online = probed.properties.get("status") == "online"
    app_count = probed.properties.get("app_count")
    result = {
        "ok": online,
        "online": online,
        "id": probed.connection_id,
        "address": probed.base_url,
        "kind": probed.kind,
        "apps": int(app_count) if isinstance(app_count, str) and app_count.isdigit() else None,
        "moved_from": entry.connection_id if entry.connection_id != probed.connection_id else None,
        # 连接层失败时 probe 不带 error 字段（只有 invalid_stats 那类才带），这里给个确切原因
        "error": probed.properties.get("error") or (None if online else "unreachable"),
    }
    if args.json:
        _print_json(result, args)
    elif online:
        apps = f"  apps {result['apps']}" if result["apps"] is not None else ""
        moved = f" (moved from {result['moved_from']})" if result["moved_from"] else ""
        print(f"reconnected: {probed.base_url}{moved}{apps}")
        if probed.kind == "device":
            print(f"  Device API: {probed.device_url}")
            print("  MCP: provided by CLI (idh mcp)")
        else:
            print(f"  MCP: {probed.connection_id}")
    else:
        reason = result["error"] or "unreachable"
        if reason == "contract_mismatch":
            print(
                f"idh: CONTRACT_MISMATCH on {entry.base_url}: update IOSDecryptHub on iPhone and run `idh update` on desktop together",
                file=sys.stderr,
            )
        else:
            print(f"idh: device still unreachable: {entry.base_url} ({reason})", file=sys.stderr)
    return 0 if online else 1


def _run_devices(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    data = inventory(endpoints)
    available = connections.usb_available(endpoints)
    if args.json:
        if available:
            data["usb_available"] = available
        _print_json(data, args)
    else:
        _print_inventory(data)
        for device in available:
            print(f"  [usb] {device['udid']}  (connect: idh connect usb:{device['udid']})")
    return 0


def _run_status(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    if getattr(args, "target", None):
        try:
            endpoints = [connections.resolve_device(endpoints, args.target, command="status")]
        except SystemExit as exc:
            print(str(exc), file=sys.stderr)
            return 1
    _print_json(status(endpoints, timeout=args.timeout), args)
    return 0


def _run_tools(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="tools")
        if endpoint.kind == "device":
            result = ApplicationService(_device_client(endpoint)).discover(
                bundle_id=getattr(args, "bundle_id", None),
                process_generation=getattr(args, "process_generation", None),
            )
        else:
            # Independent TrollStore product transport, not a jailbreak fallback.
            client = MCPHTTPClient(endpoint, timeout=10.0)
            client.ensure_initialized()
            response = client.send({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            result = response.get("result") if isinstance(response, dict) and "error" not in response else None
            if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
                raise UsageError("invalid tools/list response")
        if args.json or args.full:
            _print_json(result, args)
        else:
            operations = result.get("operations", result.get("tools", []))
            processes = result.get("processes", [])
            proc_ops = sum(1 for op in operations if op.get("requiresProcess"))
            dev_ops = len(operations) - proc_ops
            if endpoint.kind == "device":
                print(
                    f"{len(operations)} capabilities ({dev_ops} device + {proc_ops} process · "
                    f"{len(processes)} online app(s)) · MCP provider: CLI"
                )
                if not processes:
                    print("  note: no online App Agent detected; open an enabled app or pass --bundle-id to inspect process tools")
            else:
                print(f"{len(operations)} capabilities · MCP provider: CLI")
            for operation in operations:
                access = "read" if operation.get("readOnly", operation.get("annotations", {}).get("readOnlyHint")) else "write"
                description = " ".join(str(operation.get("description", "")).split())
                if len(description) > 100:
                    description = description[:97] + "..."
                print(f"  {operation['name']} [{access}]  {description}")
            print("\nComplete parameters and machine output: idh tools --json (or --full)")
            if result.get("unavailableProcesses"):
                print(f"{len(result['unavailableProcesses'])} process catalogue(s) unavailable; see --json")
        return 0
    except UsageError as error:
        print(str(error), file=sys.stderr)
        return 2
    except (SystemExit, MCPTransportError, DeviceError) as error:
        print(f"idh: {error}", file=sys.stderr)
        return 1


def _run_mcp(args: argparse.Namespace) -> int:
    if args.device_session:
        return _run_device_session_mcp(args)
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    if not endpoints:
        print(
            "idh: no devices; run idh connect <device IP>:8088 or pass --endpoint",
            file=sys.stderr,
        )
        return 2
    try:
        if args.target:
            endpoint = connections.resolve_device(endpoints, args.target, command="mcp")
        else:
            checked = connections.probed_endpoints(endpoints)
            online = [item for item in checked if item.properties.get("status") == "online"]
            if len(online) == 1:
                endpoint = online[0]
            elif not online and len(checked) == 1 and checked[0].kind == "device":
                # A known device may reconnect later. The CLI's fixed MCP interface
                # is independent of daemon liveness and must not become an app proxy.
                endpoint = checked[0]
            elif any(item.kind == "device" for item in checked):
                print(
                    "idh: more than one connection is online; pass an address or connection id",
                    file=sys.stderr,
                )
                return 2
            else:
                handler = GatewayServer(lambda: endpoints).handle
                serve_stdio(handler)
                return 0
    except (SystemExit, UsageError) as exc:
        print(str(exc), file=sys.stderr)
        return 2 if isinstance(exc, UsageError) else 1
    if endpoint.kind == "device":
        return _serve_device_session(endpoint)
    print(f"idh: proxying to {endpoint.base_url} ({endpoint.app_name})", file=sys.stderr)
    serve_stdio(TransparentProxy(lambda: endpoints, endpoint.key).handle)
    return 0


def _run_device_session_mcp(args: argparse.Namespace) -> int:
    if args.target or len(args.endpoint) != 1:
        print("idh: --device-session requires exactly one --endpoint and no --target", file=sys.stderr)
        return 2
    try:
        endpoint = AppEndpoint.from_url(args.endpoint[0])
    except ValueError:
        print("idh: invalid device-session endpoint", file=sys.stderr)
        return 2
    return _serve_device_session(endpoint)


def _run_call(args: argparse.Namespace) -> int:
    try:
        tool_arguments = json.loads(args.arguments)
    except json.JSONDecodeError as exc:
        print(f"idh: --arguments is not valid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(tool_arguments, dict):
        print("idh: --arguments must be a JSON object", file=sys.stderr)
        return 2
    if getattr(args, "target_flag", None):
        if args.tool_name is None and args.target:
            args.tool_name = args.target
            args.target = args.target_flag
        elif args.target is None:
            args.target = args.target_flag
        else:
            print("idh: specify target either positionally or with --target, not both", file=sys.stderr)
            return 2
    elif args.tool_name is None and args.target:
        args.tool_name = args.target
        args.target = None
    if not args.tool_name:
        print("idh: call needs a tool name", file=sys.stderr)
        return 2

    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="call")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if is_mutating_tool(args.tool_name) and not args.allow_mutation:
        print(
            f"idh: tool {args.tool_name} mutates remote state; pass --allow-mutation to confirm",
            file=sys.stderr,
        )
        return 2
    if endpoint.kind == "device":
        try:
            if args.bundle_id:
                tool_arguments["bundleId"] = args.bundle_id
            if args.process_generation:
                tool_arguments["processGeneration"] = args.process_generation
            rpc_timeout: float | None = getattr(args, "timeout", None)
            if rpc_timeout is not None:
                rpc_timeout = max(1.0, min(120.0, float(rpc_timeout)))
            elif getattr(args, "wait", False) and float(getattr(args, "wait_timeout", 15.0)) > DEVICE_RPC_TIMEOUT_SECONDS:
                rpc_timeout = min(120.0, float(args.wait_timeout))
            client = _device_client(endpoint, rpc_timeout=rpc_timeout) if rpc_timeout is not None else _device_client(endpoint)
            service = ApplicationService(client)
            canonical_host_op = args.tool_name[4:] if args.tool_name.startswith("idh_") else args.tool_name
            if canonical_host_op in {"quick_triage", "batch_operations", "read_memory_chain",
                                     "list_capabilities", "list_processes"}:
                bundle_arg = tool_arguments.get("bundleId") or tool_arguments.get("bundle_id")
                gen_arg = tool_arguments.get("processGeneration") or tool_arguments.get("process_generation")
                if canonical_host_op == "list_processes":
                    targets = service.targets()
                    result = {
                        "ok": True,
                        "processes": [
                            {
                                "bundleId": t.bundle_id,
                                "pid": t.pid,
                                "processGeneration": t.generation,
                            }
                            for t in targets
                        ],
                    }
                elif canonical_host_op == "list_capabilities":
                    target = service.select_process(bundle_arg, gen_arg) if (bundle_arg or gen_arg) else None
                    result = service.catalogue(target)
                elif canonical_host_op == "quick_triage":
                    result = service.quick_triage(
                        bundle_id=bundle_arg,
                        generation=gen_arg,
                    )
                elif canonical_host_op == "read_memory_chain":
                    addr_arg = tool_arguments.get("address")
                    if addr_arg is None and tool_arguments.get("image"):
                        img_name = str(tool_arguments["image"])
                        img_off = tool_arguments.get("image_offset")
                        addr_arg = f"{img_name}+{img_off}" if img_off is not None else img_name
                    strip_pac_arg = tool_arguments.get(
                        "stripPac",
                        tool_arguments.get("strip_pac", True),
                    )
                    result = service.read_memory_chain(
                        addr_arg,
                        offsets=tool_arguments.get("offsets"),
                        size=tool_arguments.get("size", 64),
                        strip_pac=strip_pac_arg,
                        bundle_id=bundle_arg,
                        generation=gen_arg,
                    )
                else:
                    result = service.batch_operations(
                        steps=tool_arguments.get("steps"),
                        bundle_id=bundle_arg,
                        generation=gen_arg,
                        allow_mutation=(args.allow_mutation is True or tool_arguments.get("allow_mutation") is True),
                        stop_on_error=bool(tool_arguments.get("stop_on_error", True)),
                        resolve_unique_process=True,
                    )
                _print_json(result, args)
                return 0
            if canonical_host_op in {"pull_sandbox_file", "dump_memory_to_file", "pull_image"}:
                cli_map = {
                    "pull_sandbox_file": "idh pull-file <remote_path> -o <output>",
                    "dump_memory_to_file": "idh dump-memory <address> <size> -o <output>",
                    "pull_image": "idh pull-image [image] -o <output>",
                }
                raise DeviceError(
                    "use_cli_subcommand",
                    f"'{args.tool_name}' is a host file-streaming workflow; use `{cli_map[canonical_host_op]}`",
                )
            prior_generations: set[str] = set()
            if getattr(args, "wait", False) and args.tool_name == "relaunch_app":
                bundle_for_wait = tool_arguments.get("bundleId")
                if isinstance(bundle_for_wait, str) and bundle_for_wait:
                    with contextlib.suppress(DeviceError):
                        prior_generations = {
                            t.generation for t in service.targets() if t.bundle_id == bundle_for_wait
                        }
            result = service.execute(
                args.tool_name, tool_arguments, allow_mutation=args.allow_mutation,
                resolve_unique_process=True)
            if getattr(args, "wait", False) and args.tool_name == "relaunch_app":
                bundle_for_wait = tool_arguments.get("bundleId")
                if isinstance(bundle_for_wait, str) and bundle_for_wait and isinstance(result, dict):
                    result = dict(result)
                    result["waited"] = service.wait_for_process(
                        bundle_for_wait,
                        previous_generations=prior_generations,
                        timeout=getattr(args, "wait_timeout", 15.0),
                    )
        except DeviceError as error:
            value = {"ok": False, "error": {"code": error.code, "message": error.message,
                     **({"details": error.details} if error.details is not None else {})}}
            if args.json:
                _print_json(value, args)
            else:
                print(f"idh: {error.code}: {error.message}", file=sys.stderr)
            return 2 if error.code == "mutation_confirmation_required" else 1
        _print_json(result, args)
        return 0
    try:
        client = MCPHTTPClient(endpoint)
        client.ensure_initialized()
        response = client.send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": args.tool_name, "arguments": tool_arguments},
            }
        )
    except UsageError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except MCPTransportError as exc:
        print(f"idh: {exc}", file=sys.stderr)
        return 1
    if isinstance(response, dict) and "error" in response:
        print(f"idh: remote MCP error: {json.dumps(response['error'], ensure_ascii=False)}", file=sys.stderr)
        return 1
    result = response.get("result", {}) if isinstance(response, dict) else {}
    if args.json:
        _print_json(result, args)
    else:
        content = result.get("content", []) if isinstance(result, dict) else []
        texts = [item.get("text") for item in content if isinstance(item, dict) and item.get("text")]
        if texts:
            print("\n".join(texts))
        else:
            _print_json(result, args)
    return 1 if isinstance(result, dict) and result.get("isError") else 0


def _export_page(client: MCPHTTPClient, arguments: dict[str, object], request_id: int) -> dict[str, object]:
    response = client.send(
        {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {"name": "export_events", "arguments": arguments},
        }
    )
    if not isinstance(response, dict):
        raise TypeError("remote export_events returned no valid response")
    if "error" in response:
        raise ValueError(f"remote MCP error: {json.dumps(response['error'], ensure_ascii=False)}")
    result = response.get("result")
    if not isinstance(result, dict):
        raise TypeError("remote export_events response is missing result")
    if result.get("isError"):
        content = result.get("content")
        if isinstance(content, list):
            messages = [
                item.get("text")
                for item in content
                if isinstance(item, dict) and isinstance(item.get("text"), str)
            ]
            if messages:
                raise ValueError("; ".join(messages))
        raise ValueError("remote export_events failed")
    structured = result.get("structuredContent")
    if not isinstance(structured, dict):
        raise TypeError("remote export_events returned no structuredContent; update IOSDecryptHub")
    if not isinstance(structured.get("events"), list) or not isinstance(structured.get("cursor"), dict):
        raise TypeError("remote export_events returned an invalid page")
    return structured


def _safe_filename_part(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in ".-_" else "_" for char in value)
    return cleaned.strip("._") or "app"


def _run_export(args: argparse.Namespace) -> int:
    if args.after_seq < 0 or (args.until_seq is not None and args.until_seq < 0):
        print("idh: --after-seq and --until-seq must be >= 0", file=sys.stderr)
        return 2
    if not 1 <= args.page_size <= 100:
        print("idh: --page-size must be between 1 and 100", file=sys.stderr)
        return 2
    if not 0 <= args.max_blob_bytes <= 1024 * 1024:
        print("idh: --max-blob-bytes must be between 0 and 1048576", file=sys.stderr)
        return 2

    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="export")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if endpoint.kind == "device":
        try:
            app = ApplicationService(_device_client(endpoint))
            bundle = args.bundle_id or app.select_process().bundle_id
            if args.max_blob_bytes != 64 * 1024 or args.include_dumps:
                raise DeviceError("process_export_option", "Stored archives preserve recorded fields. Use call export_events for process-specific blob/dump options", status=400)
            categories = None if args.category == "all" else [["digest", "hmac", "sym", "asym", "file", "sys", "net", "keychain", "other"].index(args.category)]
            result = export_archive_file(app, bundle, output=args.output, categories=categories,
                force=args.force, query=args.query, after_seq=args.after_seq, until_seq=args.until_seq,
                since_ts_ms=args.since_ts_ms, until_ts_ms=args.until_ts_ms)
            _print_json(result, args)
            return 0
        except DeviceError as error:
            print(f"idh: {error.code}: {error.message}", file=sys.stderr)
            return 1

    if args.output:
        output = Path(args.output).expanduser().resolve()
    else:
        identity = endpoint.bundle_id or endpoint.app_name
        stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")
        output = (Path.cwd() / f"idh-events-{_safe_filename_part(identity)}-{stamp}.json").resolve()
    if output.exists() and not args.force:
        print(f"idh: output already exists: {output} (use --force to replace)", file=sys.stderr)
        return 2

    arguments: dict[str, object] = {
        "category": args.category,
        "after_seq": args.after_seq,
        "limit": args.page_size,
        "max_blob_bytes": args.max_blob_bytes,
        "include_dumps": args.include_dumps,
    }
    if args.query:
        arguments["query"] = args.query
    if args.until_seq is not None:
        arguments["until_seq"] = args.until_seq
    if args.since_ts_ms is not None:
        arguments["since_ts_ms"] = args.since_ts_ms
    if args.until_ts_ms is not None:
        arguments["until_ts_ms"] = args.until_ts_ms

    temp_path: Path | None = None
    try:
        client = MCPHTTPClient(endpoint, timeout=30.0)
        client.ensure_initialized()
        page = _export_page(client, arguments, 1)
        cursor = page["cursor"]
        snapshot_until = cursor.get("snapshot_until_seq")
        if not isinstance(snapshot_until, int):
            raise TypeError("remote export_events cursor is missing snapshot_until_seq")
        arguments["until_seq"] = snapshot_until

        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as temp:
            temp_path = Path(temp.name)
            metadata = {
                "format": "iosdecrypthub.export.v1",
                "exported_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                "source": endpoint.as_dict(),
                "server_version": page.get("server_version"),
                "process": page.get("process", {}),
                "start_after_seq": args.after_seq,
                "snapshot_until_seq": snapshot_until,
                "filters": {
                    key: value
                    for key, value in arguments.items()
                    if key not in {"after_seq", "until_seq", "limit"}
                },
                "retention_note": page.get("retention_note"),
                "sensitive_data_warning": page.get("sensitive_data_warning"),
            }
            prefix = json.dumps(metadata, ensure_ascii=False, indent=2).rstrip()
            temp.write(prefix[:-1])
            temp.write(',\n  "events": [\n')

            count = 0
            first_event = True
            request_id = 2
            previous_after = args.after_seq
            while True:
                events = page["events"]
                for event in events:
                    if not isinstance(event, dict):
                        raise TypeError("remote export_events page contains a non-object event")
                    if not first_event:
                        temp.write(",\n")
                    temp.write("    ")
                    temp.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")))
                    first_event = False
                    count += 1

                cursor = page["cursor"]
                if not cursor.get("has_more"):
                    break
                next_after = cursor.get("next_after_seq")
                if not isinstance(next_after, int) or next_after <= previous_after:
                    raise ValueError("remote export_events cursor did not advance")
                if cursor.get("snapshot_until_seq") != snapshot_until:
                    raise ValueError("remote export_events changed snapshot_until_seq during paging")
                previous_after = next_after
                arguments["after_seq"] = next_after
                page = _export_page(client, arguments, request_id)
                request_id += 1

            temp.write(f'\n  ],\n  "count": {count}\n}}\n')
            temp.flush()
            os.fsync(temp.fileno())
        if output.exists() and not args.force:
            raise FileExistsError(f"output appeared during export: {output} (use --force to replace)")
        os.replace(temp_path, output)
    except (MCPTransportError, OSError, TypeError, ValueError) as exc:
        if temp_path is not None:
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
        print(f"idh: export failed: {exc}", file=sys.stderr)
        return 1

    print(f"exported {count} event(s) from {endpoint.app_name} to {output}")
    print("warning: the file may contain keys, plaintext, ciphertext, tokens, and request data", file=sys.stderr)
    return 0


def _run_update(args: argparse.Namespace) -> int:
    info = check_for_update()
    current = info["current"]
    latest = info["latest"]
    core_cur = info.get("core_current")
    core_latest = info.get("core_latest")
    cli_avail = bool(info.get("update_available"))
    core_avail = bool(info.get("core_update_available"))
    if not latest and not core_latest:
        print("idh: cannot check the latest PyPI version (network unreachable)", file=sys.stderr)
        return 1
    if not (cli_avail or core_avail):
        core_note = f", decrypthub-vmp-core {core_cur}" if core_cur else ""
        print(f"idh is already up to date ({current}{core_note})")
        return 0
    if cli_avail:
        print(f"new version available: {current} -> {latest}")
    if core_avail:
        print(f"new decrypthub-vmp-core available: {core_cur} -> {core_latest}")
    method = detect_install_method()
    print(f"install method: {method}")
    if args.check_only:
        return 0
    if not args.yes:
        try:
            confirm = input("upgrade now? [y/N] ")
        except EOFError:
            confirm = ""
        if confirm.strip().lower() != "y":
            print("cancelled")
            return 0
    target_desc = latest if cli_avail else f"decrypthub-vmp-core {core_latest}"
    print(f"upgrading idh -> {target_desc} ...")
    ok, output = run_upgrade(method, capture=True)
    if output:
        print(output)
    if not ok:
        print(f"idh: upgrade failed: {output}", file=sys.stderr)
        print(f"idh: run manually: {method} upgrade", file=sys.stderr)
        return 1
    print(f"upgrade complete, current version: {target_desc}")
    print("note: if an AI client (Claude Code / Codex / Cursor) already has an active `idh mcp` session, run `/mcp reconnect` or restart it to load the new version.")
    return 0


def _run_settings(args: argparse.Namespace) -> int:
    changes: dict[str, object] = {}
    if args.auto_update:
        changes["auto_update"] = args.auto_update == "on"
    if args.update_interval is not None:
        changes["update_interval"] = max(0.0, args.update_interval)
    if args.prompt_interval is not None:
        changes["prompt_interval"] = max(0.0, args.prompt_interval)
    if args.prompt_registry:
        changes["prompt_registry"] = args.prompt_registry.strip()
    settings = update_settings(**changes) if changes else load_settings()
    if args.json:
        _print_json(settings, args)
    else:
        print(f"auto_update: {str(settings['auto_update']).lower()}")
        print(f"update_interval: {int(settings['update_interval'])}")
        print(f"last_update_check: {settings['last_update_check']}")
        print(f"last_update_version: {settings['last_update_version']}")
        print(f"prompt_registry: {settings['prompt_registry']}")
        print(f"prompt_interval: {int(settings['prompt_interval'])}")
        print(f"last_prompt_check: {settings['last_prompt_check']}")
    return 0


def _run_doctor(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    report = run_doctor(
        endpoints,
        timeout=args.timeout,
        check_update=bool(args.check_update),
    )
    if args.json:
        _print_json(report, args)
    else:
        print(format_doctor_report(report))
    return 0 if report["status"] != "error" else 1


def _run_skills(args: argparse.Namespace) -> int:
    store = PromptStore()
    if args.name:
        body = store.get_skill(args.name)
        if body is None:
            print(f"idh: unknown skill: {args.name}", file=sys.stderr)
            return 1
        if args.json:
            _print_json({"name": args.name, "content": body}, args)
        else:
            print(body)
        return 0
    items = store.list_skills()
    if args.json:
        _print_json({"skills": items, "count": len(items), "updatedAt": store.index().get("updated_at", "")}, args)
        return 0
    for item in items:
        print(f"{item['name']}  —  {item['title']}")
        if item.get("description"):
            print(f"    {item['description']}")
    return 0


def _run_dump_memory(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="dump-memory")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if endpoint.kind != "device":
        print("idh: dump-memory requires a jailbreak 2.0 device endpoint", file=sys.stderr)
        return 2
    try:
        service = ApplicationService(_device_client(endpoint))
        result = service.dump_memory_to_file(
            args.address,
            args.size,
            args.output,
            bundle_id=args.bundle_id,
            generation=args.process_generation,
            force=args.force,
            chunk_size=args.chunk_size,
        )
    except DeviceError as error:
        if args.json:
            _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        else:
            print(f"idh: {error.code}: {error.message}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result, args)
    else:
        print(f"dumped {result['bytes']} byte(s) from {result['address']} to {result['path']} (chunks={result['chunks']}, sha256={result['sha256']})")
    return 0


def _run_pull_file(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="pull-file")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if endpoint.kind != "device":
        print("idh: pull-file requires a jailbreak 2.0 device endpoint", file=sys.stderr)
        return 2
    try:
        service = ApplicationService(_device_client(endpoint))
        result = service.pull_sandbox_file(
            args.remote_path,
            args.output,
            bundle_id=args.bundle_id,
            generation=args.process_generation,
            force=args.force,
            chunk_size=args.chunk_size,
        )
    except DeviceError as error:
        if args.json:
            _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        else:
            print(f"idh: {error.code}: {error.message}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result, args)
    else:
        print(f"pulled {result['bytes']} byte(s) from {result['remotePath']} to {result['path']} (chunks={result['chunks']}, sha256={result['sha256']})")
    return 0


def _run_pull_image(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="pull-image")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if endpoint.kind != "device":
        print("idh: pull-image requires a jailbreak 2.0 device endpoint", file=sys.stderr)
        return 2
    try:
        service = ApplicationService(_device_client(endpoint))
        result = service.pull_image(
            args.output,
            image=args.image,
            bundle_id=args.bundle_id,
            generation=args.process_generation,
            force=args.force,
            chunk_size=args.chunk_size,
            offset=getattr(args, "offset", 0),
            size=args.size,
        )
    except DeviceError as error:
        if args.json:
            _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        else:
            print(f"idh: {error.code}: {error.message}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result, args)
    else:
        print(f"pulled image {result['image']} ({result['bytes']} byte(s) @ {result['address']}) to {result['path']} (chunks={result['chunks']}, sha256={result['sha256']})")
    return 0


def _run_pull_trace(args: argparse.Namespace) -> int:
    endpoints = connections.manual_endpoints(args.endpoint, include_saved=not args.no_saved)
    try:
        endpoint = connections.resolve_device(endpoints, args.target, command="pull-trace")
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if endpoint.kind != "device":
        print("idh: pull-trace requires a jailbreak 2.0 device endpoint", file=sys.stderr)
        return 2
    try:
        service = ApplicationService(_device_client(endpoint))
        result = service.pull_live_trace(
            args.trace_id,
            args.output,
            bundle_id=args.bundle_id,
            generation=args.process_generation,
            force=args.force,
            page_size=args.page_size,
            resolve_unique_process=True,
        )
    except DeviceError as error:
        if args.json:
            _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        else:
            print(f"idh: {error.code}: {error.message}", file=sys.stderr)
        return 1
    if args.json:
        _print_json(result, args)
    else:
        print(f"pulled trace {result['traceId']} ({result['count']} insns, pages={result['pages']}, recordMem={result['recordMem']}) to {result['path']} (sha256={result['sha256']})")
    return 0


def _run_analyze_trace(args: argparse.Namespace) -> int:
    try:
        result = ApplicationService.analyze_trace(
            args.path,
            mode=args.mode,
            other_path=args.other_path,
            register=args.register,
            mem_addr=args.mem_addr,
            mem_size=args.mem_size,
            before_seq=args.before_seq,
            max_scan=args.max_scan,
            include_address_deps=args.include_address_deps,
            track_simd=bool(getattr(args, "track_simd", False)),
        )
    except DeviceError as error:
        _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        return 1
    _print_json(result, args)
    return 0


def _run_analyze_binary(args: argparse.Namespace) -> int:
    try:
        result = ApplicationService.analyze_binary(args.path)
    except DeviceError as error:
        _print_json({"ok": False, "error": {"code": error.code, "message": error.message}}, args)
        return 1
    _print_json(result, args)
    return 0


def _run_emu_run(args: argparse.Namespace) -> int:
    try:
        from .emu_workbench import Arm64EmuWorkbench
        parsed_args = json.loads(args.args)
        if not isinstance(parsed_args, list):
            raise ValueError("--args must be a JSON array of integers")
        emu = Arm64EmuWorkbench(args.path, tracer_pid=args.tracer_pid)
        res = emu.run_call(
            args.target,
            [int(x, 0) if isinstance(x, str) else int(x) for x in parsed_args],
            max_insns=args.max_insns,
            record_trace=bool(args.trace_out),
            record_mem=bool(args.record_mem),
        )
        rows = res.pop("traceRows", [])
        if args.trace_out:
            out_p = Path(args.trace_out).expanduser()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + ("\n" if rows else ""), encoding="utf-8")
            res["tracePath"] = str(out_p)
            res["traceCount"] = len(rows)
        _print_json({"ok": True, **res}, args)
        return 0
    except Exception as exc:
        _print_json({"ok": False, "error": {"code": "emu_run_error", "message": str(exc)}}, args)
        return 1


def _run_auto_update(args: argparse.Namespace) -> None:
    if getattr(args, "no_auto_update", False):
        return
    force = bool(getattr(args, "force_update", False))
    with contextlib.suppress(Exception):
        maybe_update_prompts(force=force, timeout=3.0)
    if args.command == "mcp":
        thread = threading.Thread(
            target=maybe_auto_update,
            kwargs={"force": force, "allow_upgrade": True},
            daemon=True,
        )
        thread.start()
        return
    with contextlib.suppress(Exception):
        maybe_auto_update(force=force, allow_upgrade=True)


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    parser = build_parser()
    args = parser.parse_args(_normalize_argv(sys.argv[1:] if argv is None else argv))
    try:
        if args.command not in {"update", "settings", "status", "tools", "doctor", "skills"} and not getattr(args, "json", False):
            _run_auto_update(args)
        if args.command == "connect":
            return _run_connect(args)
        if args.command == "disconnect":
            return _run_disconnect(args)
        if args.command == "devices":
            return _run_devices(args)
        if args.command == "reconnect":
            return _run_reconnect(args)
        if args.command == "status":
            return _run_status(args)
        if args.command == "tools":
            return _run_tools(args)
        if args.command == "mcp":
            return _run_mcp(args)
        if args.command == "call":
            return _run_call(args)
        if args.command == "export":
            return _run_export(args)
        if args.command == "update":
            return _run_update(args)
        if args.command == "settings":
            return _run_settings(args)
        if args.command == "doctor":
            return _run_doctor(args)
        if args.command == "skills":
            return _run_skills(args)
        if args.command == "dump-memory":
            return _run_dump_memory(args)
        if args.command == "pull-file":
            return _run_pull_file(args)
        if args.command == "pull-image":
            return _run_pull_image(args)
        if args.command == "pull-trace":
            return _run_pull_trace(args)
        if args.command == "analyze-trace":
            return _run_analyze_trace(args)
        if args.command == "analyze-binary":
            return _run_analyze_binary(args)
        if args.command == "emu-run":
            return _run_emu_run(args)
    except ValueError as exc:
        print(f"idh: {exc}", file=sys.stderr)
        return 2
    parser.print_help()
    return 0
