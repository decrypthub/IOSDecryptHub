"""Read-only environment, USB, device contract, and skill diagnostics (`idh doctor`)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import platform
import sys
from typing import Any

from . import __version__
from .configuration_paths import config_path, settings_path
from .http_mcp import probe_endpoint
from .models import AppEndpoint
from .prompts import PromptStore
from .selfupdate import cached_update_status, check_for_update, detect_install_method
from .usbmux import UsbMuxError, usbmux_devices


def _endpoint_hint(endpoint: AppEndpoint) -> str | None:
    if endpoint.properties.get("status") == "online":
        if endpoint.kind == "device" and not endpoint.observed_apps:
            return (
                "Device service online (0 registered Agents). Enable the target App in IOSDecryptHub Manager and cold-relaunch it. "
                "If an enabled App is already running yet still not listed, upstream jailbreak injection (systemhook/ElleKit) may be "
                "blocked by jailbreak hiding (Choicy/Shadow/RootHide blacklist), __RESTRICT, or palera1n spawn hook (not an IDH bug); "
                "use Mode-0 oop_* operations if jailbreak hiding must stay active."
            )
        return None
    error = str(endpoint.properties.get("error") or "unreachable")
    if error == "contract_mismatch":
        return "Protocol mismatch: update IOSDecryptHub on iPhone (https://ios.decrypthub.com/) and run `idh update` on desktop."
    if (
        endpoint.properties.get("transport") == "usb"
        or endpoint.properties.get("usb_udid")
        or endpoint.connection_id.startswith("usb://")
    ):
        return "USB device not reachable on port 8088: check cable/trust prompt and verify IOSDecryptHub 2.0+ is installed on iPhone."
    return "Device unreachable: prefer `idh connect usb`, or enable LAN access in iPhone Manager and verify same-subnet IP:8088."


def run_doctor(
    endpoints: list[AppEndpoint],
    *,
    timeout: float = 3.0,
    check_update: bool = False,
    prompt_store: PromptStore | None = None,
) -> dict[str, Any]:
    """Run read-only local and device connectivity diagnostics."""

    store = prompt_store or PromptStore()
    skills = store.list_skills()
    cfg_file = config_path()
    set_file = settings_path()

    if check_update:
        live = check_for_update(timeout=timeout)
        update_info: dict[str, Any] = {
            "current": live["current"],
            "latest": live["latest"],
            "updateAvailable": live["update_available"],
            "checkedLive": True,
        }
    else:
        cached = cached_update_status()
        update_info = {**cached, "checkedLive": False}

    usb_info: dict[str, Any]
    try:
        attached = usbmux_devices(timeout=min(timeout, 2.0))
        usb_info = {
            "available": True,
            "count": len(attached),
            "devices": [
                {"udid": item["udid"], "productId": item.get("product_id")}
                for item in attached
            ],
            "error": None,
        }
    except UsbMuxError as exc:
        usb_info = {
            "available": False,
            "count": 0,
            "devices": [],
            "error": str(exc),
        }

    if endpoints:
        with ThreadPoolExecutor(max_workers=max(1, min(8, len(endpoints)))) as pool:
            probed = list(pool.map(lambda ep: probe_endpoint(ep, timeout=timeout), endpoints))
    else:
        probed = []

    endpoint_rows: list[dict[str, Any]] = []
    online_count = 0
    mismatch_count = 0
    for ep in probed:
        online = ep.properties.get("status") == "online"
        error = None if online else ep.properties.get("error", "unreachable")
        if online:
            online_count += 1
        elif error == "contract_mismatch":
            mismatch_count += 1
        endpoint_rows.append(
            {
                "connectionId": ep.connection_id,
                "kind": ep.kind,
                "online": online,
                "version": ep.properties.get("idh_version"),
                "apps": list(ep.observed_apps),
                "error": error,
                "hint": _endpoint_hint(ep),
            }
        )

    hints: list[str] = []
    if update_info.get("updateAvailable"):
        hints.append(
            f"New idh version available ({update_info['current']} -> {update_info['latest']}): run `idh update`."
        )
    if mismatch_count:
        hints.append(
            "Contract mismatch detected: upgrade IOSDecryptHub via Sileo/Zebra (https://ios.decrypthub.com/) to 2.0.x."
        )
    if not endpoints:
        if usb_info["count"] > 0:
            hints.append("USB iPhone detected but not saved yet: run `idh connect usb`.")
        else:
            hints.append("No saved devices: connect iPhone via USB and run `idh connect usb`, or `idh connect <IP>:8088`.")
    elif online_count == 0:
        hints.append("No saved devices are online right now: check iPhone USB cable or Manager LAN toggle, then run `idh reconnect`.")
    if not usb_info["available"] and online_count == 0:
        hints.append("usbmuxd unavailable: on Windows install Apple Devices / iTunes service, or use explicit LAN in Manager.")
    if online_count > 0 and mismatch_count == 0:
        hints.append(
            f"Ready for AI Agents (idh {__version__}): configure `idh mcp` in Claude Code / Codex; "
            "after upgrading idh, run `/mcp reconnect` or restart your AI host so the MCP server uses the latest CLI."
        )

    if mismatch_count > 0:
        overall = "error"
    elif online_count > 0:
        overall = "ready"
    else:
        overall = "warn"

    return {
        "schemaVersion": 1,
        "ok": overall == "ready",
        "status": overall,
        "checkedAt": datetime.now(timezone.utc).isoformat(),
        "runtime": {
            "idhVersion": __version__,
            "pythonVersion": platform.python_version(),
            "platform": sys.platform,
            "installMethod": detect_install_method(),
            "update": update_info,
        },
        "storage": {
            "configPath": str(cfg_file),
            "configExists": cfg_file.exists(),
            "settingsPath": str(set_file),
            "settingsExists": set_file.exists(),
            "endpointCount": len(endpoints),
        },
        "skills": {
            "count": len(skills),
            "names": [item["name"] for item in skills],
            "updatedAt": store.index().get("updated_at", ""),
        },
        "usb": usb_info,
        "endpoints": endpoint_rows,
        "hints": hints,
        "mcpConfigExample": {
            "mcpServers": {
                "ios-decrypt-hub": {
                    "command": "idh",
                    "args": ["mcp"],
                }
            }
        },
    }


def format_doctor_report(report: dict[str, Any]) -> str:
    """Format a doctor report for human-readable terminal output."""

    rt = report["runtime"]
    upd = rt["update"]
    if upd.get("updateAvailable"):
        upd_text = f"update available -> {upd['latest']}"
    elif upd.get("checkedLive") and upd.get("latest"):
        upd_text = f"up to date ({upd['latest']})"
    elif upd.get("latest"):
        upd_text = f"cached {upd['latest']} (use --check-update for live check)"
    else:
        upd_text = "not checked yet (use --check-update)"
    lines = [
        f"IDH Doctor [{report['status'].upper()}]",
        f"  Runtime : idh {rt['idhVersion']} | Python {rt['pythonVersion']} ({rt['platform']}, {rt['installMethod']}) | PyPI: {upd_text}",
        f"  Skills  : {report['skills']['count']} loaded ({', '.join(report['skills']['names']) or 'none'})",
    ]
    usb = report["usb"]
    if usb["available"]:
        udids = ", ".join(d["udid"] for d in usb["devices"]) or "none"
        lines.append(f"  USB     : usbmuxd ok ({usb['count']} attached: {udids})")
    else:
        lines.append(f"  USB     : unavailable ({usb['error']})")

    eps = report["endpoints"]
    lines.append(f"  Devices : {len(eps)} configured")
    for item in eps:
        mark = "OK" if item["online"] else "FAIL"
        detail = (
            f"v{item['version']}"
            if item.get("version")
            else ("online" if item["online"] else (item.get("error") or "unreachable"))
        )
        apps = f" | online apps: {', '.join(item['apps'])}" if item["apps"] else ""
        lines.append(f"    - [{mark}] {item['connectionId']} ({item['kind']}, {detail}){apps}")
        if item.get("hint"):
            lines.append(f"      hint: {item['hint']}")

    if report["hints"]:
        lines.append("  Next steps:")
        for hint in report["hints"]:
            lines.append(f"    * {hint}")

    lines.append("  MCP client config snippet:")
    lines.append(json.dumps(report["mcpConfigExample"], ensure_ascii=False, indent=2))
    return "\n".join(lines)
