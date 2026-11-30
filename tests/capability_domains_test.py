"""JB-only compiled-domain boundary; no iOS/phone success is inferred here."""
from pathlib import Path
import argparse
import json
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
args = parser.parse_args()
root = args.root.resolve()
contract = json.loads((Path(__file__).parent / "capability_domain_contract.json").read_text(encoding="utf-8"))
failures = []
checks = 0

def check(label, value):
    global checks
    checks += 1
    print(("PASS: " if value else "FAIL: ") + label)
    if not value: failures.append(label)

def read(rel):
    path = root / rel
    return path.read_text(encoding="utf-8") if path.is_file() else ""

make = read("Makefile")
router = read("src/core/dh_capability_dispatch.m")
catalog = read("src/core/capabilities/dh_capability_catalog.m")
http = read("src/server/http_server.m")
common = read("src/core/capabilities/dh_capability_common.h")
names = re.findall(r'@"name"\s*:\s*@"([^"]+)"', catalog)
check("all 80 original process operation names retained exactly once", sorted(names) == sorted(contract["processOperations"]) and len(names) == len(set(names)) == 80)
routes = re.findall(r'\{"([^"]+)", DHCapability(\w+)Execute\}', router)
check("catalog and compiled route ownership are bijective", len(routes) == 80 and {n: d.lower() for n, d in routes} == contract["domains"])
check("public dispatcher owns policy rather than runtime implementations", len(router.splitlines()) < 300 and not re.search(r"static NSDictionary \*tool_(?!ok|err)", router))
check("strict public argument validation remains before execution", router.find("IDHCapabilityArgumentError(arguments,definition") < router.find("dispatch_tool_guarded(name,arguments)") and "IDHCapabilityExecuteSafely" in router)
check("original TLS scope and serial-heavy execution remain", "dispatch_tool_scoped" in router and "@finally { dh_in_hook = saved; }" in router and "DISPATCH_QUEUE_SERIAL" in router)
check("original process-generation mutation fences remain", all(x in router for x in ["register_unwind_recipe", "configure_async_capture", "objc_call", "missing or stale process_generation"]))
for domain in sorted(set(contract["domains"].values())):
    rel = "src/core/capabilities/dh_capability_" + domain + ".m"
    source = read(rel)
    check(domain + " is a real independent compilation unit", rel in make and "DHCapability" + domain.title() + "Execute(" in source and len(source.splitlines()) < 900)
    check(domain + " has no UI/client/MCP or source-include dependency", not re.search(r'(?:#(?:import|include)\s*[<"][^>"]*(?:http_server|mcp_server|ui_float|DHDeviceClient|\.m[>"]))|IDHMCP|MCPServer|@"(?:structuredContent|isError|jsonrpc)"', source))
check("domain result uses only ok/data/error, not a tool envelope", "IDHCapabilitySuccess" in common and "IDHCapabilityError" in common and not any(x in common for x in ["IDHMCP", "structuredContent", "MCPServer"]))
check("JB build has only rootless/roothide product selection", "VARIANT ?= rootless" in make and "$(error 未知 VARIANT=" in make and not re.search(r'ifeq \(\$\(VARIANT\),(dev|trollstore)\)', make))
check("JB build has no phone MCP/UI/full-web dependencies", not any(x in make for x in ["src/server/mcp_server.m", "src/ui/ui_float.m", "WEB_ASSETS", "gen_web.py", "web/index.html"]))
check("phone adapter has no MCP/full-page/dev conditional branches", not any(x in http for x in ["/api/mcp", "MCPServer", "handle_index", "web_index_html", "!DH_DEVICE_SESSIONS"]))
check("listen helper has no unconditional allow fallback", "return YES;" not in http[http.find("static BOOL dh_listen_remote_enabled(void)"):http.find("static const char *dh_listen_mode_name")])
check("listen helper has no unconditional allow fallback", "return YES;" not in http[http.find("static BOOL dh_listen_remote_enabled(void)"):http.find("static const char *dh_listen_mode_name")])
check("resource adapter retains actual source receipts and fences", all(x in http for x in ["X-IDH-Process-Generation", "X-IDH-Process-Pid", "DHProcessGeneration()", "getpid()", "IDHIsProcessHTTPResource", "stale_generation"]))
check("resource capabilities remain implemented", all(x in http for x in ["handle_files_download", "handle_symbols", "handle_dump_download", "handle_diag"]))
for rel in ["src/server/mcp_server.m", "src/server/mcp_server.h", "src/session/idh_mcp_result.h", "src/ui/ui_float.m", "web/index.html", "app-trollstore/IOSDecryptHubTS/App.swift", "tools/gen_web.py"]:
    check("retired non-JB source absent: " + rel, not (root / rel).exists())
check("router imports the actual TLS and diagnostic declaration owner", '#import "dh_health.h"' in router)
check("state imports the actual noise-board declaration owner", '#import "dh_noise.h"' in read("src/core/capabilities/dh_capability_state.m"))
icon = read("src/server/dh_host_app_icon.m")
check("host icon remains a separately compiled real resource, not a floating UI", "src/server/dh_host_app_icon.m" in make and '#import "dh_host_app_icon.h"' in http and "UIImagePNGRepresentation" in icon and "[NSBundle mainBundle]" in icon and not any(x in icon for x in ["DHFloatingController", "UIWindow", "dh_ui_install_floating"]))
check("Makefile uses LF so the unchanged package minimum-OS guard sees exactly 15.0", b"\r\n" not in (root / "Makefile").read_bytes())
print("compiled-domain boundary: checks=%d failures=%d" % (checks, len(failures)))
sys.exit(bool(failures))

