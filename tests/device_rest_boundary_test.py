"""Current daemon REST allowlist; the real HTTP fixture also checks 404/no side effects."""
from pathlib import Path
import argparse
import re

parser = argparse.ArgumentParser()
parser.add_argument("--source", type=Path)
options = parser.parse_args()
root = Path(__file__).resolve().parent.parent
source = options.source or root / "daemon/idh_session_http.m"
s = source.read_text(encoding="utf-8")
checks = []

def check(label, value):
    checks.append(bool(value))
    print(("PASS: " if value else "FAIL: ") + label)

for route in ("/api/injection-scope", "/api/session-settings", "/api/device-profile", "/api/sessions", "/api/apps/relaunch", "/api/apps/clear"):
    check("old device REST removed: " + route, route not in s)
check("old settings/apps/sessions business adapters removed", not any(x in s for x in ("parseAppSettingsRoute", "serveSessions", "serveApps(", "sendSettings", "appSettingsForBundle", "idh_scope_apply", "idh_app_relaunch", "read_app_events")))
check("health and canonical device API remain", '@"/health"' in s and '@"/api/device"' in s and "IDHValidateDeviceRequest" in s and "[service deviceRequest:request queue:stateQueue]" in s)
check("real current App-icon consumer keeps its binary route", "parseAppIconRoute" in s and '@"icon"' in s and "serveAppIcon" in s and "idh_app_icon(bundle)" in s and '@"image/png"' in s)
check("process resource adapter and real source fences remain", all(x in s for x in ("serveToolProxy", "IDHProcessHTTPResourceAllowed", "processReceiptMatches", "relayUpstreamResponse", "process_source_mismatch")))
check("current device RPC only accepts POST and icons only GET", 'deviceRoute && ![method isEqualToString:@"POST"]' in s and 'iconRoute && ![method isEqualToString:@"GET"]' in s)
check("body/parser/origin budgets retained", "IDH_SESSION_MAX_HTTP_REQUEST_BYTES" in s and 'headers[@"origin"]' in s and 'headers[@"transfer-encoding"]' in s and "deadline" in s)
print("current daemon REST boundary: checks=%d failures=%d" % (len(checks), sum(not x for x in checks)))
raise SystemExit(not all(checks))
