"""Enforce current explicit test entrypoints without contacting a target device."""
from pathlib import Path
import ast
import json
import os
import re
import subprocess
import sys

root = Path(__file__).resolve().parent.parent
tests = root / "tests"
contract = json.loads((tests / "device_test_migration_contract.json").read_text(encoding="utf-8"))
shell_contract = json.loads((tests / "device_shell_assertion_contract.json").read_text(encoding="utf-8"))
checks = []

def check(label, condition):
    checks.append(bool(condition))
    print(("PASS: " if condition else "FAIL: ") + label)

methods = assertions = 0
for item in contract["files"]:
    path = tests / item["new"]
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    cases = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
    count = sum(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr.startswith("assert") for case in cases for node in ast.walk(case))
    methods += len(cases); assertions += count
    check(item["new"] + " preserves original test and assertion sites", len(cases) == item["testMethods"] and count == item["currentAssertionSites"] and count >= item["assertionSites"])
    check(item["old"] + " has no compatibility alias", not (tests / item["old"]).exists())
    check(item["new"] + " has only the current explicit fixture client", "raw_device_call" in source and "require_device_environment()" in source and not any(x in source for x in ("/api/mcp", "structuredContent", "tools/call", "jsonrpc", "--endpoint")))
check("all original 47 test methods / 343 assertion sites retained, plus two HTTP-budget assertions", methods == 47 and assertions == 345)
active_shells = ["device_integration_test.sh", "device_test.sh", "sim_test.sh", "persistence_test.sh", "device_fixture_helpers.sh"]
for name in active_shells:
    source = (tests / name).read_text(encoding="utf-8")
    check(name + " never implicitly starts/stops/guesses a target", not re.search(r"^(?:.*\b(?:ssh|killall|simctl|DYLD_INSERT_LIBRARIES)\b|make (?:mac|sim))", source, re.M))
    check(name + " has no old positive phone tool protocol", not any(x in source for x in ("jsonrpc", "tools/call", "structuredContent", "dh_device_mcp")))
check("shared shell helper no longer exposes the old phone MCP transport", "dh_device_mcp" not in (tests / "test_helpers.sh").read_text(encoding="utf-8"))
shell = (tests / "device_integration_test.sh").read_text(encoding="utf-8")
check("all 166 old shell assertion sites have exact current mappings", len(shell_contract["assertions"]) == 166 and all(row["currentLabel"] in shell for row in shell_contract["assertions"]))
check("old full-page and phone-MCP success assertions now reject with 404", '"404" "设备不再托管完整手机 HTML"' in shell and '"404" "手机 MCP 端点已移除"' in shell)
check("physical persistence is caller-managed phases, not hidden process control", "caller-managed" in (tests / "device_persistence_test.py").read_text(encoding="utf-8") and "new actual process generation" in (tests / "device_persistence_test.py").read_text(encoding="utf-8"))
# Execute all missing-input paths; this is not an iOS/runtime capability PASS.
environment = os.environ.copy()
for key in ("IDH_DEVICE_URL", "IDH_BUNDLE", "IDH_PID", "IDH_GENERATION"):
    environment.pop(key, None)
for name in [item["new"] for item in contract["files"]] + ["method_hook_guard_test.py", "device_scenario_test.py", "device_persistence_test.py"]:
    result = subprocess.run([sys.executable, "-B", str(tests / name)], env=environment, capture_output=True)
    check(name + " missing literal inputs is SKIP, never PASS", result.returncode == 0 and result.stdout.startswith(b"SKIP:") and b"PASS" not in result.stdout)
print("current test-entry boundary: checks=%d failures=%d" % (len(checks), sum(not x for x in checks)))
raise SystemExit(not all(checks))
