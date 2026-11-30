"""Run unchanged scenario expectations against explicit caller-prepared owned targets.

No SSH, URL launch, installation, process start/stop, implicit target or phone MCP.
Each explicit trigger is a current objc_call argument object provided by the user.
"""
from pathlib import Path
import argparse
import json
import os
import tempfile
import time
from device_test_client import DeviceBinding, DeviceTestClient, require_device_environment


def run(binding, triggers, plan, output):
    client = DeviceTestClient(binding)
    capability = client.raw("get_capabilities")
    if not capability["ok"]: raise AssertionError(capability)
    identity = capability["data"]
    if identity["processGeneration"] != binding.generation or identity["process"]["pid"] != binding.pid:
        raise AssertionError("actual capability source differs from the explicit target")
    checks = []
    for scenario in plan["scenarios"]:
        if "device" not in scenario.get("platforms", []): continue
        name = scenario["id"]
        if name not in triggers:
            print("SKIP: missing explicit fixture trigger for " + name)
            checks.append({"scenario": name, "status": "SKIP", "reason": "missing explicit trigger"})
            continue
        arguments = triggers[name]
        if not isinstance(arguments, dict): raise ValueError("trigger must be an explicit objc_call argument object")
        arguments = {**arguments, "process_generation": binding.generation}
        expected = scenario.get("expected_events", [])
        timeout = scenario.get("timeout_ms", 8000)
        if type(timeout) is not int or not 1 <= timeout <= 60000: raise ValueError("invalid bounded fixture timeout")
        cleared = client.raw("clear_events", {"category": "all"})
        if not cleared["ok"]: raise AssertionError(cleared)
        triggered = client.raw("objc_call", arguments)
        if not triggered["ok"]: raise AssertionError(triggered)
        deadline = time.monotonic() + timeout / 1000
        while True:
            response = client.raw("query_events", {"limit": 1000})
            if not response["ok"]: raise AssertionError(response)
            found = {event["algorithm"] for event in response["data"]["events"]}
            if (set(expected).issubset(found) if expected else bool(found)) or time.monotonic() >= deadline: break
            time.sleep(min(0.3, max(0, deadline - time.monotonic())))
        (output / (name + ".json")).write_text(json.dumps(response, ensure_ascii=False, indent=2), encoding="utf-8")
        passed = set(expected).issubset(found) if expected else not found
        record = {"scenario": name, "status": "PASS" if passed else "FAIL", "expected": expected, "found": sorted(found)}
        checks.append(record)
        print(record["status"] + ": " + name + " expected=" + repr(expected) + " actual=" + repr(sorted(found)))
    diagnostics, stats = client.raw("get_diag"), client.raw("get_stats")
    (output / "diagnostics.json").write_text(json.dumps(diagnostics, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    checks.append({"scenario": "diagnostics-export", "status": "PASS" if diagnostics["ok"] else "FAIL"})
    report = {"target": binding.__dict__, "status": "FAIL" if any(x["status"] == "FAIL" for x in checks) else "SKIP" if not any(x["status"] == "PASS" and x["scenario"] != "diagnostics-export" for x in checks) else "PASS", "checks": checks}
    (output / "REPORT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return int(report["status"] == "FAIL")


if __name__ == "__main__":
    binding = require_device_environment()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triggers", type=Path, default=os.environ.get("IDH_SCENARIO_TRIGGERS"))
    parser.add_argument("--plan", type=Path, default=Path(__file__).with_name("scenarios.json"))
    parser.add_argument("--artifacts", type=Path)
    options = parser.parse_args()
    if not options.triggers or not options.triggers.is_file() or os.environ.get("IDH_RUN_OWNED_MUTATIONS") != "1":
        print("SKIP: explicit IDH_SCENARIO_TRIGGERS and IDH_RUN_OWNED_MUTATIONS=1 required; no target operation executed")
        raise SystemExit(0)
    output = (options.artifacts or Path(tempfile.mkdtemp(prefix="idh-explicit-scenarios-"))).resolve()
    output.mkdir(parents=True, exist_ok=True)
    raise SystemExit(run(binding, json.loads(options.triggers.read_text(encoding="utf-8")), json.loads(options.plan.read_text(encoding="utf-8")), output))
