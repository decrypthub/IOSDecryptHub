"""Observe real device persistence across caller-managed process generations.

Capture once, then explicitly restart the *owned* fixture outside this script,
update all four literal environment inputs, and verify. Repeat verification for
the second restart. This test never kills, launches or restarts any application.
"""
from pathlib import Path
import argparse
import json
import os
from device_test_client import DeviceTestClient, require_device_environment


def require_ok(result):
    if not result["ok"]: raise AssertionError(result)
    return result["data"]


def execute(binding, phase, snapshot):
    client = DeviceTestClient(binding)
    capability = require_ok(client.raw("get_capabilities"))
    if capability["processGeneration"] != binding.generation or capability["process"]["pid"] != binding.pid:
        raise AssertionError("actual capability source differs from the explicit target")
    stats = require_ok(client.raw("get_stats"))
    if phase == "capture":
        events = require_ok(client.raw("query_events", {"category": "digest", "query": "SHA256", "limit": 1}))["events"]
        assert events, "first generation must contain a real SHA256 event"
        seq = events[0]["seq"]
        event = require_ok(client.raw("get_event", {"seq": seq}))
        assert event.get("outputHex"), "first generation event must have actual outputHex"
        assert stats["pipeline"].get("journalBytes", 0) > 0, "actual selected journal must be nonempty"
        record = {"protocol": "idh.persistence.fixture/1", "bundleId": binding.bundle, "seq": seq, "outputHex": event["outputHex"], "phases": [{"target": binding.__dict__, "stats": stats, "event": event}]}
        with snapshot.open("x", encoding="utf-8") as handle: json.dump(record, handle, ensure_ascii=False, indent=2)
        print("PASS: first generation SHA256 event, outputHex and actual journal bytes captured")
        print("NEXT: caller-managed owned-fixture restart, update IDH_PID/IDH_GENERATION, then --phase verify")
        return
    record = json.loads(snapshot.read_text(encoding="utf-8"))
    assert record.get("protocol") == "idh.persistence.fixture/1" and record["bundleId"] == binding.bundle
    assert 1 <= len(record["phases"]) <= 2, "exactly two explicit restart verification phases are supported"
    assert all(old["target"]["generation"] != binding.generation for old in record["phases"]), "verify requires a new actual process generation"
    assert stats["pipeline"].get("restoredEvents", 0) >= 1, "restart must actually restore events"
    assert stats["total"] >= record["seq"], "original no-rollback count/sequence assertion remains"
    event = require_ok(client.raw("get_event", {"seq": record["seq"]}))
    assert event.get("outputHex") == record["outputHex"], "same retained sequence must keep exactly the same event bytes"
    record["phases"].append({"target": binding.__dict__, "stats": stats, "event": event})
    with snapshot.open("w", encoding="utf-8") as handle: json.dump(record, handle, ensure_ascii=False, indent=2)
    print("PASS: explicit restart %d restored events, did not roll sequence/count back, and kept exact outputHex" % (len(record["phases"]) - 1))
    print("COMPLETE" if len(record["phases"]) == 3 else "NEXT: second caller-managed owned-fixture restart and explicit verification")


if __name__ == "__main__":
    binding = require_device_environment()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=("capture", "verify"), default=os.environ.get("IDH_PERSISTENCE_PHASE"))
    parser.add_argument("--snapshot", type=Path, default=os.environ.get("IDH_PERSISTENCE_SNAPSHOT"))
    options = parser.parse_args()
    if not options.phase or not options.snapshot:
        print("SKIP: explicit --phase and --snapshot (or IDH_PERSISTENCE_PHASE/SNAPSHOT) required; no target operation executed")
        raise SystemExit(0)
    execute(binding, options.phase, options.snapshot.resolve())
