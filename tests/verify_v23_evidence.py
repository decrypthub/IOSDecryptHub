#!/usr/bin/env python3
"""Strict offline checker for V23 receipts and raw current-generation API pages.

The input manifest names raw JSON files and explicit JSON pointers. No device or
service is contacted. This validates evidence, not its physical provenance.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

PHASES = ("BASELINE", "SOCKET_OFF", "RESTORED")
SOCKET_LEAVES = ("NETWORK_SOCKET", "NETWORK_SEND", "NETWORK_RECEIVE")


class InvalidEvidence(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise InvalidEvidence(message)


def check(manifest: dict, directory: Path) -> dict:
    hashes: dict[str, str] = {}

    def load(reference: dict):
        path = Path(reference["file"])
        if not path.is_absolute():
            path = directory / path
        raw = path.read_bytes()
        hashes[str(path.resolve())] = hashlib.sha256(raw).hexdigest()
        value = json.loads(raw)
        pointer = reference.get("pointer", "")
        require(not pointer or pointer.startswith("/"), "JSON pointer must be empty or absolute")
        for segment in pointer.split("/")[1:]:
            key = segment.replace("~1", "/").replace("~0", "~")
            value = value[int(key)] if isinstance(value, list) else value[key]
        return value

    require(manifest.get("schema") == 1, "manifest schema must be 1")
    identity = manifest["identity"]
    require(identity["bundleId"] == "com.taisuii.cryptotesthost", "only the owned Demo is accepted")
    require(type(identity["pid"]) is int and identity["pid"] > 0, "current PID required")
    require(isinstance(identity["processGeneration"], str) and len(identity["processGeneration"]) >= 16,
            "current process generation required")
    require(isinstance(identity["deviceId"], str) and bool(identity["deviceId"]), "device identity required")
    require([p["name"] for p in manifest["phases"]] == list(PHASES), "three ordered phases required")
    settings: list[dict] = []
    phase_results: list[dict] = []
    tokens: set[str] = set()
    previous_end = 0
    for phase in manifest["phases"]:
        name = phase["name"]
        receipt = load(phase["receipt"])
        token = receipt["token"]
        require(isinstance(token, str) and len(token) == 32 and token not in tokens, f"{name}: unique fixture token required")
        tokens.add(token)
        require(receipt["bundleId"] == identity["bundleId"] and receipt["pid"] == identity["pid"], f"{name}: receipt target mismatch")
        require(receipt["processGeneration"] == identity["processGeneration"], f"{name}: receipt generation mismatch")
        require(receipt.get("configurationChangedByFixture") == False, f"{name}: fixture changed settings")
        require(receipt.get("usesRealAPIs") == True, f"{name}: fixture did not declare real API execution")
        require(receipt.get("ioOK") == True and receipt.get("reuseOK") == True, f"{name}: real I/O or natural fd reuse not demonstrated")
        fds = [receipt[k] for k in ("socketFD", "fileFD", "reusedSocketFD")]
        require(all(type(fd) is int and fd >= 0 for fd in fds) and len(set(fds)) == 1, f"{name}: same owned fd not naturally reused")
        require(all(receipt.get(k) == 0 for k in ("closedSocketResult", "closedFileResult", "closedSecondSocketResult", "closedPeerResult")), f"{name}: owned close failed")
        for transfer in ("socketA", "socketB", "fileTransfer"):
            item = receipt[transfer]
            require(item.get("exact") == True and item["written"] == item["received"] and item["received"] > 0, f"{name}: {transfer} bytes differ")
        require(receipt.get("httpCompleted") == True and not receipt["http"]["error"] and receipt["http"]["status"] > 0, f"{name}: HTTP did not complete")
        expected_file = f"IDH_V23_FILE_{token}\n".encode()
        expected_socket = [f"IDH_V23_SOCKET_{letter}_{token}\n".encode() for letter in ("A", "B")]
        expected_http = f"IDH_V23_HTTP_{token}\n".encode()
        require(receipt["filePayload"].encode() == expected_file and receipt["httpPayload"].encode() == expected_http,
                f"{name}: receipt sentinel mismatch")
        require([s.encode() for s in receipt["socketPayloads"]] == expected_socket, f"{name}: socket sentinel mismatch")
        path = receipt["file"]
        require(f"/idh_v23_{token}/owned_probe.bin" in path and "iosdh_test.txt" not in path, f"{name}: non-owned file path")
        anchor, end = phase["anchorSeq"], phase["endSeq"]
        require(type(anchor) is int and type(end) is int and previous_end <= anchor < end,
                f"{name}: invalid or overlapping sequence window")
        previous_end = end
        request = phase["queryRequest"]
        require(request == {"query": token, "since_seq": anchor, "limit": 1000,
                            "process_generation": identity["processGeneration"]}, f"{name}: query must include all categories and current-generation token window")
        page = load(phase["queryResponse"])
        rows = page["events"]
        require(type(page["count"]) is int and page["count"] == len(rows) == page["matched"] and len(rows) < 1000,
                f"{name}: incomplete/saturated page cannot prove socket absence")
        details = {row["seq"]: row for row in [load(ref) for ref in phase["details"]]}
        require(len(details) == len(phase["details"]), f"{name}: duplicate detail seq")
        file_open = file_write = file_read = http = False
        file_counts = {"open": 0, "write": 0, "read": 0}
        socket_hits: set[tuple[str, bytes]] = set()
        seen: set[int] = set()
        for row in rows:
            seq = row["seq"]
            require(type(seq) is int and anchor < seq <= end and seq not in seen, f"{name}: stale/out-of-window/duplicate event")
            seen.add(seq)
            require(row["processGeneration"] == identity["processGeneration"] and row["pid"] == identity["pid"] and
                    row.get("restoredFromJournal") is False, f"{name}: event is not from the current live process")
            category, algorithm, operation = row["category"], row["algorithm"], row["operation"]
            payload = b""
            if row.get("inLen", 0):
                require(seq in details, f"{name}: full event detail required for input bytes seq={seq}")
                detail = details[seq]
                for key in ("seq", "category", "algorithm", "operation", "processGeneration", "pid", "inLen"):
                    require(detail[key] == row[key], f"{name}: summary/detail source mismatch {key}")
                require(not detail.get("inputTruncated", False), f"{name}: truncated payload")
                payload = bytes.fromhex(detail["inputHex"])
                require(len(payload) == row["inLen"], f"{name}: blob length mismatch")
            if category == 4 and row["detail"] == path:
                if algorithm in file_counts:
                    file_counts[algorithm] += 1
                file_open |= algorithm == "open"
                file_write |= algorithm == "write"
                file_read |= algorithm == "read" and payload == expected_file
            if category == 6 and algorithm == "HTTP" and operation == "POST" and token in row["detail"] and payload == expected_http:
                http = True
            if algorithm == "SOCKET" and payload:
                require(payload != expected_file, f"{name}: reused file fd was misclassified as socket")
                if payload in expected_socket:
                    require(category == 6 and operation in ("send", "recv"), f"{name}: invalid socket event")
                    socket_hits.add((operation, payload))
            require(not (name == "SOCKET_OFF" and algorithm == "SOCKET"), f"{name}: socket event remained enabled")
            require(not (category == 4 and payload in expected_socket), f"{name}: reused socket fd was misclassified as file")
        require(file_open and file_write and file_read and http, f"{name}: file or HTTP positive evidence missing")
        require(file_counts == {"open": 1, "write": 1, "read": 1}, f"{name}: stale file mapping or duplicate owned-file operations")
        expected_hits = {(operation, payload) for operation in ("send", "recv") for payload in expected_socket}
        require(socket_hits == (set() if name == "SOCKET_OFF" else expected_hits), f"{name}: socket positive/off evidence does not match")
        document = load(phase["runtimeSettings"])
        require(document["schemaVersion"] == 2, f"{name}: current settings schema required")
        groups = document["capture"]["groups"]
        require(groups["NETWORK"]["enabled"] is True and groups["NETWORK"]["leaves"]["NETWORK_HTTP"] is True,
                f"{name}: HTTP parent/leaf disabled")
        for key in ("FILE_OPEN", "FILE_WRITE", "FILE_READ"):
            require(groups[key]["enabled"] is True and groups[key]["leaves"][key] is True, f"{name}: file capture disabled")
        for leaf in SOCKET_LEAVES:
            require(groups["NETWORK"]["leaves"][leaf] is (name != "SOCKET_OFF"), f"{name}: wrong socket leaf state {leaf}")
        settings.append(document)
        phase_results.append({"name": name, "token": token, "eventSeqs": sorted(seen),
                              "socketPayloadDirections": len(socket_hits), "file": "open/write/read exact",
                              "http": "POST exact", "sameOwnedFD": fds[0]})
    off_expected = copy.deepcopy(settings[0])
    for leaf in SOCKET_LEAVES:
        off_expected["capture"]["groups"]["NETWORK"]["leaves"][leaf] = False
    require(settings[1] == off_expected, "SOCKET_OFF changed fields other than the three requested leaves")
    require(settings[2] == settings[0], "RESTORED full document differs from baseline")
    return {"status": "PASS_EVIDENCE_CHECKS_ONLY", "phases": phase_results, "rawFileHashes": hashes,
            "boundary": "Physical provenance and device binding require the caller's raw transport/installation ledger; this offline checker never executes phone operations or upgrades historical V23 SKIP."}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = check(json.loads(args.manifest.read_text(encoding="utf-8")), args.manifest.resolve().parent)
        code = 0
    except (InvalidEvidence, KeyError, TypeError, ValueError, OSError) as exc:
        result = {"status": "REJECTED_EVIDENCE", "error": f"{type(exc).__name__}: {exc}"}
        code = 1
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(result, ensure_ascii=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
