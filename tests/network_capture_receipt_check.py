#!/usr/bin/env python3
"""Strict owned-network receipt/server/full-Agent-event reconciliation.

Reads files only; never connects, clears, injects, or changes a device. Exit 1 is
a real missing/mismatched observation, not an instruction to loosen assertions.
The caller supplies device/build identity evidence separately: host fixture I/O
or these synthetic unit tests must not be promoted to physical acceptance.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def token_of(url: str) -> str:
    return parse_qs(urlsplit(url).query).get("token", [""])[0]


def payload(row: dict) -> dict:
    return row.get("payload", {})


def event_bytes(row: dict, direction: str) -> bytes | None:
    value = row.get(direction + "Hex")
    if not isinstance(value, str):
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        return None


def normalize_receipt(value: dict) -> dict:
    if "result" in value and isinstance(value["result"], dict):
        value = value["result"]
    return value.get("receipt", value)


def normalize_events(value: dict | list) -> list[dict]:
    if isinstance(value, list):
        return value
    if isinstance(value.get("events"), list):
        return value["events"]
    raise ValueError("events must be a full detail array or an object with events[]")


def reconcile(receipt: dict, events: list[dict], server: list[dict]) -> dict:
    checks = []

    def check(name: str, passed: bool, **observed):
        checks.append({"name": name, "passed": bool(passed), **observed})

    token = receipt.get("token", "")
    check("explicit_fixture_identity", receipt.get("fixture") == "IDH-owned-network-only-v1" and bool(token), token=token)
    io = receipt.get("checks", {})
    expected_io = {"httpStream", "httpFileStream", "httpLargeStream", "cancel", "httpFailure", "streamRetry", "wsMessages", "wsPing", "wsSendFailure", "wsReceiveFailure"}
    check("fixture_actual_io", receipt.get("ok") is True and expected_io.issubset(io) and all(io[key] == True for key in expected_io), checks=io)
    owned_server = [row for row in server if token_of(row.get("path", "")).startswith(token)] if token else []

    def matching_http(row):
        # Only request detail with the complete unique URL plus stream payload is
        # accepted; summary previews, handshakes and another token cannot pass.
        return [event for event in events if row.get("url", "\0") in event.get("detail", "").split() and payload(event).get("requestBody", {}).get("source") == "HTTPBodyStream"]

    for key in ("httpStream", "httpFileStream", "httpLargeStream"):
        row = receipt.get(key, {})
        expected_length = row.get("expectedLength", -1)
        expected_sha = row.get("expectedSHA256", "")
        matches = [x for x in owned_server if x.get("kind") == "http" and token_of(x.get("path", "")) == token_of(row.get("url", ""))]
        server_good = [x for x in matches if x.get("bodyLen") == expected_length and x.get("bodySHA256") == expected_sha]
        check(key + ":server_body", len(server_good) == 1 and bool(expected_sha), matches=len(matches), expectedLength=expected_length)
        captures = matching_http(row)
        if len(captures) != 1 or not server_good:
            check(key + ":captured_body", False, captures=len(captures), reason="one full matching Agent detail and actual server body required")
            continue
        event = captures[0]
        body = payload(event)["requestBody"]
        attempts = body.get("attempts", [])
        selected = [x for x in attempts if x.get("attempt") == body.get("selectedAttempt")]
        preview = event_bytes(event, "input")
        server_preview = base64.b64decode(server_good[0]["bodyBase64"], validate=True)
        latest = selected[0] if len(selected) == 1 else {}
        limit = body.get("prefixLimitPerAttempt", 0)
        kept = min(expected_length, limit) if isinstance(expected_length, int) and isinstance(limit, int) and limit > 0 else -1
        good = (body.get("state") == "observed-read-bytes" and body.get("outcome") == "complete"
                and not body.get("captureInterrupted") and not latest.get("taskAssociationAmbiguous")
                and latest.get("observedBytes") == expected_length and latest.get("capturedBytes") == kept
                and preview is not None and len(preview) == kept and preview == server_preview[:kept]
                and bool(latest.get("truncated")) == (expected_length > kept))
        check(key + ":captured_body", good, state=body.get("state"), observedBytes=latest.get("observedBytes"), capturedBytes=latest.get("capturedBytes"), expectedLength=expected_length)

    retry = receipt.get("httpRetry", {})
    retry_events = matching_http(retry)
    retry_ok = False
    if len(retry_events) == 1:
        body = payload(retry_events[0])["requestBody"]
        attempts = body.get("attempts", [])
        last = [x for x in attempts if x.get("attempt") == body.get("selectedAttempt")]
        raw = event_bytes(retry_events[0], "input")
        retry_ok = (body.get("outcome") == "complete" and len(attempts) >= 2 and len(last) == 1
                    and last[0].get("source") in ("delegate-needNewBodyStream", "original-stream-reopen")
                    and last[0].get("observedBytes") == retry.get("retryLength")
                    and raw is not None and digest(raw) == retry.get("retrySHA256"))
    check("retry_independent_latest_not_concatenated", retry_ok, captures=len(retry_events))

    for key, outcome in (("httpCancellation", "cancelled"), ("httpFailure", "error")):
        found = matching_http(receipt.get(key, {}))
        check(key + ":real_outcome", len(found) == 1 and payload(found[0])["requestBody"].get("outcome") == outcome, captures=len(found))

    ws = receipt.get("websocket", {})
    owned_ws = [x for x in events if x.get("algorithm") == "WS" and token_of(payload(x).get("source", {}).get("url", "")) == token]
    message_ids = [payload(x).get("messageId") for x in owned_ws]
    ids_valid = bool(message_ids) and all(type(value) is int and value > 0 for value in message_ids)
    ids_valid = ids_valid and len(message_ids) == len(set(message_ids))
    check("ws_unique_positive_message_ids", ids_valid, messages=len(message_ids))
    # Device queries may return descending seq while host fixtures append in
    # completion order. The producer's unique messageId is the explicit order;
    # do not zip an unspecified response-array order to the request sequence.
    ws_events = sorted([x for x in owned_ws if payload(x).get("source", {}).get("taskIdentifier") == ws.get("taskIdentifier")], key=lambda x: payload(x)["messageId"]) if ids_valid else []
    expected = [("text", "IDH_OWNED_WS_中文".encode()), ("binary", bytes([0, 1, 255]) + b"IDH"), ("text", b""), ("binary", b""), ("binary", bytes(range(256)) * 128)]
    server_messages = [x for x in owned_server if x.get("kind") == "ws-message" and urlsplit(x.get("path", "")).path == "/ws"]
    check("ws_actual_server_messages", len(server_messages) == 5 and all(x.get("messageType") == kind and x.get("length") == len(data) and x.get("sha256") == digest(data) for x, (kind, data) in zip(server_messages, expected)), messages=len(server_messages))
    for operation, direction in (("send", "input"), ("recv", "output")):
        success = [x for x in ws_events if x.get("operation") == operation and payload(x).get("phase") == "complete" and payload(x).get("outcome") == "success"]
        good = len(success) == 5
        for event, (kind, data) in zip(success, expected):
            metadata = payload(event)
            preview = event_bytes(event, direction)
            kept = min(len(data), 8192)
            good = good and (metadata.get("kind") == kind and metadata.get("messagePresent") is True
                             and metadata.get("length") == len(data) and metadata.get("capturedBytes") == kept
                             and preview == data[:kept] and bool(metadata.get("truncated")) == (len(data) > kept)
                             and metadata.get("errorCode") == 0)
        check("ws_" + operation + "_five_real_message_bytes", good, messages=len(success))
    check("ws_ping_real_completion", sum(x.get("operation") == "ping" and payload(x).get("outcome") == "success" and payload(x).get("phase") == "complete" for x in ws_events) == 1)
    check("ws_send_failure_not_success", sum(x.get("operation") == "send" and payload(x).get("outcome") == "error" and payload(x).get("phase") == "complete" and payload(x).get("errorCode") != 0 for x in ws_events) == 1)
    dropped = [x for x in events if x.get("algorithm") == "WS" and x.get("operation") == "recv" and payload(x).get("source", {}).get("taskIdentifier") == ws.get("drop", {}).get("taskIdentifier") and token_of(payload(x).get("source", {}).get("url", "")) == token and urlsplit(payload(x).get("source", {}).get("url", "")).path == "/ws-drop"]
    check("ws_receive_failure_not_message", len(dropped) == 1 and payload(dropped[0]).get("outcome") == "error" and payload(dropped[0]).get("phase") == "complete" and payload(dropped[0]).get("errorCode") != 0 and payload(dropped[0]).get("messagePresent") is False)
    return {"ok": all(x["passed"] for x in checks), "boundary": "reconciled supplied full fixture/server/Agent details; physical device/build identity is separate", "checks": checks}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--events", required=True, type=Path)
    parser.add_argument("--server", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    receipt = normalize_receipt(json.loads(args.receipt.read_text("utf8")))
    events = normalize_events(json.loads(args.events.read_text("utf8")))
    server = [json.loads(line) for line in args.server.read_text("utf8").splitlines() if line.strip()]
    result = reconcile(receipt, events, server)
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        if args.output.exists():
            raise FileExistsError("preserve previous evidence; choose a fresh output path")
        args.output.write_text(text, "utf8")
    print(text, end="")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
