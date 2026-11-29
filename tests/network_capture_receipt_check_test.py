#!/usr/bin/env python3
"""Synthetic checker regressions only, never physical-device acceptance."""
import copy
import hashlib
import unittest

from network_capture_receipt_check import reconcile


def fixture():
    token = "owned-checker-synthetic-only"
    url = "http://127.0.0.1/ws?token=" + token
    drop_url = "http://127.0.0.1/ws-drop?token=" + token
    receipt = {"fixture": "IDH-owned-network-only-v1", "token": token,
               "websocket": {"taskIdentifier": 6, "drop": {"taskIdentifier": 7}}}
    expected = [("text", "IDH_OWNED_WS_中文".encode()), ("binary", b"\0\1\xffIDH"),
                ("text", b""), ("binary", b""), ("binary", bytes(range(256)) * 128)]
    events, server = [], []
    next_id = 0

    def row(operation, kind, data=b"", outcome="success", present=True, task=6):
        nonlocal next_id
        next_id += 1
        kept = min(8192, len(data))
        metadata = {"messageId": next_id, "source": {"url": url if task == 6 else drop_url, "taskIdentifier": task},
                    "phase": "complete", "outcome": outcome, "kind": kind, "messagePresent": present,
                    "length": len(data), "capturedBytes": kept, "truncated": len(data) > kept,
                    "errorCode": 0 if outcome == "success" else -999}
        event = {"algorithm": "WS", "operation": operation, "payload": metadata, "seq": next_id + 500}
        event[("output" if operation == "recv" else "input") + "Hex"] = data[:kept].hex()
        events.append(event)

    for kind, data in expected:
        row("send", kind, data)
        row("recv", kind, data)
        server.append({"kind": "ws-message", "path": "/ws?token=" + token,
                       "messageType": kind, "length": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    row("ping", "ping", present=False)
    row("send", "text", b"IDH_OWNED_AFTER_CANCEL", outcome="error")
    row("recv", "none", outcome="error", present=False, task=7)
    return receipt, events, server


def ws_checks(receipt, events, server):
    return {row["name"]: row["passed"] for row in reconcile(receipt, events, server)["checks"] if row["name"].startswith("ws_")}


class CheckerOrderTest(unittest.TestCase):
    def test_descending_device_order_preserves_all_exact_message_checks(self):
        receipt, events, server = fixture()
        ascending = ws_checks(receipt, events, server)
        descending = ws_checks(receipt, list(reversed(events)), server)
        self.assertTrue(all(ascending.values()), ascending)
        self.assertEqual(descending, ascending)

    def test_duplicate_id_rejected_not_deduplicated(self):
        receipt, events, server = fixture()
        events[1]["payload"]["messageId"] = events[0]["payload"]["messageId"]
        checks = ws_checks(receipt, events, server)
        self.assertFalse(checks["ws_unique_positive_message_ids"])
        self.assertFalse(checks["ws_send_five_real_message_bytes"])

    def test_invalid_id_types_and_nonpositive_rejected(self):
        for invalid in (True, False, 0, -1, "1", 1.0, None, [], {}):
            with self.subTest(invalid=invalid):
                receipt, events, server = fixture()
                events[0]["payload"]["messageId"] = invalid
                self.assertFalse(ws_checks(receipt, events, server)["ws_unique_positive_message_ids"])

    def test_reversal_does_not_hide_corrupt_prefix(self):
        receipt, events, server = fixture()
        events[0]["inputHex"] = "00"
        self.assertFalse(ws_checks(receipt, list(reversed(events)), server)["ws_send_five_real_message_bytes"])

    def test_unrelated_token_not_counted_or_reordered_into_fixture(self):
        receipt, events, server = fixture()
        unrelated = copy.deepcopy(events[0])
        unrelated["payload"]["source"]["url"] = "http://127.0.0.1/ws?token=another-fixture"
        events.append(unrelated)
        self.assertTrue(all(ws_checks(receipt, list(reversed(events)), server).values()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
