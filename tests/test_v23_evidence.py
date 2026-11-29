#!/usr/bin/env python3
"""Synthetic checker tests only. These results are NOT physical V23 evidence."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from verify_v23_evidence import InvalidEvidence, PHASES, SOCKET_LEAVES, check


class V23EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="idh-v23-validator-synthetic-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.identity = {"bundleId": "com.taisuii.cryptotesthost", "deviceId": "SYNTHETIC-NOT-A-PHONE",
                         "pid": 123, "processGeneration": "synthetic-current-generation"}
        self.manifest = {"schema": 1, "identity": self.identity, "phases": []}
        groups = {key: {"enabled": True, "leaves": {key: True}} for key in ("FILE_OPEN", "FILE_WRITE", "FILE_READ")}
        groups["NETWORK"] = {"enabled": True, "leaves": {**{key: True for key in SOCKET_LEAVES}, "NETWORK_HTTP": True}}
        settings = {"schemaVersion": 2, "capture": {"groups": groups}, "noise": {"untouched": "fixture"},
                    "logging": {"maxEntries": 2000}, "spoof": {"untouched": True}}
        for i, name in enumerate(PHASES):
            token = f"{i + 1:032x}"
            payload = f"IDH_V23_FILE_{token}\n"
            socket = [f"IDH_V23_SOCKET_{letter}_{token}\n" for letter in ("A", "B")]
            http = f"IDH_V23_HTTP_{token}\n"
            path = f"/owned/tmp/idh_v23_{token}/owned_probe.bin"
            anchor = 100 * (i + 1)
            receipt = {"schema": 1, "token": token, **self.identity, "file": path, "usesRealAPIs": True,
                       "configurationChangedByFixture": False, "ioOK": True, "reuseOK": True,
                       "socketFD": 7, "fileFD": 7, "reusedSocketFD": 7, "peerFD": 8,
                       "filePayload": payload, "socketPayloads": socket, "httpPayload": http,
                       "httpCompleted": True, "http": {"status": 200, "error": ""}}
            for key in ("closedSocketResult", "closedFileResult", "closedSecondSocketResult", "closedPeerResult"):
                receipt[key] = 0
            for key, data in (("socketA", socket[0]), ("socketB", socket[1]), ("fileTransfer", payload)):
                receipt[key] = {"exact": True, "written": len(data), "received": len(data)}
            self.write(f"{name}-receipt.json", receipt)
            rows = []
            references = []

            def event(category, algorithm, operation, detail, data=""):
                seq = anchor + len(rows) + 1
                row = {"seq": seq, "category": category, "algorithm": algorithm, "operation": operation,
                       "detail": detail, "inLen": len(data.encode()), "restoredFromJournal": False,
                       "pid": 123, "processGeneration": self.identity["processGeneration"]}
                rows.append(row)
                if data:
                    detail_row = {**row, "inputHex": data.encode().hex()}
                    filename = f"{name}-detail-{seq}.json"
                    self.write(filename, detail_row)
                    references.append({"file": filename})

            event(4, "open", "read/write", path)
            event(4, "write", "46 bytes", path)
            event(4, "read", "46 bytes", path, payload)
            event(6, "HTTP", "POST", f"http://127.0.0.1/?idh_v23={token}", http)
            if name != "SOCKET_OFF":
                for data in socket:
                    for operation in ("send", "recv"):
                        event(6, "SOCKET", operation, "fd=7", data)
            page = {"events": rows, "count": len(rows), "matched": len(rows)}
            self.write(f"{name}-page.json", page)
            document = copy.deepcopy(settings)
            if name == "SOCKET_OFF":
                for key in SOCKET_LEAVES:
                    document["capture"]["groups"]["NETWORK"]["leaves"][key] = False
            self.write(f"{name}-settings.json", {"raw": {"document": document}})
            self.manifest["phases"].append({"name": name, "anchorSeq": anchor, "endSeq": anchor + 50,
                "receipt": {"file": f"{name}-receipt.json"},
                "queryRequest": {"query": token, "since_seq": anchor, "limit": 1000,
                                 "process_generation": self.identity["processGeneration"]},
                "queryResponse": {"file": f"{name}-page.json"}, "details": references,
                "runtimeSettings": {"file": f"{name}-settings.json", "pointer": "/raw/document"}})

    def write(self, filename, value):
        (self.directory / filename).write_text(json.dumps(value), encoding="utf-8")

    def mutate(self, filename, mutation):
        value = json.loads((self.directory / filename).read_text(encoding="utf-8"))
        mutation(value)
        self.write(filename, value)

    def rejected(self):
        with self.assertRaises(InvalidEvidence):
            check(self.manifest, self.directory)

    def test_valid_synthetic_envelope_is_only_evidence_checker_pass(self):
        self.assertEqual(check(self.manifest, self.directory)["status"], "PASS_EVIDENCE_CHECKS_ONLY")

    def test_absence_without_positive_socket_baseline_rejected(self):
        def edit(page):
            page["events"] = [row for row in page["events"] if row["algorithm"] != "SOCKET"]
            page["count"] = page["matched"] = len(page["events"])
        self.mutate("BASELINE-page.json", edit)
        self.rejected()

    def test_incomplete_page_rejected(self):
        self.mutate("SOCKET_OFF-page.json", lambda page: page.update(matched=99))
        self.rejected()

    def test_stale_process_event_rejected(self):
        self.mutate("BASELINE-page.json", lambda page: page["events"][0].update(processGeneration="old-generation"))
        self.rejected()

    def test_stale_receipt_rejected(self):
        self.mutate("BASELINE-receipt.json", lambda receipt: receipt.update(processGeneration="old-generation"))
        self.rejected()

    def test_unobserved_natural_fd_reuse_rejected(self):
        self.mutate("BASELINE-receipt.json", lambda receipt: receipt.update(fileFD=9, reuseOK=False))
        self.rejected()

    def test_stale_file_mapping_extra_write_rejected(self):
        def edit(page):
            row = {**page["events"][1], "seq": 140}
            page["events"].append(row)
            page["count"] = page["matched"] = len(page["events"])
        self.mutate("BASELINE-page.json", edit)
        self.rejected()

    def test_restoration_of_whole_document_required(self):
        self.mutate("RESTORED-settings.json", lambda node: node["raw"]["document"]["noise"].update(untouched="changed"))
        self.rejected()

    def test_missing_full_blob_rejected(self):
        self.manifest["phases"][0]["details"] = []
        self.rejected()

    def test_category_filter_cannot_hide_socket_events(self):
        self.manifest["phases"][1]["queryRequest"]["category"] = "file"
        self.rejected()

    def test_failed_http_completion_rejected(self):
        self.mutate("SOCKET_OFF-receipt.json", lambda receipt: receipt.update(httpCompleted=False))
        self.rejected()

    def test_socket_off_does_not_imply_file_success(self):
        self.mutate("SOCKET_OFF-page.json", lambda page: page["events"][2].update(algorithm="unexpected"))
        self.rejected()


if __name__ == "__main__":
    unittest.main(verbosity=2)
