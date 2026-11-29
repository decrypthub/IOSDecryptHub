"""Execute actual current test-client HTTP/identity fences against an owned fixture.

This is a client/transport unit test, not an iOS capability implementation test.
Only an ephemeral loopback fixture is started; no phone or product server is used.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import unittest
import uuid
from device_test_client import DeviceBinding, DeviceTestClient, DeviceHTTPError, DeviceProtocolError


class Fixture(BaseHTTPRequestHandler):
    mode = "normal"
    requests = []
    generation = str(uuid.uuid4())
    pid = os.getpid()
    bundle = "owned.fixture"

    def log_message(self, *_):
        pass

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.requests.append((self.path, request))
        if self.mode == "redirect":
            self.send_response(302)
            self.send_header("Location", "/other")
            self.end_headers()
            return
        data = {"ok": True, "bundleId": self.bundle, "pid": self.pid, "processGeneration": self.generation}
        if request["operation"] == "get_process_identity":
            if self.mode == "wrong_pid": data["pid"] += 1
            if self.mode == "wrong_generation": data["processGeneration"] = str(uuid.uuid4())
            if self.mode == "wrong_bundle": data["bundleId"] = "foreign.fixture"
            if self.mode == "numeric_pid": data["pid"] = str(data["pid"])
        else:
            data = {"echo": request["arguments"], "ok": False}
        result = {"protocol": "idh.device/1", "requestId": request["requestId"], "ok": True, "data": data}
        if request["operation"] != "get_process_identity":
            if self.mode == "numeric_ok": result["ok"] = 1
            if self.mode == "wrong_id": result["requestId"] = str(uuid.uuid4())
            if self.mode == "wrong_protocol": result["protocol"] = "other/1"
            if self.mode == "extra_success": result["isError"] = False
            if self.mode == "old_envelope": result = {"content": [], "structuredContent": data, "isError": False}
            if self.mode in ("domain_error", "bad_error", "extra_error"):
                result.pop("data")
                result.update(ok=False, error={"code": "owned_rejection", "message": "real fixture rejection", "details": {"reason": "exact"}})
                if self.mode == "bad_error": result["error"]["details"] = []
                if self.mode == "extra_error": result["error"]["other"] = 1
            if self.mode == "http_error":
                self.send_response(413)
                self.end_headers()
                self.wfile.write(b"owned oversized request rejection")
                return
        encoded = json.dumps(result).encode()
        if self.mode == "bad_json" and request["operation"] != "get_process_identity": encoded = b"not json"
        if self.mode == "oversize" and request["operation"] != "get_process_identity": encoded = b"x" * 4194305
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        try: self.wfile.write(encoded)
        except (BrokenPipeError, ConnectionResetError): pass


class DeviceTestClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        Fixture.mode, Fixture.requests = "normal", []
        self.environment = {"IDH_DEVICE_URL": "http://127.0.0.1:%d" % self.server.server_port,
                            "IDH_BUNDLE": Fixture.bundle, "IDH_PID": str(Fixture.pid), "IDH_GENERATION": Fixture.generation}
        self.client = DeviceTestClient(DeviceBinding.from_environment(self.environment))

    def test_four_literal_inputs_are_required_without_network(self):
        for name in self.environment:
            with self.subTest(name=name), self.assertRaises(unittest.SkipTest):
                DeviceBinding.from_environment({k: v for k, v in self.environment.items() if k != name})
        self.assertEqual(Fixture.requests, [])

    def test_bad_origins_do_not_default_or_redirect(self):
        for url in ("", "ftp://host", "http://user:token@host", "http://host/api/device", "http://host?a=1", "http://host/#x", "http://host:99999", "http://host:bad"):
            with self.subTest(url=url), self.assertRaises((ValueError, unittest.SkipTest)):
                DeviceBinding.from_environment({**self.environment, "IDH_DEVICE_URL": url})
        self.assertEqual(Fixture.requests, [])

    def test_invalid_pid_and_generation_have_no_default(self):
        for pid in ("0", "1", "-1", "2.0", "true", " 2", "2147483648"):
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                DeviceBinding.from_environment({**self.environment, "IDH_PID": pid})
        for generation in ("old", Fixture.generation.upper(), "".join(Fixture.generation.split("-"))):
            with self.subTest(generation=generation), self.assertRaises(ValueError):
                DeviceBinding.from_environment({**self.environment, "IDH_GENERATION": generation})
        self.assertEqual(Fixture.requests, [])

    def test_current_wire_and_explicit_identity_before_operation(self):
        result = self.client.raw("owned_operation", {"value": 7})
        self.assertTrue(result["ok"])
        self.assertFalse(result["data"]["ok"], "inner business false must not rewrite outer success")
        self.assertEqual(len(Fixture.requests), 2)
        for path, request in Fixture.requests:
            self.assertEqual(path, "/api/device")
            self.assertEqual(set(request), {"protocol", "requestId", "operation", "arguments"})
            self.assertEqual(request["protocol"], "idh.device/1")
            self.assertEqual(request["arguments"]["bundleId"], Fixture.bundle)
            self.assertEqual(request["arguments"]["processGeneration"], Fixture.generation)
            self.assertNotIn("pid", request["arguments"], "PID is verified against real identity, not an unsupported schema field")
        self.assertEqual(Fixture.requests[0][1]["operation"], "get_process_identity")
        self.assertEqual(Fixture.requests[1][1]["operation"], "owned_operation")
        self.assertEqual(result["data"]["echo"]["value"], 7)

    def test_actual_foreign_identity_stops_before_operation(self):
        for mode in ("wrong_pid", "wrong_generation", "wrong_bundle", "numeric_pid"):
            Fixture.mode, Fixture.requests = mode, []
            with self.subTest(mode=mode), self.assertRaises(DeviceProtocolError):
                self.client.raw("owned_mutation", {"enabled": True})
            self.assertEqual(len(Fixture.requests), 1)
            self.assertEqual(Fixture.requests[0][1]["operation"], "get_process_identity")

    def test_arguments_cannot_replace_target(self):
        for key in ("bundleId", "processGeneration"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.client.raw("owned_mutation", {key: "foreign"})
        self.assertEqual(Fixture.requests, [])

    def test_response_protocol_request_id_and_exact_boolean_are_checked(self):
        for mode in ("numeric_ok", "wrong_id", "wrong_protocol", "extra_success", "old_envelope", "bad_json", "oversize"):
            Fixture.mode = mode
            with self.subTest(mode=mode), self.assertRaises(DeviceProtocolError):
                self.client.raw("owned_operation")

    def test_domain_error_is_preserved_not_unwrapped_or_suppressed(self):
        Fixture.mode = "domain_error"
        result = self.client.raw("owned_operation")
        self.assertIs(result["ok"], False)
        self.assertEqual(result["error"], {"code": "owned_rejection", "message": "real fixture rejection", "details": {"reason": "exact"}})
        self.assertNotIn("data", result)

    def test_error_shape_is_strict(self):
        for mode in ("bad_error", "extra_error"):
            Fixture.mode = mode
            with self.subTest(mode=mode), self.assertRaises(DeviceProtocolError): self.client.raw("owned_operation")

    def test_http_rejection_remains_a_real_transport_error(self):
        Fixture.mode = "http_error"
        with self.assertRaises(DeviceHTTPError) as error: self.client.raw("owned_operation")
        self.assertEqual(error.exception.status, 413)
        self.assertIn(b"owned oversized", error.exception.body)

    def test_redirect_is_not_followed(self):
        Fixture.mode = "redirect"
        with self.assertRaises(DeviceHTTPError) as error: self.client.raw("owned_mutation")
        self.assertEqual(error.exception.status, 302)
        self.assertEqual(len(Fixture.requests), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
