#!/usr/bin/env python3
"""Real host sockets against the owned fixture; NOT an iOS hook test."""
import base64
import hashlib
import http.client
import json
import socket
import struct
import threading
import unittest
from network_lan_echo import EchoServer


class EchoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = EchoServer(("127.0.0.1", 0))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def http(self, path, data, chunked=False):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        client.request("POST", path, body=data, encode_chunked=chunked)
        response = client.getresponse()
        code, headers, body = response.status, dict(response.getheaders()), response.read()
        client.close()
        return code, headers, json.loads(body) if body else None

    def test_http_fixed_binary(self):
        data = bytes(range(256)) * 10
        code, _, row = self.http("/echo?case=fixed", data)
        self.assertEqual(code, 200)
        self.assertEqual(row["bodyLen"], len(data))
        self.assertEqual(base64.b64decode(row["bodyBase64"]), data)

    def test_http_chunked_short_reads(self):
        chunks = [b"IDH_", b"OWNED_", bytes(range(256)), b"_END"]
        code, _, row = self.http("/echo?case=chunked", iter(chunks), True)
        self.assertEqual(code, 200)
        self.assertEqual(row["framing"], "chunked")
        self.assertEqual(row["bodySHA256"], hashlib.sha256(b"".join(chunks)).hexdigest())
        self.assertEqual(base64.b64decode(row["bodyBase64"]), b"".join(chunks))

    def test_http_large_and_retry_bodies_distinct(self):
        data = bytes(range(256)) * 1024
        code, _, row = self.http("/echo?case=large", iter([data[:3], data[3:]]), True)
        self.assertEqual(code, 200)
        self.assertEqual(row["bodyLen"], 262144)
        self.assertTrue(row["bodyPreviewTruncated"])
        self.assertEqual(row["bodySHA256"], hashlib.sha256(data).hexdigest())
        code, headers, _ = self.http("/redirect307?case=retry", iter([b"attempt-one"]), True)
        self.assertEqual(code, 307)
        self.assertEqual(headers["Location"], "/echo?case=retry")
        code, _, row = self.http(headers["Location"], iter([b"attempt-two"]), True)
        self.assertEqual(code, 200)
        self.assertEqual(base64.b64decode(row["bodyBase64"]), b"attempt-two")

    def ws(self, path="/ws"):
        client = socket.create_connection(("127.0.0.1", self.server.server_port), timeout=5)
        stream = client.makefile("rb")
        key = base64.b64encode(bytes(range(16))).decode()
        client.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n\r\n".encode())
        self.assertIn(b"101", stream.readline())
        while stream.readline() != b"\r\n":
            pass
        return client, stream

    @staticmethod
    def send(client, opcode, data, fin=True, short=False):
        mask = b"IDH!"
        size = len(data)
        frame = bytes([(0x80 if fin else 0) | opcode])
        frame += bytes([0x80 | size]) if size < 126 else b"\xfe" + struct.pack("!H", size)
        frame += mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        if short:
            for byte in frame:
                client.sendall(bytes([byte]))
        else:
            client.sendall(frame)

    @staticmethod
    def receive(stream):
        header = stream.read(2)
        if not header:
            return None, b""
        opcode, size = header[0] & 15, header[1] & 127
        if size == 126:
            size = struct.unpack("!H", stream.read(2))[0]
        elif size == 127:
            size = struct.unpack("!Q", stream.read(8))[0]
        return opcode, stream.read(size)

    def test_ws_multi_text_binary_empty_ping_fragment(self):
        client, stream = self.ws()
        try:
            for opcode, data in [(1, "IDH_OWNED_中文".encode()), (2, bytes(range(256))), (1, b""), (2, b""), (9, b"ping")]:
                self.send(client, opcode, data, short=True)
                self.assertEqual(self.receive(stream), (10 if opcode == 9 else opcode, data))
            self.send(client, 1, b"fragment-", fin=False, short=True)
            self.send(client, 0, b"end", short=True)
            self.assertEqual(self.receive(stream), (1, b"fragment-end"))
            self.send(client, 8, b"\x03\xe8")
            self.assertEqual(self.receive(stream), (8, b"\x03\xe8"))
        finally:
            stream.close()
            client.close()

    def test_ws_drop_is_not_message(self):
        before = len([row for row in self.server.records if row["kind"] == "ws-message" and row["path"] == "/ws-drop"])
        client, stream = self.ws("/ws-drop")
        try:
            self.assertEqual(self.receive(stream), (None, b""))
        finally:
            stream.close()
            client.close()
        after = len([row for row in self.server.records if row["kind"] == "ws-message" and row["path"] == "/ws-drop"])
        self.assertEqual(before, after)

    def test_http_drop_reports_real_error(self):
        with self.assertRaises(http.client.RemoteDisconnected):
            self.http("/drop", b"IDH_OWNED_DROP")


if __name__ == "__main__":
    unittest.main(verbosity=2)
