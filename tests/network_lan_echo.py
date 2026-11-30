#!/usr/bin/env python3
"""Owned-fixture HTTP/chunked + multi-message text/binary WebSocket echo.

No TLS interception, device access, port forwarding or permission changes.
Loopback by default; LAN requires an explicit --bind HOST. Synthetic input only.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import socket
import struct
import threading
import time
from urllib.parse import urlsplit

LIMIT = 2 * 1024 * 1024
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class EchoServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, address, events=None):
        super().__init__(address, Handler)
        self.events = events
        self.records = []
        self.record_lock = threading.Lock()

    def record(self, row):
        row = {"timeNs": time.time_ns(), **row}
        with self.record_lock:
            self.records.append(row)
            if self.events:
                with open(self.events, "a", encoding="utf-8") as output:
                    output.write(json.dumps(row, sort_keys=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "IDHOwnedNetwork/1"

    def log_message(self, *args):
        pass

    def exact(self, length):
        if length < 0 or length > LIMIT:
            raise ValueError("fixture byte limit")
        out = bytearray()
        while len(out) < length:
            piece = self.rfile.read(length - len(out))
            if not piece:
                raise EOFError("short fixture read")
            out.extend(piece)
        return bytes(out)

    def request_body(self):
        transfer = self.headers.get("Transfer-Encoding", "").lower()
        length = self.headers.get("Content-Length")
        if transfer and length is not None:
            raise ValueError("ambiguous HTTP framing")
        if transfer:
            if transfer != "chunked":
                raise ValueError("unsupported transfer encoding")
            out = bytearray()
            while True:
                line = self.rfile.readline(1025)
                if len(line) > 1024 or not line.endswith(b"\r\n"):
                    raise ValueError("bad chunk size line")
                token = line[:-2].split(b";", 1)[0]
                if not token or any(c not in b"0123456789abcdefABCDEF" for c in token):
                    raise ValueError("bad chunk size")
                size = int(token, 16)
                if size == 0:
                    total = 0
                    while True:
                        trailer = self.rfile.readline(1025)
                        total += len(trailer)
                        if total > 8192 or len(trailer) > 1024 or not trailer.endswith(b"\r\n"):
                            raise ValueError("bad chunk trailers")
                        if trailer == b"\r\n":
                            return bytes(out)
                if len(out) + size > LIMIT:
                    raise ValueError("fixture byte limit")
                out.extend(self.exact(size))
                if self.exact(2) != b"\r\n":
                    raise ValueError("missing chunk CRLF")
        size = int(length or 0)
        return self.exact(size)

    def reply(self, code, value):
        data = json.dumps(value, sort_keys=True).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        self.wfile.flush()

    def http(self):
        self.connection.settimeout(12)
        try:
            body = self.request_body()
        except (ValueError, EOFError, socket.timeout) as error:
            self.server.record({"kind": "http-framing-error", "path": self.path, "error": str(error)})
            self.close_connection = True
            self.reply(400, {"error": str(error)})
            return
        path = urlsplit(self.path)
        row = {"kind": "http", "method": self.command, "path": self.path,
               "framing": "chunked" if self.headers.get("Transfer-Encoding") else "content-length",
               "bodyLen": len(body), "bodySHA256": hashlib.sha256(body).hexdigest(),
               "bodyBase64": base64.b64encode(body[:65536]).decode(), "bodyPreviewTruncated": len(body) > 65536}
        self.server.record(row)
        if path.path == "/redirect307":
            self.send_response(307)
            self.send_header("Location", "/echo" + ("?" + path.query if path.query else ""))
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path.path == "/drop":
            self.close_connection = True
            self.connection.shutdown(socket.SHUT_RDWR)
        else:
            if path.path == "/delay":
                time.sleep(2)
            try:
                self.reply(200, row)
            except (BrokenPipeError, ConnectionResetError):
                self.server.record({"kind": "http-client-disconnected", "path": self.path})

    def ws_frame(self):
        first, second = self.exact(2)
        fin, opcode = bool(first & 0x80), first & 15
        if first & 0x70 or not second & 0x80:
            raise ValueError("RSV or unmasked client frame")
        length = second & 127
        if length == 126:
            length = struct.unpack("!H", self.exact(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self.exact(8))[0]
        if length > LIMIT or opcode >= 8 and (not fin or length > 125):
            raise ValueError("bad frame length")
        mask, payload = self.exact(4), self.exact(length)
        return fin, opcode, bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))

    def ws_send(self, opcode, payload):
        length = len(payload)
        header = bytes([0x80 | opcode])
        header += bytes([length]) if length < 126 else (b"\x7e" + struct.pack("!H", length) if length < 65536 else b"\x7f" + struct.pack("!Q", length))
        self.wfile.write(header + payload)
        self.wfile.flush()

    def websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        try:
            if len(base64.b64decode(key, validate=True)) != 16:
                raise ValueError("bad key")
        except ValueError:
            self.reply(400, {"error": "bad WebSocket key"})
            return
        accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self.connection.settimeout(12)
        self.server.record({"kind": "ws-handshake", "path": self.path})
        if urlsplit(self.path).path == "/ws-drop":
            self.connection.shutdown(socket.SHUT_RDWR)
            self.server.record({"kind": "ws-drop", "path": self.path})
            return
        pending_opcode, pending = None, bytearray()
        try:
            for _ in range(100):
                fin, opcode, payload = self.ws_frame()
                if opcode == 8:
                    self.ws_send(8, payload)
                    self.server.record({"kind": "ws-close", "path": self.path})
                    return
                if opcode == 9:
                    self.ws_send(10, payload)
                    self.server.record({"kind": "ws-ping", "path": self.path, "length": len(payload)})
                    continue
                if opcode == 10:
                    continue
                if opcode in (1, 2) and pending_opcode is None:
                    pending_opcode = opcode
                elif opcode != 0 or pending_opcode is None:
                    raise ValueError("unexpected continuation")
                pending.extend(payload)
                if len(pending) > LIMIT:
                    raise ValueError("message byte limit")
                if fin:
                    message = bytes(pending)
                    if pending_opcode == 1:
                        message.decode("utf-8")
                    self.server.record({"kind": "ws-message", "path": self.path, "messageType": "text" if pending_opcode == 1 else "binary",
                                        "length": len(message), "sha256": hashlib.sha256(message).hexdigest(), "base64": base64.b64encode(message[:65536]).decode()})
                    self.ws_send(pending_opcode, message)
                    pending_opcode, pending = None, bytearray()
            raise ValueError("frame limit")
        except (EOFError, ValueError, UnicodeError, OSError) as error:
            self.server.record({"kind": "ws-transport-error", "path": self.path, "error": str(error)})

    def do_GET(self):
        if urlsplit(self.path).path in ("/ws", "/ws-drop") and self.headers.get("Upgrade", "").lower() == "websocket":
            self.websocket()
        else:
            self.http()

    do_POST = http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--events", help="Append owned-fixture receipts to this JSONL")
    args = parser.parse_args()
    with EchoServer((args.bind, args.port), args.events) as server:
        print(json.dumps({"kind": "listening", "host": args.bind, "port": server.server_port}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
