from __future__ import annotations

from email.message import Message

import pytest

from idh import process_transport
from idh.device_api import DeviceError
from idh.models import AppEndpoint


class Headers:
    def __init__(self, values):
        self.values = list(values)

    def get_content_type(self):
        return next((value.split(";", 1)[0] for name, value in self.values if name.casefold() == "content-type"), "text/plain")

    def get_all(self, name):
        folded = name.casefold()
        return [value for key, value in self.values if key.casefold() == folded] or None


class Response:
    def __init__(self, status, body, values):
        self.status = status
        self.body = body
        self.headers = Headers(values)
        self.reads = 0

    def read(self, *_args):
        self.reads += 1
        return self.body

    def getheaders(self):
        return self.headers.values


def fake_connection(monkeypatch, response):
    calls = []

    class Connection:
        def __init__(self, host, port, *, timeout):
            calls.append(("connect", host, port, timeout))

        def request(self, method, path, body=None, headers=None):
            calls.append(("request", method, path, body, headers))

        def getresponse(self):
            return response

        def close(self):
            pass

    monkeypatch.setattr(process_transport, "HTTPConnection", Connection)
    return calls


def endpoint():
    return AppEndpoint.from_url("http://127.0.0.1:18001")


def test_source_mismatch_is_rejected_before_reading_any_body(monkeypatch):
    response = Response(200, b"secret-artifact", [
        ("Content-Type", "application/octet-stream"),
        ("X-IDH-Process-Generation", "generation-b"),
        ("X-IDH-Process-Pid", "101"),
    ])
    fake_connection(monkeypatch, response)
    with pytest.raises(DeviceError) as error:
        process_transport.request_process_resource(
            endpoint(), "/api/apps/com.example.fixture/tools/dump/download?kind=bin",
            generation="generation-a", pid=101, binary=True)
    assert error.value.code == "process_source_mismatch"
    assert response.reads == 0


def test_binary_reply_preserves_actual_receipts_and_bounded_download_name(monkeypatch):
    response = Response(200, b"actual-bytes", [
        ("Content-Type", "application/octet-stream"),
        ("x-IDH-Process-Generation", "generation-a"),
        ("X-IDH-process-pid", "101"),
        ("Content-Disposition", "attachment; filename*=UTF-8''CryptoTestHost%20%E8%A7%A3%E5%AF%86.ipa"),
        ("Set-Cookie", "not-forwarded=yes"),
    ])
    calls = fake_connection(monkeypatch, response)
    reply = process_transport.request_process_resource(
        endpoint(), "/api/apps/com.example.fixture/tools/dump/download?kind=bin",
        generation="generation-a", pid=101, binary=True)
    assert reply.status == 200 and reply.body == b"actual-bytes"
    assert reply.source_headers == (("x-IDH-Process-Generation", "generation-a"), ("X-IDH-process-pid", "101"))
    assert reply.download_name == "CryptoTestHost 解密.ipa"
    assert calls[0][3] == 30


@pytest.mark.parametrize("headers,expected", [
    (['attachment; filename="Demo.ipa"'], "Demo.ipa"),
    (["attachment; filename*=UTF-8''Demo%20%E6%96%87%E4%BB%B6.zip"], "Demo 文件.zip"),
    (['attachment; filename="../Demo.ipa"'], None),
    (['attachment; filename="CON.ipa"'], None),
    (['attachment; filename="a.ipa"', 'attachment; filename="a.ipa"'], None),
])
def test_download_filename_is_presentation_only_and_never_a_path(headers, expected):
    assert process_transport.response_download_name(headers) == expected
