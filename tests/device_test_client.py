"""Explicit owned-device fixture client for the current idh.device/1 API.

Never selects, launches, injects or restarts an application. Four literal inputs
are mandatory. A real identity preflight binds each operation to bundle/G/PID;
there are no old-phone MCP envelopes, protocol fallbacks or default targets.
"""
from dataclasses import dataclass
import json
import os
import re
import sys
import unittest
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, ProxyHandler, HTTPRedirectHandler
import uuid

ENVIRONMENT = ("IDH_DEVICE_URL", "IDH_BUNDLE", "IDH_PID", "IDH_GENERATION")


class DeviceProtocolError(RuntimeError):
    pass


class DeviceHTTPError(RuntimeError):
    def __init__(self, status, body):
        self.status, self.body = status, body
        super().__init__("device HTTP %d: %r" % (status, body[:256]))


@dataclass(frozen=True)
class DeviceBinding:
    url: str
    bundle: str
    pid: int
    generation: str

    @classmethod
    def from_environment(cls, environment=None):
        environment = os.environ if environment is None else environment
        missing = [name for name in ENVIRONMENT if not environment.get(name)]
        if missing:
            raise unittest.SkipTest("explicit owned-device inputs required: " + ", ".join(missing))
        url, bundle, pid, generation = (environment[name] for name in ENVIRONMENT)
        parsed = urlsplit(url)
        if (parsed.scheme not in ("http", "https") or not parsed.hostname or
                parsed.username is not None or parsed.password is not None or
                parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("IDH_DEVICE_URL must be an explicit HTTP(S) origin without credentials/path/query")
        try:
            port = parsed.port
        except ValueError as error:
            raise ValueError("invalid IDH_DEVICE_URL port") from error
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("invalid IDH_DEVICE_URL port")
        if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or int(pid) < 2 or int(pid) > 2147483647:
            raise ValueError("IDH_PID must be the explicit actual process PID")
        if (not isinstance(bundle, str) or not bundle or len(bundle.encode("utf-8")) > 255 or
                any(ord(c) < 33 for c in bundle) or "/" in bundle or "\\" in bundle):
            raise ValueError("invalid explicit IDH_BUNDLE")
        try:
            canonical = str(uuid.UUID(generation))
        except (ValueError, AttributeError) as error:
            raise ValueError("IDH_GENERATION must be the exact process UUID") from error
        if canonical != generation:
            raise ValueError("IDH_GENERATION must be canonical lower-case UUID")
        return cls(url.rstrip("/"), bundle, int(pid), generation)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class DeviceTestClient:
    def __init__(self, binding):
        self.binding = binding
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _request(self, operation, arguments):
        request_id = str(uuid.uuid4())
        body = json.dumps({"protocol": "idh.device/1", "requestId": request_id,
                           "operation": operation, "arguments": arguments},
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
        request = Request(self.binding.url + "/api/device", body,
                          {"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
        try:
            with self.opener.open(request, timeout=40) as response:
                encoded = response.read(4194305)
        except HTTPError as error:
            raise DeviceHTTPError(error.code, error.read(4096)) from error
        if len(encoded) > 4194304:
            raise DeviceProtocolError("device response exceeds the 4 MiB contract")
        try:
            result = json.loads(encoded)
        except (ValueError, UnicodeDecodeError) as error:
            raise DeviceProtocolError("device response is not UTF-8 JSON") from error
        if (not isinstance(result, dict) or result.get("protocol") != "idh.device/1" or
                result.get("requestId") != request_id or type(result.get("ok")) is not bool):
            raise DeviceProtocolError("device protocol/request ID/strict result flag mismatch")
        if result["ok"]:
            if set(result) != {"protocol", "requestId", "ok", "data"} or not isinstance(result["data"], dict):
                raise DeviceProtocolError("invalid device success shape")
        else:
            error = result.get("error")
            if (set(result) != {"protocol", "requestId", "ok", "error"} or not isinstance(error, dict) or
                    set(error) not in ({"code", "message"}, {"code", "message", "details"}) or
                    not isinstance(error.get("code"), str) or not error["code"] or
                    not isinstance(error.get("message"), str) or
                    ("details" in error and not isinstance(error["details"], dict))):
                raise DeviceProtocolError("invalid device error shape")
        return result

    def raw(self, operation, arguments=None):
        arguments = {} if arguments is None else arguments
        if not isinstance(arguments, dict) or any(name in arguments for name in ("bundleId", "processGeneration")):
            raise ValueError("operation arguments cannot replace the explicit target binding")
        target = {"bundleId": self.binding.bundle, "processGeneration": self.binding.generation}
        identity = self._request("get_process_identity", target)
        if not identity["ok"]:
            raise DeviceProtocolError("explicit target preflight failed: " + repr(identity["error"]))
        actual = identity["data"]
        if (actual.get("bundleId") != self.binding.bundle or actual.get("processGeneration") != self.binding.generation or
                type(actual.get("pid")) is not int or actual["pid"] != self.binding.pid):
            raise DeviceProtocolError("actual bundle/generation/PID does not match the explicit fixture")
        return self._request(operation, {**arguments, **target})


def raw_device_call(operation, arguments=None):
    return DeviceTestClient(DeviceBinding.from_environment()).raw(operation, arguments)


def require_device_environment():
    try:
        return DeviceBinding.from_environment()
    except unittest.SkipTest as reason:
        print("SKIP: " + str(reason))
        raise SystemExit(0)


if __name__ == "__main__":
    import argparse
    require_device_environment()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--operation", required=True)
    parser.add_argument("--arguments", default="{}")
    options = parser.parse_args()
    arguments = json.loads(options.arguments)
    print(json.dumps(raw_device_call(options.operation, arguments), ensure_ascii=False))
