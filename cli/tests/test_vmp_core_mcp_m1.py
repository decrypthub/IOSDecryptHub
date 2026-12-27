"""M1 End-to-End Tests for unified `vmp_core` + all 8 native `vmp_*` MCP tools (IDH DeviceMCPServer)."""
from __future__ import annotations

import base64
from pathlib import Path

import pytest

from idh.application import ApplicationService
from idh.device_api import DeviceClient
from idh.device_mcp import DeviceMCPServer
from idh.models import AppEndpoint

WORKSPACE = Path(__file__).resolve().parents[4]
BENCH_SO = WORKSPACE / "ADH/AndroidDecryptHub/vmp-benchmark/build/libadhvmp_bench.so"
BENCH_ORACLE = WORKSPACE / "ADH/AndroidDecryptHub/vmp-benchmark/tools/vmp_cc.py"


class _StubApp(ApplicationService):
    def __init__(self):
        self.client = DeviceClient(AppEndpoint.from_url("http://127.0.0.1:1"))
        self.pages = {
            0x55550000: b"IOS_LAZY_PAGE_DATA" + b"\x00" * (4096 - 18),
            0x70000000: b"\x22" * 4096,
        }

    def invoke(self, operation, arguments=None, *, allow_mutation=False, resolve_unique_process=False):
        if operation == "read_memory":
            va = int(arguments["addr"], 0)
            sz = int(arguments["size"])
            page = va & ~0xFFF
            blob = self.pages.get(page)
            if blob is None:
                return {"ok": False, "error": "unmapped"}
            off = va - page
            return {"ok": True, "base64": base64.b64encode(blob[off:off + sz]).decode("ascii")}
        return {"ok": True}


@pytest.mark.skipif(not BENCH_SO.is_file(), reason="compiled VMP benchmark .so not present")
def test_idh_device_mcp_exposes_and_executes_vmp_tools(tmp_path):
    srv = DeviceMCPServer(_StubApp())

    def _call(name: str, arguments: dict) -> dict:
        resp = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        assert "result" in resp and resp["result"].get("isError") is not True, resp
        return resp["result"]["structuredContent"]

    # 1. Snapshot via IDH live bridge
    snap = _call("vmp_snapshot_for_emu", {
        "output_dir": str(tmp_path / "ios_bundle"),
        "regs": {"sp": "0x70000100", "x0": "0x55550000"},
        "stack_bytes": 4096,
    })
    assert snap["ok"] is True and snap["platform"] == "ios" and snap["segmentCount"] >= 2

    # 2. Binary analysis + Oracle 25/25 verification on L2 (x30 + 151KB white-box AES)
    an = _call("vmp_analyze_binary", {"path": str(BENCH_SO), "use_cache": False})
    assert len(an["x30InlineDispatchers"]) >= 1
    assert an["whiteboxLutCandidates"][0]["sizeBytes"] == 151552

    ver = _call("vmp_verify_oracle", {
        "binary": str(BENCH_SO),
        "symbol": "vmp_l2_sign",
        "candidate_script": str(BENCH_ORACLE),
        "candidate_func": "compute_l2",
        "count": 25,
    })
    assert ver["ok"] is True and ver["passed"] == 25 and ver["parityRate"] == 1.0
