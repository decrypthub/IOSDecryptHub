"""Regression tests for bugs caught during 2027-01-02 live sandbox dogfooding on .148/.192."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from idh.application import ApplicationService, _guard_operation_inputs
from idh.device_api import DeviceError
from idh.device_mcp import DeviceMCPServer
from test_device_application import Device, operation, service


def _service_with_mem_and_file() -> tuple[ApplicationService, Device]:
    native = Device()
    read_mem = operation("read_memory", process=True)
    read_mem["inputSchema"] = {
        "type": "object",
        "required": ["address"],
        "properties": {
            "address": {"type": "string"},
            "size": {"type": "integer"},
        },
    }
    read_file = operation("read_file", process=True)
    read_file["inputSchema"] = {
        "type": "object",
        "required": ["path"],
        "properties": {"path": {"type": "string"}},
    }
    native.process_ops.extend([read_mem, read_file])
    return service(native)


def test_guard_rejects_malformed_address_and_batch_inlines_schema() -> None:
    app, native = _service_with_mem_and_file()
    server = DeviceMCPServer(app)

    # Direct invoke fails loudly with invalid_arguments before touching device
    with pytest.raises(DeviceError) as exc_info:
        app.invoke("read_memory", {"address": "not-a-hex-address", "size": 16}, resolve_unique_process=True)
    assert exc_info.value.code == "invalid_arguments"
    assert not any(op == "read_memory" for op, _ in native.calls)

    # Valid hex address passes guard
    _guard_operation_inputs("read_memory", {"address": "0x100004000", "size": 16})
    _guard_operation_inputs("oop_hw_watch", {"addr": 0x100004000})

    # Inside idh_batch_operations, invalid address returns invalid_arguments + expectedSchema!
    reply = server.handle({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "idh_batch_operations",
            "arguments": {
                "steps": [
                    {"operation": "get_stats"},
                    {"operation": "read_memory", "arguments": {"address": "not-a-hex-address", "size": 16}},
                ],
                "stop_on_error": False,
            },
        },
    })
    assert reply is not None
    sc = reply["result"]["structuredContent"]
    assert sc["succeeded"] == 1 and sc["failed"] == 1
    bad = sc["results"][1]
    assert bad["ok"] is False
    assert bad["error"]["code"] == "invalid_arguments"
    assert "expectedSchema" in (bad["error"].get("details") or {})


def test_pull_file_and_read_file_reject_path_traversal_clearly(tmp_path: Path) -> None:
    app, native = _service_with_mem_and_file()

    with pytest.raises(DeviceError) as exc_pull:
        app.pull_sandbox_file("../Info.plist", tmp_path / "out.plist", force=True)
    assert exc_pull.value.code == "invalid_arguments"
    assert "traversal" in exc_pull.value.message.lower()
    assert not any(op == "read_file" for op, _ in native.calls)

    with pytest.raises(DeviceError) as exc_read:
        app.invoke("read_file", {"path": "/var/mobile/Containers/Data/../../etc/passwd"}, resolve_unique_process=True)
    assert exc_read.value.code == "invalid_arguments"
    assert "traversal" in exc_read.value.message.lower()
    assert not any(op == "read_file" for op, _ in native.calls)


def test_idh_pull_image_mcp_defaults_full_macho_true_unless_sliced(tmp_path: Path) -> None:
    app, _ = _service_with_mem_and_file()
    recorded: list[dict[str, Any]] = []

    def _fake_pull_image(output: str | Path, **kwargs: Any) -> dict[str, Any]:
        recorded.append({"output": str(output), **kwargs})
        return {"ok": True, "path": str(output), "fullMacho": kwargs.get("full_macho")}

    app.pull_image = _fake_pull_image  # type: ignore[method-assign]
    server = DeviceMCPServer(app)

    # 1. Omitted full_macho/offset/size -> defaults full_macho=True
    r1 = server.handle({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "idh_pull_image", "arguments": {
            "output": str(tmp_path / "full.macho"), "image": "main", "allow_mutation": True,
        }},
    })
    assert r1 is not None and recorded[-1]["full_macho"] is True

    # 2. Explicit offset/size without full_macho -> defaults full_macho=False
    r2 = server.handle({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "idh_pull_image", "arguments": {
            "output": str(tmp_path / "slice.bin"), "image": "main", "offset": 0, "size": 4096, "allow_mutation": True,
        }},
    })
    assert r2 is not None and recorded[-1]["full_macho"] is False

    # 3. Explicit full_macho=False is respected
    r3 = server.handle({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "idh_pull_image", "arguments": {
            "output": str(tmp_path / "text.bin"), "image": "main", "full_macho": False, "allow_mutation": True,
        }},
    })
    assert r3 is not None and recorded[-1]["full_macho"] is False


def test_native_source_contracts_for_sandbox_fixes() -> None:
    repo = Path(__file__).resolve().parents[2]
    analysis_src = (repo / "src" / "core" / "analysis.m").read_text(encoding="utf-8")
    hazard_idx = analysis_src.index("analysis_check_vmp_dispatcher_hazard")
    hazard_block = analysis_src[hazard_idx:hazard_idx + 12000]
    assert "\u2014" not in hazard_block, "Use pure ASCII '--' in VMP hazard error messages"

    dh_files_src = (repo / "src" / "core" / "dh_files.m").read_text(encoding="utf-8")
    assert "path traversal ('..')" in dh_files_src

    mem_src = (repo / "src" / "core" / "capabilities" / "dh_capability_memory.m").read_text(encoding="utf-8")
    assert "endptr == rawAddr" in mem_src
