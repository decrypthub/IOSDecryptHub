"""Regression tests for 2026-12-27 IDH CLI & VMP trace analyzer audit fixes."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from idh import cli, doctor, usbmux
from idh.application import ApplicationService
from idh.device_api import DeviceError
from idh.models import AppEndpoint
from idh.prompts import PromptStore
from idh.trace_analysis import (
    analyze_vmp_rows,
    load_trace_file,
    normalize_trace_row,
    slice_trace_rows,
)


def test_idh_call_quick_triage_and_read_memory_chain_and_strict_allow_mutation(monkeypatch, capsys):
    recorded: list[tuple[str, dict]] = []

    class _FakeService:
        def quick_triage(self, *, bundle_id=None, generation=None):
            recorded.append(("quick_triage", {"bundle_id": bundle_id, "generation": generation}))
            return {"ok": True, "triage": True}

        def read_memory_chain(self, address, *, offsets=None, size=64, strip_pac=True, bundle_id=None, generation=None):
            recorded.append(("read_memory_chain", {
                "address": address, "offsets": offsets, "size": size,
                "strip_pac": strip_pac, "bundle_id": bundle_id, "generation": generation,
            }))
            return {"ok": True, "finalAddress": "0x1000"}

        def batch_operations(self, steps, *, bundle_id=None, generation=None, allow_mutation=False,
                             stop_on_error=True, resolve_unique_process=False):
            recorded.append(("batch_operations", {
                "steps": steps, "allow_mutation": allow_mutation, "stop_on_error": stop_on_error,
            }))
            return {"ok": True, "allow_mutation": allow_mutation}

    ep = AppEndpoint.from_url("http://127.0.0.1:18088").with_kind("device")
    monkeypatch.setattr(cli.connections, "manual_endpoints", lambda *a, **kw: [ep])
    monkeypatch.setattr(cli.connections, "resolve_device", lambda *a, **kw: ep)
    monkeypatch.setattr(cli, "_device_client", lambda endpoint: None)
    monkeypatch.setattr(cli, "ApplicationService", lambda client: _FakeService())

    rc1 = cli.main(["call", "quick_triage", "--arguments", '{"bundleId":"com.demo","event_limit":5}', "--json"])
    assert rc1 == 0
    assert json.loads(capsys.readouterr().out)["triage"] is True

    rc2 = cli.main([
        "call", "read_memory_chain",
        "--arguments", '{"image":"Demo","image_offset":"0x20","offsets":[8],"size":32,"stripPac":false}',
        "--json",
    ])
    assert rc2 == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert recorded[-1][1]["address"] == "Demo+0x20"
    assert recorded[-1][1]["strip_pac"] is False

    # String "false" must NOT coerce via bool("false") -> True
    rc3 = cli.main([
        "call", "batch_operations",
        "--arguments", '{"steps":[{"operation":"stop_app"}],"allow_mutation":"false"}',
        "--json",
    ])
    assert rc3 == 0
    assert recorded[-1][1]["allow_mutation"] is False


def test_load_trace_file_multiline_json_and_bom_and_validation(tmp_path: Path):
    pretty = tmp_path / "pretty.json"
    pretty.write_text(
        json.dumps({"instructions": [{"pc": "0x1000", "disasm": "mov x0, #1", "sp": 0x7000, "regs": ["0x1", None]}]}, indent=2),
        encoding="utf-8-sig",
    )
    rows = load_trace_file(pretty)
    assert len(rows) == 1
    assert rows[0]["addr"] == "0x1000"
    assert rows[0]["sp"] == "0x7000"
    assert rows[0]["regs"] == ["0x1", "0x0"]

    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text("123\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_trace_file(bad_jsonl)


def test_normalize_trace_row_decimal_addr_and_nulls():
    row = normalize_trace_row({"pc": None, "mem": [{"op": "r", "addr": "4096", "size": 4, "val": None}]}, 0)
    assert row["addr"] == "0x0"
    assert row["mem"][0]["addr"] == hex(4096)
    assert row["mem"][0]["val"] == "0x0"


def test_slice_trace_rows_crosses_vmp_br_and_tracks_flags_and_simd_barrier():
    # 1. Crosses VMP dispatcher `br x8`, `retaa`, `bti`
    vmp_rows = [
        {"seq": 0, "addr": "0x1000", "text": "mov w0, #0x41"},
        {"seq": 1, "addr": "0x1004", "text": "br x8"},
        {"seq": 2, "addr": "0x2000", "text": "bti j"},
        {"seq": 3, "addr": "0x2004", "text": "eor w0, w0, #0x5a"},
        {"seq": 4, "addr": "0x2008", "text": "retaa"},
    ]
    res = slice_trace_rows(vmp_rows, register="w0")
    assert res["barrier"] is None
    assert res["complete"] is True
    assert [r["seq"] for r in res["selected"]] == [0, 3]

    # 2. SIMD store emits barrier instead of silently erasing taint
    simd_rows = [
        {"seq": 0, "addr": "0x1000", "text": "str q0, [x1]", "mem": [{"op": "w", "addr": "0x8000", "size": 16, "val": "0x0"}]},
        {"seq": 1, "addr": "0x1004", "text": "ldr x0, [x1]", "mem": [{"op": "r", "addr": "0x8000", "size": 8, "val": "0x0"}]},
    ]
    simd_res = slice_trace_rows(simd_rows, register="x0")
    assert simd_res["complete"] is False
    assert simd_res["barrier"] is not None
    assert "non-GPR store" in simd_res["barrier"]["reason"]

    # 3. cset tracks NZCV dependency back to cmp
    flag_rows = [
        {"seq": 0, "addr": "0x1000", "text": "cmp x1, x2"},
        {"seq": 1, "addr": "0x1004", "text": "cset w0, eq"},
    ]
    flag_res = slice_trace_rows(flag_rows, register="w0")
    assert [r["seq"] for r in flag_res["selected"]] == [0, 1]
    assert flag_res["unresolved"] == ["x1", "x2"]
    assert flag_res["complete"] is False

    # 4. bfm retains prior dst dependency
    bfm_rows = [
        {"seq": 0, "addr": "0x1000", "text": "bfm x0, x1, #0, #7"},
    ]
    bfm_res = slice_trace_rows(bfm_rows, register="x0")
    assert set(bfm_res["unresolved"]) == {"x0", "x1"}


def test_analyze_vmp_rows_non_inverted_windows_and_multipage_whitebox_lut():
    rows = []
    for i in range(20):
        page = 0x50000000 if i < 10 else 0x50001000
        rows.append({
            "seq": 100 + i,
            "addr": "0x1000",
            "text": "ldrb w0, [x1]",
            "mem": [{"op": "r", "addr": hex(page + (i % 10) * 0x100), "size": 1, "val": "0x1"}],
        })
    vmp = analyze_vmp_rows(rows)
    assert all(w["startSeq"] <= w["endSeq"] for w in vmp["windows"])
    assert vmp["windows"][0]["startSeq"] == 100
    assert vmp["windows"][-1]["endSeq"] == 119
    assert len(vmp["lookupTableCandidates"]) == 1
    assert vmp["lookupTableCandidates"][0]["spanBytes"] > 4608
    assert "white-box" in vmp["lookupTableCandidates"][0]["hint"]


def test_pull_live_trace_enforces_resolve_unique_process_and_nonempty_output(tmp_path: Path):
    class _DummyClient:
        pass

    svc = ApplicationService(_DummyClient())  # type: ignore[arg-type]
    with pytest.raises(DeviceError) as exc1:
        svc.pull_live_trace("tr-1", "   ", bundle_id="com.demo", generation="g1")
    assert exc1.value.code == "invalid_arguments"

    with pytest.raises(DeviceError) as exc2:
        svc.pull_live_trace("tr-1", tmp_path / "out.jsonl", resolve_unique_process=False)
    assert exc2.value.code == "process_generation_required"


def test_prompt_store_update_blocks_path_traversal(tmp_path: Path, monkeypatch):
    store = PromptStore(cache=tmp_path / "cache")
    evil_index = json.dumps({
        "instructions": "instructions.md",
        "skills": [
            {"name": "../../escaped", "file": "skills/evil.md"},
            {"name": "safe-skill", "file": "skills/safe.md"},
        ],
    })

    def fake_fetch(_registry, rel, _timeout):
        if rel == "index.json":
            return evil_index
        return "# content\n"

    class _FakeResp:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self):
            return evil_index.encode("utf-8")

    monkeypatch.setattr("idh.prompts.load_settings", lambda: {"prompt_registry": "https://example.invalid/prompts/index.json"})
    monkeypatch.setattr("idh.prompts.urllib.request.urlopen", lambda req, timeout=5.0: _FakeResp())
    monkeypatch.setattr(PromptStore, "_fetch_text", staticmethod(fake_fetch))
    monkeypatch.setattr("idh.prompts.update_settings", lambda **kwargs: None)
    res = store.update()
    assert res["status"] == "updated"
    assert "skills/safe-skill" in res["updated"]
    assert not any("escaped" in item for item in res["updated"])
    assert not (tmp_path / "escaped.md").exists()


def test_doctor_endpoint_hint_identifies_usb_transport():
    ep = AppEndpoint.from_url("http://127.0.0.1:18412").with_kind("device")
    ep = ep.with_properties({"status": "offline", "error": "unreachable", "transport": "usb", "usb_udid": "00008110-1234"})
    hint = doctor._endpoint_hint(ep)
    assert hint is not None
    assert "USB device not reachable" in hint


def test_usbmux_forward_port_differs_by_device_port():
    p1 = usbmux._forward_port("udid-demo", 8088)
    p2 = usbmux._forward_port("udid-demo", 9099)
    assert p1 != p2
