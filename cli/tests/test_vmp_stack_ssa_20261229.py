"""Self-contained unit tests for IDH Stack-VM (`VSP`) symbolic lifting, SSA CSE decomposition, and iOS-only MCP schema."""
from __future__ import annotations

import struct
from pathlib import Path

from decrypthub_vmp_core.mcp_tools import vmp_tool_definitions
from decrypthub_vmp_core.ssa_expr import _bin_e, _const_e, _sym_e, factor_complex_expr_temps
from decrypthub_vmp_core.trace_analysis import profile_vm_architecture


def test_idh_vmp_mcp_schema_has_no_android_session_leak() -> None:
    defs = {t["name"]: t for t in vmp_tool_definitions(platform="ios")}
    snap_props = defs["vmp_snapshot_for_emu"]["inputSchema"]["properties"]
    assert "bundleId" in snap_props
    assert "processGeneration" in snap_props
    assert "session" not in snap_props


def test_idh_stack_vm_vsp_lifting_and_ssa_temp_decomposition(tmp_path: Path) -> None:
    def _enc_arm64_elf(code_va: int, insn_words: list[int]) -> bytes:
        code_bytes = b"".join(struct.pack("<I", w) for w in insn_words)
        ehdr_sz, phdr_sz, file_off = 64, 56, 0x1000
        ehdr = struct.pack(
            "<4sBBBB8sHHIQQQIHHHHHH",
            b"\x7fELF", 2, 1, 1, 0, b"\x00" * 8,
            3, 183, 1, code_va, ehdr_sz, 0, 0, ehdr_sz, phdr_sz, 1, 0, 0, 0,
        )
        phdr = struct.pack(
            "<IIQQQQQQ",
            1, 5, file_off, code_va, code_va, len(code_bytes), len(code_bytes), 0x1000,
        )
        return ehdr + phdr + b"\x00" * (file_off - len(ehdr) - len(phdr)) + code_bytes

    words = [0xD503201F] * (0x200 // 4)
    words[0:5] = [0x39400289, 0xF940068A, 0x91004294, 0xF8695ACD, 0xD61F01A0]
    words[0x100 // 4 : 0x100 // 4 + 2] = [0xF80086AA, 0x17FFFFBF]
    words[0x120 // 4 : 0x120 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0xCA080128, 0xF80086A8, 0x17FFFFB7]
    words[0x140 // 4 : 0x140 // 4 + 5] = [0xF85F8EA8, 0xF85F8EA9, 0x8B080128, 0xF80086A8, 0x17FFFFAF]
    words[0x160 // 4 : 0x160 // 4 + 2] = [0xF85F8EA0, 0xD65F03C0]

    stack_so = tmp_path / "libstack_vm.so"
    stack_so.write_bytes(_enc_arm64_elf(0x20000, words))

    def _mk_word(op: int, imm: int = 0) -> str:
        return struct.pack("<B7xQ", op, imm).hex()

    events_spec = [
        (0x500000, "0x20100", 0, 0x1122334455667788, 0x600000),
        (0x500010, "0x20100", 0, 0x9E3779B97F4A7C15, 0x600008),
        (0x500020, "0x20120", 1, 0, 0x600010),
        (0x500030, "0x20100", 0, 0xCAFEBABE12345678, 0x600008),
        (0x500040, "0x20140", 2, 0, 0x600010),
        (0x500050, "0x20160", 3, 0, 0x600008),
    ]
    stack_rows = []
    for idx, (vpc, hpc, op_v, imm_v, vsp_v) in enumerate(events_spec):
        regs = ["0x0"] * 31
        regs[9] = hex(op_v)
        regs[10] = hex(imm_v)
        regs[13] = hpc
        regs[20] = hex(vpc + 16)
        regs[21] = hex(vsp_v)
        regs[22] = "0x700000"
        stack_rows.append({
            "seq": idx * 6,
            "dispatchPc": "0x20010",
            "handlerPc": hpc,
            "vpcAddr": hex(vpc),
            "vpcBytesHex": _mk_word(op_v, imm_v),
            "regs": regs,
        })

    prof_stack = profile_vm_architecture(stack_rows, binary_path=stack_so)
    assert prof_stack["dispatcherPrelude"]["vspBaseReg"] == "x21"
    assert prof_stack["dispatcherPrelude"]["vspSlotBits"] == 64
    sc = prof_stack["virtualPseudoC"]
    assert "uint64_t vm_program_devirt(void *vm_state, uint64_t *vsp)" in sc
    assert "vsp[0] = 0x1122334455667788ULL; vsp += 1;" in sc
    assert "vsp[-2] = vsp[-1] ^ vsp[-2]; vsp -= 1;" in sc
    assert "return vsp[-1];" in sc

    mba = [0]
    shared_mix = _bin_e("^", _bin_e("+", _sym_e("vr[0]"), _sym_e("vr[1]"), mba), _const_e(0x9E3779B97F4A7C15), mba)
    branch_a = _bin_e("rol", shared_mix, _const_e(17), mba)
    branch_b = _bin_e("*", shared_mix, _bin_e("^", _sym_e("vr[2]"), _bin_e(">>", _sym_e("vr[3]"), _const_e(11), mba), mba), mba)
    jumbo = _bin_e("+", branch_a, branch_b, mba)
    t_ctr = [0]
    binds, _ = factor_complex_expr_temps(jumbo, t_ctr)
    assert len(binds) >= 2
    assert binds[0][0] == "t0"
    assert sum(1 for _, sub_e in binds if sub_e == shared_mix) == 1
