"""Virtual Basic-Block CFG reconstruction, Opcode-Field recovery & Virtual Pseudo-C decompiler (`xdec` Phase 2)."""
from __future__ import annotations

from collections import Counter
from typing import Any

from .vm_handler_lifter import _render_lifted_effect


def reconstruct_virtual_cfg_and_format(
    primary_events: list[tuple[str, list[int] | None, int | None, str | None, int]],
    *,
    top_vpc_reg: str | None,
    top_vpc_idx: int | None,
    top_vpc_stride: int,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None, dict[str, Any] | None]:
    """Compute per-handler GPR deltas, reconstruct Virtual Basic-Block CFG, and recover VM bytecode opcode/operand fields."""
    handler_reg_deltas: dict[str, dict[str, Any]] = {}
    virtual_cfg: dict[str, Any] | None = None
    bytecode_format: dict[str, Any] | None = None

    if len(primary_events) < 2:
        return handler_reg_deltas, virtual_cfg, bytecode_format

    h_mod_counts: dict[str, Counter[int]] = {}
    h_pair_counts: dict[str, int] = {}
    h_vpc_seq: dict[str, int] = {}
    h_vpc_back: dict[str, int] = {}
    h_vpc_fwd: dict[str, int] = {}
    non_seq_edges: dict[tuple[int, int, str], int] = {}
    vpc_hits: Counter[int] = Counter()
    vpc_meta: dict[int, tuple[str, str | None]] = {}
    ev_vpcs: list[int | None] = []

    for ev in primary_events:
        h_pc, regs_v, v_addr, v_hex, v_pre = ev
        if v_addr is not None:
            v_cur: int | None = v_addr
        elif top_vpc_idx is not None and regs_v is not None:
            v_cur = regs_v[top_vpc_idx] - v_pre
        else:
            v_cur = None
        ev_vpcs.append(v_cur)
        if v_cur is not None:
            vpc_hits[v_cur] += 1
            if v_cur not in vpc_meta or (vpc_meta[v_cur][1] is None and v_hex is not None):
                vpc_meta[v_cur] = (h_pc, v_hex)

    for idx in range(len(primary_events) - 1):
        h_cur, regs_cur, _va0, _vh0, _vp0 = primary_events[idx]
        _h_nxt, regs_nxt, _va1, _vh1, _vp1 = primary_events[idx + 1]
        if regs_cur is not None and regs_nxt is not None:
            h_pair_counts[h_cur] = h_pair_counts.get(h_cur, 0) + 1
            mc = h_mod_counts.setdefault(h_cur, Counter())
            for ri in range(29):
                if regs_cur[ri] != regs_nxt[ri]:
                    mc[ri] += 1
        v0, v1 = ev_vpcs[idx], ev_vpcs[idx + 1]
        if v0 is not None and v1 is not None and top_vpc_stride > 0:
            if v1 == v0 + top_vpc_stride:
                h_vpc_seq[h_cur] = h_vpc_seq.get(h_cur, 0) + 1
            elif v1 < v0:
                h_vpc_back[h_cur] = h_vpc_back.get(h_cur, 0) + 1
                non_seq_edges[(v0, v1, h_cur)] = non_seq_edges.get((v0, v1, h_cur), 0) + 1
            else:
                h_vpc_fwd[h_cur] = h_vpc_fwd.get(h_cur, 0) + 1
                non_seq_edges[(v0, v1, h_cur)] = non_seq_edges.get((v0, v1, h_cur), 0) + 1

    for h_pc, total_p in h_pair_counts.items():
        mc = h_mod_counts.get(h_pc, Counter())
        always_m = [f"x{ri}" for ri, c in sorted(mc.items()) if ri != top_vpc_idx and c * 10 >= total_p * 9]
        sometimes_m = [f"x{ri}" for ri, c in sorted(mc.items()) if ri != top_vpc_idx and 0 < c * 10 < total_p * 9]
        sq = h_vpc_seq.get(h_pc, 0)
        bk = h_vpc_back.get(h_pc, 0)
        fw = h_vpc_fwd.get(h_pc, 0)
        if bk > 0:
            vbeh = "loop_or_backward_branch"
        elif fw > 0 and sq > 0:
            vbeh = "conditional_branch"
        elif fw > 0:
            vbeh = "unconditional_jump"
        elif sq > 0:
            vbeh = "sequential"
        else:
            vbeh = "unknown"
        handler_reg_deltas[h_pc] = {
            "alwaysModifiedRegs": always_m[:12],
            "sometimesModifiedRegs": sometimes_m[:12],
            "vpcBehavior": vbeh,
            "isVmBranch": vbeh in {"loop_or_backward_branch", "conditional_branch", "unconditional_jump"},
        }

    if top_vpc_stride > 0 and len(vpc_hits) >= 2:
        leaders: set[int] = set()
        if ev_vpcs[0] is not None:
            leaders.add(ev_vpcs[0])
        branch_src_vpcs: set[int] = set()
        for (v0, v1, _h_pc) in non_seq_edges:
            leaders.add(v1)
            branch_src_vpcs.add(v0)
            if (v0 + top_vpc_stride) in vpc_hits:
                leaders.add(v0 + top_vpc_stride)
        ordered_vpcs = sorted(vpc_hits.keys())
        for i_v in range(1, len(ordered_vpcs)):
            if ordered_vpcs[i_v] != ordered_vpcs[i_v - 1] + top_vpc_stride:
                leaders.add(ordered_vpcs[i_v])

        blocks_raw: list[list[int]] = []
        cur_blk: list[int] = []
        for v in ordered_vpcs:
            if cur_blk and (v in leaders or v != cur_blk[-1] + top_vpc_stride):
                blocks_raw.append(cur_blk)
                cur_blk = [v]
            else:
                cur_blk.append(v)
            if v in branch_src_vpcs:
                blocks_raw.append(cur_blk)
                cur_blk = []
        if cur_blk:
            blocks_raw.append(cur_blk)

        start_to_bid = {blk[0]: f"VB{bi:02d}" for bi, blk in enumerate(blocks_raw)}
        blk_of_vpc: dict[int, int] = {}
        for bi, blk in enumerate(blocks_raw):
            for v in blk:
                blk_of_vpc[v] = bi
        blk_succs: dict[int, set[str]] = {bi: set() for bi in range(len(blocks_raw))}
        for idx in range(len(ev_vpcs) - 1):
            v0, v1 = ev_vpcs[idx], ev_vpcs[idx + 1]
            if v0 is None or v1 is None:
                continue
            b0, b1 = blk_of_vpc.get(v0), blk_of_vpc.get(v1)
            if b0 is not None and b1 is not None and (b0 != b1 or v1 <= v0):
                blk_succs[b0].add(start_to_bid[blocks_raw[b1][0]])

        vblocks_out = [
            {
                "blockId": f"VB{bi:02d}",
                "startVpc": hex(blk[0]),
                "endVpc": hex(blk[-1]),
                "insnCount": len(blk),
                "entryHits": vpc_hits[blk[0]],
                "succs": sorted(blk_succs[bi]),
            }
            for bi, blk in enumerate(blocks_raw[:64])
        ]
        edges_out = [
            {
                "fromVpc": hex(v0),
                "toVpc": hex(v1),
                "handlerPc": h_pc,
                "kind": "loop_backedge" if v1 <= v0 else "forward_jump",
                "count": cnt,
            }
            for (v0, v1, h_pc), cnt in sorted(non_seq_edges.items(), key=lambda kv: -kv[1])[:64]
        ]
        vm_branch_handlers = sorted(h for h, info in handler_reg_deltas.items() if info["isVmBranch"])
        virtual_cfg = {
            "vpcReg": top_vpc_reg,
            "stride": top_vpc_stride,
            "uniqueVpcs": len(vpc_hits),
            "blockCount": len(blocks_raw),
            "branchEdgeCount": len(non_seq_edges),
            "loopBackEdges": sum(1 for (v0, v1, _) in non_seq_edges if v1 <= v0),
            "vmBranchHandlers": vm_branch_handlers,
            "blocks": vblocks_out,
            "edges": edges_out,
        }

    if top_vpc_stride >= 1:
        word_samples: list[tuple[int, bytes, str]] = []
        for v_addr in sorted(vpc_meta.keys()):
            h_pc, v_hex = vpc_meta[v_addr]
            if not v_hex:
                continue
            try:
                raw_w = bytes.fromhex(v_hex)[:top_vpc_stride]
            except ValueError:
                continue
            if len(raw_w) >= top_vpc_stride:
                word_samples.append((v_addr, raw_w, h_pc))
        if len(word_samples) >= 4:
            uniq_h_in_words = len({h for _, _, h in word_samples})
            best_field: dict[str, Any] | None = None
            best_score = -1.0
            for width in (1, 2):
                if width > top_vpc_stride:
                    continue
                for off in range(0, top_vpc_stride - width + 1, width):
                    val_to_h: dict[int, Counter[str]] = {}
                    for _, wbytes, h_pc in word_samples:
                        val = wbytes[off] if width == 1 else int.from_bytes(wbytes[off:off + 2], "little")
                        val_to_h.setdefault(val, Counter())[h_pc] += 1
                    consistent = sum(cnts.most_common(1)[0][1] for cnts in val_to_h.values())
                    purity = consistent / len(word_samples)
                    n_vals = len(val_to_h)
                    if n_vals < min(uniq_h_in_words, 2):
                        continue
                    ratio_pen = min(1.0, uniq_h_in_words / max(1, n_vals))
                    score = purity * 0.75 + ratio_pen * 0.20 + (0.05 if off == 0 else 0.0)
                    if score > best_score:
                        best_score = score
                        best_field = {
                            "offset": off,
                            "width": width,
                            "endian": "le",
                            "purity": round(purity, 3),
                            "distinctOpcodeValues": n_vals,
                            "uniqueHandlers": uniq_h_in_words,
                            "opcodeToHandler": {
                                hex(val): cnts.most_common(1)[0][0]
                                for val, cnts in sorted(val_to_h.items())[:128]
                            },
                        }
            if best_field is not None and best_field["purity"] >= 0.85:
                by_h: dict[str, list[bytes]] = {}
                for _, wb_s, h_pc in word_samples:
                    by_h.setdefault(h_pc, []).append(wb_s)
                op_lo, op_hi = best_field["offset"], best_field["offset"] + best_field["width"]
                operand_offs = [
                    b_off
                    for b_off in range(top_vpc_stride)
                    if not (op_lo <= b_off < op_hi)
                    and any(len({w[b_off] for w in grp}) > 1 for grp in by_h.values() if len(grp) >= 2)
                ]
                bytecode_format = {
                    "strideBytes": top_vpc_stride,
                    "sampledUniqueInstructions": len(word_samples),
                    "opcodeField": best_field,
                    "operandByteOffsets": operand_offs,
                }

    return handler_reg_deltas, virtual_cfg, bytecode_format


def build_virtual_disasm_and_pseudo_c(
    *,
    primary_pc: str,
    primary_events: list[tuple[str, list[int] | None, int | None, str | None, int]] | None,
    top_vpc_idx: int | None,
    virtual_cfg: dict[str, Any] | None,
    bytecode_format: dict[str, Any] | None,
    handler_isa_table: list[dict[str, Any]],
    handler_lifted_effects: dict[str, list[dict[str, Any]]],
    prelude_decoded_fields: dict[str, tuple[Any, ...]],
    detected_vrf_reg: str | None,
    detected_vrf_shift: int,
    detected_vsp_reg: str | None = None,
    detected_vsp_elem_bytes: int = 8,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Emit structured `virtualDisassembly` rows and compilable-style `virtualPseudoC` listing."""
    virtual_disasm: list[dict[str, Any]] = []
    if bytecode_format is not None and primary_events:
        h_lookup = {h["handlerPc"]: h for h in handler_isa_table}
        op_f = bytecode_format["opcodeField"]
        stride_b = bytecode_format["strideBytes"]
        seen_v: dict[int, tuple[str, str, int]] = {}
        for ev in primary_events:
            h_pc_e, _rg, v_addr_e, v_hex_e, _vp = ev
            if v_addr_e is None or not v_hex_e:
                continue
            prev_cnt = seen_v[v_addr_e][2] if v_addr_e in seen_v else 0
            seen_v[v_addr_e] = (h_pc_e, v_hex_e, prev_cnt + 1)
        for v_addr_e in sorted(seen_v.keys())[:128]:
            h_pc_e, v_hex_e, h_cnt = seen_v[v_addr_e]
            raw_w = bytes.fromhex(v_hex_e)[:stride_b]
            if len(raw_w) < stride_b:
                continue
            off_f, wid_f = op_f["offset"], op_f["width"]
            op_val = raw_w[off_f] if wid_f == 1 else int.from_bytes(raw_w[off_f:off_f + 2], "little")
            hi_obj = h_lookup.get(h_pc_e) or {}
            entry_vd: dict[str, Any] = {
                "vpcAddr": hex(v_addr_e),
                "opcode": hex(op_val),
                "wordHex": raw_w.hex(),
                "handlerId": hi_obj.get("handlerId"),
                "handlerPc": h_pc_e,
                "semantic": hi_obj.get("inferredSemantic", "unknown"),
                "vmOpHint": hi_obj.get("vmOpHint", "vm_unknown"),
                "vpcBehavior": hi_obj.get("vpcBehavior", "unknown"),
                "hits": h_cnt,
            }
            l_effs = handler_lifted_effects.get(h_pc_e)
            if l_effs:
                entry_vd["liftedStmt"] = "; ".join(_render_lifted_effect(ef, raw_w=raw_w) for ef in l_effs[:3])
            virtual_disasm.append(entry_vd)

    virtual_pseudo_c: list[str] = []
    if virtual_cfg is None:
        return virtual_disasm, virtual_pseudo_c

    vdis_by_vpc = {int(d["vpcAddr"], 16): d for d in virtual_disasm}
    h_by_pc = {h["handlerPc"]: h for h in handler_isa_table}
    edges_by_from: dict[int, list[dict[str, Any]]] = {}
    loop_targets: set[int] = set()
    for ed in virtual_cfg.get("edges") or ():
        fv, tv = int(ed["fromVpc"], 16), int(ed["toVpc"], 16)
        edges_by_from.setdefault(fv, []).append(ed)
        if ed.get("kind") == "loop_backedge":
            loop_targets.add(tv)
    start_to_bid = {int(b["startVpc"], 16): b["blockId"] for b in virtual_cfg.get("blocks") or ()}
    stride_c = virtual_cfg["stride"]
    vpc_to_hpc: dict[int, str] = {}
    vpc_to_regs: dict[int, list[int]] = {}
    for ev in (primary_events or ()):
        h_pc_e, rg_e, va_e, _vh_e, vp_e = ev
        v_i = va_e if va_e is not None else ((rg_e[top_vpc_idx] - vp_e) if (top_vpc_idx is not None and rg_e is not None) else None)
        if v_i is not None and v_i not in vpc_to_hpc:
            vpc_to_hpc[v_i] = h_pc_e
            if rg_e is not None:
                vpc_to_regs[v_i] = rg_e
    field_to_reg: dict[tuple[int, int, int, int | None], int] = {
        (node[1], node[2], node[3], node[4]): int(reg[1:])
        for reg, node in prelude_decoded_fields.items()
        if node[0] == "field" and reg.startswith("x") and reg[1:].isdigit()
    }

    lifted_count = len(handler_lifted_effects)
    has_lifted = lifted_count > 0
    vrf_note = f", vrf={detected_vrf_reg}" if detected_vrf_reg else ""
    vsp_note = f", vsp={detected_vsp_reg}" if detected_vsp_reg else ""
    slot_bits = (detected_vsp_elem_bytes * 8) if (detected_vsp_reg and not detected_vrf_reg) else (8 << detected_vrf_shift)
    vr_c_type = "uint32_t" if slot_bits == 32 else "uint64_t"
    virtual_pseudo_c.append(
        f"// Auto-devirtualized VM program (dispatcher={primary_pc}, vpc={virtual_cfg['vpcReg']}{vrf_note}{vsp_note}, stride={stride_c}B, lifted={lifted_count}/{len(handler_isa_table)})"
    )
    if has_lifted:
        virtual_pseudo_c.append("static inline uint64_t rol64(uint64_t x, unsigned n) { n &= 63; return n ? ((x << n) | (x >> (64 - n))) : x; }")
        virtual_pseudo_c.append("static inline uint64_t ror64(uint64_t x, unsigned n) { n &= 63; return n ? ((x >> n) | (x << (64 - n))) : x; }")
        if slot_bits == 32:
            virtual_pseudo_c.append("static inline uint32_t rol32(uint32_t x, unsigned n) { n &= 31; return n ? ((x << n) | (x >> (32 - n))) : x; }")
            virtual_pseudo_c.append("static inline uint32_t ror32(uint32_t x, unsigned n) { n &= 31; return n ? ((x >> n) | (x << (32 - n))) : x; }")
        sig_params = ["void *vm_state"]
        if detected_vrf_reg or not detected_vsp_reg:
            sig_params.append(f"{vr_c_type} *vr")
        if detected_vsp_reg:
            vsp_c_type = "uint32_t" if detected_vsp_elem_bytes == 4 else "uint64_t"
            sig_params.append(f"{vsp_c_type} *vsp")
        virtual_pseudo_c.append(f"{vr_c_type} vm_program_devirt({', '.join(sig_params)}) {{")
    else:
        virtual_pseudo_c.append("void vm_program_devirt(void *vm_state) {")

    temp_counter = [0]
    for blk in (virtual_cfg.get("blocks") or ())[:32]:
        b_lo = int(blk["startVpc"], 16)
        b_hi = int(blk["endVpc"], 16)
        loop_note = " /* LOOP HEADER */" if b_lo in loop_targets else ""
        virtual_pseudo_c.append(f"{blk['blockId']}:{loop_note}  // {blk['startVpc']}..{blk['endVpc']} (insns={blk['insnCount']}, hits={blk['entryHits']})")
        cur_v = b_lo
        while cur_v <= b_hi and len(virtual_pseudo_c) < 240:
            vd = vdis_by_vpc.get(cur_v)
            edge_list = edges_by_from.get(cur_v)
            if vd is not None:
                raw_b = bytes.fromhex(vd["wordHex"])
                l_effs = handler_lifted_effects.get(vd["handlerPc"])
                if l_effs:
                    tgt_bid = start_to_bid.get(int(edge_list[0]["toVpc"], 16), edge_list[0]["toVpc"]) if edge_list else None
                    stmt = "; ".join(
                        _render_lifted_effect(ef, raw_w=raw_b, branch_target_bid=tgt_bid, decompose_temps=temp_counter, temp_c_type=vr_c_type)
                        for ef in l_effs[:3]
                    )
                    if edge_list:
                        ed0 = edge_list[0]
                        virtual_pseudo_c.append(f"    {stmt};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}")
                    else:
                        virtual_pseudo_c.append(f"    {stmt};  // {vd['handlerId']} op={vd['opcode']} @ {hex(cur_v)}")
                else:
                    args_str = ""
                    if bytecode_format is not None:
                        op_offs = bytecode_format.get("operandByteOffsets") or []
                        small_ops = [f"b{o}=0x{raw_b[o]:02x}" for o in op_offs if o < 8 and o < len(raw_b) and raw_b[o] != 0]
                        imm_val = int.from_bytes(raw_b[8:16], "little") if len(raw_b) >= 16 else 0
                        if imm_val:
                            small_ops.append(f"imm={hex(imm_val)}")
                        args_str = ", ".join(small_ops)
                    op_label = f"{vd['vmOpHint']}_{vd['handlerId']}"
                    if edge_list:
                        ed0 = edge_list[0]
                        tgt_bid = start_to_bid.get(int(ed0["toVpc"], 16), ed0["toVpc"])
                        virtual_pseudo_c.append(f"    if ({op_label}({args_str})) goto {tgt_bid};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}")
                    else:
                        virtual_pseudo_c.append(f"    {op_label}({args_str});  // op={vd['opcode']} @ {hex(cur_v)}")
            else:
                h_pc_v = vpc_to_hpc.get(cur_v)
                hi_v = h_by_pc.get(h_pc_v or "") or {}
                l_effs_r = handler_lifted_effects.get(h_pc_v or "")
                rg_v = vpc_to_regs.get(cur_v)
                if l_effs_r and rg_v is not None and (field_to_reg or detected_vsp_reg):
                    tgt_bid = start_to_bid.get(int(edge_list[0]["toVpc"], 16), edge_list[0]["toVpc"]) if edge_list else None
                    stmt = "; ".join(
                        _render_lifted_effect(
                            ef,
                            regs_v=rg_v,
                            field_to_reg=field_to_reg,
                            branch_target_bid=tgt_bid,
                            decompose_temps=temp_counter,
                            temp_c_type=vr_c_type,
                        )
                        for ef in l_effs_r[:3]
                    )
                    if edge_list:
                        ed0 = edge_list[0]
                        virtual_pseudo_c.append(f"    {stmt};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}")
                    else:
                        virtual_pseudo_c.append(f"    {stmt};  // {hi_v.get('handlerId', 'H?')} @ {hex(cur_v)}")
                else:
                    op_label = f"{hi_v.get('vmOpHint', 'vm_op')}_{hi_v.get('handlerId', 'H?')}"
                    l_sem_note = f" [{hi_v['liftedSemantics']}]" if hi_v.get("liftedSemantics") else ""
                    if edge_list:
                        ed0 = edge_list[0]
                        tgt_bid = start_to_bid.get(int(ed0["toVpc"], 16), ed0["toVpc"])
                        virtual_pseudo_c.append(f"    if ({op_label}()) goto {tgt_bid};  // {ed0['kind']} x{ed0['count']} @ {hex(cur_v)}{l_sem_note}")
                    else:
                        virtual_pseudo_c.append(f"    {op_label}();  // @ {hex(cur_v)}{l_sem_note}")
            cur_v += stride_c
        if blk.get("succs") and not edges_by_from.get(b_hi):
            virtual_pseudo_c.append(f"    goto {blk['succs'][0]};")
    virtual_pseudo_c.append("}")
    return virtual_disasm, virtual_pseudo_c
