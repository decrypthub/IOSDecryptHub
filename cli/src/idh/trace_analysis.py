"""PC-side VMP trace analysis engine for IDH (and compatible ARM64 JSONL traces).

Provides memory-aware backward taint slicing across str->ldr memory hops,
differential trace comparison (PC + register + memory-write divergence),
VMP dispatcher/handler detection & folding, and lookup-table / VM-state / crypto-density analysis.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any

_REG_TOKEN_RE = re.compile(r"\b(?:[xw](?:[12]?[0-9]|30|zr)|wsp|sp|fp|lr)\b")
_CANON_REG_RE = re.compile(r"^(?:x(?:[0-9]|[12][0-9]|30)|sp)$")
_HARMLESS_RE = re.compile(r"^(?:nop|hint|ret|b|b\.[a-z]+|cbz|cbnz|tbz|tbnz|cmp|cmn|tst|dmb|dsb|isb|prfm)$")
_STORE_RE = re.compile(r"^(?:str|strb|strh|stur|sturb|sturh|stp|stnp|stlr|stlrb|stlrh)$")
_LOAD_RE = re.compile(r"^(?:ldr|ldrb|ldrh|ldrsw|ldrsh|ldrsb|ldur|ldurb|ldurh|ldursw|ldursh|ldursb|ldp|ldnp|ldar|ldarb|ldarh)$")
_SUPPORTED_ALU_RE = re.compile(
    r"^(?:mov|movz|movn|movk|add|adds|sub|subs|adc|adcs|sbc|sbcs|neg|negs|eor|eon|and|ands|"
    r"orr|orn|bic|bics|mvn|lsl|lsr|asr|ror|extr|rev|rev16|rev32|rbit|uxtb|uxth|uxtw|sxtb|"
    r"sxth|sxtw|ubfx|sbfx|bfi|bfxil|ubfm|sbfm|bfm|adr|adrp|mul|madd|msub|smull|umull|"
    r"umulh|smulh|udiv|sdiv|csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg)$"
)
_INDIRECT_BRANCH_RE = re.compile(r"^(?:br|blr|braa|braaz|brab|brabz|blraa|blraaz|blrab|blrabz)$")
_CRYPTO_OP_RE = re.compile(
    r"^(?:eor|eon|ror|lsl|lsr|asr|and|ands|orr|orn|bic|bics|madd|msub|mul|umull|smull|"
    r"rev|rev16|rev32|rbit|aese|aesd|aesmc|aesimc|sha256h|sha256h2|sha256su0|sha256su1|"
    r"sha1c|sha1p|sha1m|sha1su0|sha1su1|pmull|pmull2)$"
)


def _canon_reg(token: str) -> str:
    low = token.strip().lower()
    if len(low) >= 2 and low[0] == "w" and low[1:].isdigit():
        return "x" + low[1:]
    if low == "wsp":
        return "sp"
    if low == "fp":
        return "x29"
    if low == "lr":
        return "x30"
    return low


def _is_zero_reg(token: str) -> bool:
    return token.strip().lower() in {"xzr", "wzr"}


def _parse_int_addr(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    text = str(value).strip()
    return int(text, 16) if text.lower().startswith("0x") else int(text, 16)


def _hex64(value: Any) -> str:
    return hex(_parse_int_addr(value))


def normalize_trace_row(raw: dict[str, Any], default_seq: int) -> dict[str, Any]:
    """Normalize IDH trace_live_read / trace_function / ADH JSONL rows into one uniform shape."""
    seq = raw.get("seq")
    if not isinstance(seq, int):
        seq = raw.get("index") if isinstance(raw.get("index"), int) else default_seq
    pc_val = raw.get("addr") if raw.get("addr") is not None else raw.get("pc", 0)
    addr = _hex64(pc_val)
    text = str(raw.get("text") or raw.get("disassembly") or raw.get("disasm") or raw.get("mnemonic") or "").strip()
    row: dict[str, Any] = {"seq": seq, "addr": addr, "text": text}
    mem = raw.get("mem")
    if isinstance(mem, list) and mem:
        norm_mem = []
        for acc in mem[:2]:
            if not isinstance(acc, dict) or acc.get("addr") is None:
                continue
            op = acc.get("op", "r")
            norm_mem.append({
                "op": op if op in {"r", "w", "rw"} else "r",
                "addr": _hex64(acc["addr"]),
                "size": int(acc.get("size", 0) or 0),
                "val": _hex64(acc.get("val", "0x0")),
            })
        if norm_mem:
            row["mem"] = norm_mem
    sp = raw.get("sp")
    regs = raw.get("regs") or raw.get("x0_x30") or raw.get("x0_x15")
    if isinstance(sp, str) and isinstance(regs, list):
        row["sp"] = _hex64(sp)
        row["regs"] = [_hex64(r) for r in regs[:31]]
    return row


def load_trace_file(path: str | Path, *, max_rows: int = 131072) -> list[dict[str, Any]]:
    file_path = Path(path).expanduser()
    text = file_path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    rows: list[dict[str, Any]] = []
    if stripped.startswith("{") and "\n" not in stripped.rstrip():
        obj = json.loads(stripped)
        if isinstance(obj.get("instructions"), list):
            for idx, item in enumerate(obj["instructions"][:max_rows]):
                rows.append(normalize_trace_row(item, idx))
            return rows
        return [normalize_trace_row(obj, 0)]
    if stripped.startswith("["):
        arr = json.loads(stripped)
        for idx, item in enumerate(arr[:max_rows]):
            if isinstance(item, dict):
                rows.append(normalize_trace_row(item, idx))
        return rows
    for idx, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        rows.append(normalize_trace_row(json.loads(line), idx))
        if len(rows) >= max_rows:
            break
    return rows


def _add_bytes(target: set[int], base: int, size: int) -> None:
    for i in range(max(1, min(size, 64))):
        target.add(base + i)


def _overlaps_bytes(target: set[int], base: int, size: int) -> bool:
    return any((base + i) in target for i in range(max(1, min(size, 64))))


def _clear_bytes(target: set[int], base: int, size: int) -> None:
    for i in range(max(1, min(size, 64))):
        target.discard(base + i)


def _merge_byte_ranges(addrs: set[int]) -> list[dict[str, Any]]:
    if not addrs:
        return []
    ordered = sorted(addrs)
    ranges: list[dict[str, Any]] = []
    start = prev = ordered[0]
    for cur in ordered[1:]:
        if cur == prev + 1:
            prev = cur
        else:
            ranges.append({"addr": hex(start), "size": prev - start + 1})
            start = prev = cur
    ranges.append({"addr": hex(start), "size": prev - start + 1})
    return ranges


def slice_trace_rows(
    rows: list[dict[str, Any]],
    *,
    register: str | None = None,
    mem_addr: str | None = None,
    mem_size: int = 8,
    before_seq: int | None = None,
    max_scan: int = 16384,
    include_address_deps: bool = False,
) -> dict[str, Any]:
    needed_regs: set[str] = set()
    needed_bytes: set[int] = set()
    seed_reg: str | None = None
    seed_mem: dict[str, Any] | None = None

    if register:
        reg = _canon_reg(register)
        if not _CANON_REG_RE.match(reg):
            raise ValueError("register must be x0..x30/w0..w30/sp")
        needed_regs.add(reg)
        seed_reg = reg
    if mem_addr:
        if not 1 <= mem_size <= 64:
            raise ValueError("mem_size must be 1..64")
        base = _parse_int_addr(mem_addr)
        _add_bytes(needed_bytes, base, mem_size)
        seed_mem = {"addr": hex(base), "size": mem_size}
    if not seed_reg and not seed_mem:
        raise ValueError("slice requires register or mem_addr")

    window = [r for r in rows if before_seq is None or r["seq"] < before_seq]
    if max_scan > 0 and len(window) > max_scan:
        window = window[-max_scan:]

    selected: list[dict[str, Any]] = []
    barrier: dict[str, Any] | None = None
    memory_hops = 0

    for row in reversed(window):
        if not needed_regs and not needed_bytes:
            break
        parts = row["text"].strip().lower().split()
        mnem = parts[0] if parts else ""
        operands = " ".join(parts[1:])
        bidx = operands.find("[")
        pre_bracket = operands[:bidx] if bidx >= 0 else operands
        in_bracket = operands[bidx:] if bidx >= 0 else ""
        pre_regs = _REG_TOKEN_RE.findall(pre_bracket)
        addr_regs = [_canon_reg(t) for t in _REG_TOKEN_RE.findall(in_bracket) if not _is_zero_reg(t)]
        addr_regs = [r for r in addr_regs if _CANON_REG_RE.match(r)]
        has_wb = ("]!" in operands) or ("]," in operands)

        if _HARMLESS_RE.match(mnem) and not has_wb:
            continue

        if _STORE_RE.match(mnem):
            writes = [a for a in (row.get("mem") or []) if a.get("op") in {"w", "rw"}]
            touched = False
            touched_mem: list[dict[str, Any]] = []
            if writes and needed_bytes:
                is_pair = mnem in {"stp", "stnp"}
                if is_pair and len(pre_regs) >= 2:
                    if len(writes) >= 2:
                        for idx in (0, 1):
                            w = writes[idx]
                            base = _parse_int_addr(w["addr"])
                            if _overlaps_bytes(needed_bytes, base, w["size"]):
                                _clear_bytes(needed_bytes, base, w["size"])
                                if not _is_zero_reg(pre_regs[idx]):
                                    needed_regs.add(_canon_reg(pre_regs[idx]))
                                touched_mem.append(w)
                                touched = True
                    else:
                        w = writes[0]
                        base = _parse_int_addr(w["addr"])
                        half = max(1, w["size"] // 2)
                        if _overlaps_bytes(needed_bytes, base, half):
                            _clear_bytes(needed_bytes, base, half)
                            if not _is_zero_reg(pre_regs[0]):
                                needed_regs.add(_canon_reg(pre_regs[0]))
                            touched = True
                        if _overlaps_bytes(needed_bytes, base + half, w["size"] - half):
                            _clear_bytes(needed_bytes, base + half, w["size"] - half)
                            if not _is_zero_reg(pre_regs[1]):
                                needed_regs.add(_canon_reg(pre_regs[1]))
                            touched = True
                        if touched:
                            touched_mem.append(w)
                else:
                    for w in writes:
                        base = _parse_int_addr(w["addr"])
                        if _overlaps_bytes(needed_bytes, base, w["size"]):
                            _clear_bytes(needed_bytes, base, w["size"])
                            if pre_regs and not _is_zero_reg(pre_regs[0]):
                                needed_regs.add(_canon_reg(pre_regs[0]))
                            touched_mem.append(w)
                            touched = True
            if touched:
                memory_hops += 1
                if include_address_deps:
                    needed_regs.update(addr_regs)
                selected.append({**row, "reason": "memory-write", "memTouched": touched_mem})
                continue
            if has_wb and addr_regs and addr_regs[0] in needed_regs:
                selected.append({**row, "reason": "writeback-base"})
            continue

        if _LOAD_RE.match(mnem):
            is_pair = mnem in {"ldp", "ldnp"}
            raw_dests = pre_regs[:2] if is_pair else pre_regs[:1]
            dests = [(idx, "" if _is_zero_reg(tok) else _canon_reg(tok)) for idx, tok in enumerate(raw_dests)]
            matched = [(idx, reg) for idx, reg in dests if reg and reg in needed_regs]
            if not matched:
                if has_wb and addr_regs and addr_regs[0] in needed_regs:
                    selected.append({**row, "reason": "writeback-base"})
                continue
            reads = [a for a in (row.get("mem") or []) if a.get("op") in {"r", "rw"}]
            if not reads:
                selected.append({**row, "reason": "memory input"})
                barrier = {"seq": row["seq"], "reason": "memory provenance requires recorded access addresses and values"}
                break
            touched_mem = []
            if is_pair and len(dests) == 2:
                if len(reads) >= 2:
                    for idx, reg in matched:
                        needed_regs.discard(reg)
                        acc = reads[idx]
                        _add_bytes(needed_bytes, _parse_int_addr(acc["addr"]), acc["size"])
                        touched_mem.append(acc)
                else:
                    acc = reads[0]
                    base = _parse_int_addr(acc["addr"])
                    half = max(1, acc["size"] // 2)
                    for idx, reg in matched:
                        needed_regs.discard(reg)
                        _add_bytes(needed_bytes, base if idx == 0 else base + half, half if idx == 0 else acc["size"] - half)
                    touched_mem.append(acc)
            else:
                for _, reg in matched:
                    needed_regs.discard(reg)
                for acc in reads:
                    _add_bytes(needed_bytes, _parse_int_addr(acc["addr"]), acc["size"])
                    touched_mem.append(acc)
            memory_hops += 1
            if include_address_deps:
                needed_regs.update(addr_regs)
            selected.append({**row, "reason": "memory-read", "memTouched": touched_mem})
            continue

        if not _SUPPORTED_ALU_RE.match(mnem):
            if needed_regs or needed_bytes:
                barrier = {"seq": row["seq"], "reason": f"unsupported instruction or call: {mnem}"}
                break
            continue

        first_op = operands.split(",", 1)[0].strip()
        if _is_zero_reg(first_op):
            continue
        dst = _canon_reg(first_op)
        if not _CANON_REG_RE.match(dst):
            barrier = {"seq": row["seq"], "reason": "unrecognized destination operand"}
            break
        if dst not in needed_regs:
            continue
        selected.append(row)
        needed_regs.discard(dst)
        if mnem in {"movk", "bfi", "bfxil"}:
            needed_regs.add(dst)
        if "," in operands:
            rest = operands.split(",", 1)[1]
            src_regs = [_canon_reg(t) for t in _REG_TOKEN_RE.findall(rest) if not _is_zero_reg(t)]
        else:
            src_regs = []
        for sreg in src_regs:
            if _CANON_REG_RE.match(sreg):
                needed_regs.add(sreg)

    selected.reverse()
    unresolved_regs = sorted(needed_regs)
    unresolved_mem = _merge_byte_ranges(needed_bytes)
    return {
        "register": seed_reg,
        "memSeed": seed_mem,
        "scanned": len(window),
        "selected": selected,
        "memoryHops": memory_hops,
        "unresolved": unresolved_regs,
        "unresolvedMem": unresolved_mem,
        "barrier": barrier,
        "complete": barrier is None and not unresolved_regs and not unresolved_mem,
    }


def diff_trace_rows(rows_a: list[dict[str, Any]], rows_b: list[dict[str, Any]]) -> dict[str, Any]:
    min_len = min(len(rows_a), len(rows_b))
    first_pc_div: dict[str, Any] | None = None
    first_data_div: dict[str, Any] | None = None
    div_writes: dict[str, dict[str, Any]] = {}
    pcs_a: dict[str, int] = {}
    pcs_b: dict[str, int] = {}
    for r in rows_a:
        pcs_a[r["addr"]] = pcs_a.get(r["addr"], 0) + 1
    for r in rows_b:
        pcs_b[r["addr"]] = pcs_b.get(r["addr"], 0) + 1

    for i in range(min_len):
        a, b = rows_a[i], rows_b[i]
        if a["addr"] != b["addr"]:
            first_pc_div = {
                "index": i,
                "seqA": a["seq"],
                "seqB": b["seq"],
                "pcA": a["addr"],
                "pcB": b["addr"],
                "textA": a["text"],
                "textB": b["text"],
                "contextBefore": [{"seq": x["seq"], "addr": x["addr"], "text": x["text"]} for x in rows_a[max(0, i - 3):i]],
            }
            break
        mem_a, mem_b = a.get("mem") or [], b.get("mem") or []
        mem_diffs: list[dict[str, Any]] = []
        for mi in range(max(len(mem_a), len(mem_b))):
            ma = mem_a[mi] if mi < len(mem_a) else None
            mb = mem_b[mi] if mi < len(mem_b) else None
            if ma != mb:
                mem_diffs.append({"a": ma, "b": mb})
                if ma and mb and ma.get("op") in {"w", "rw"} and ma["addr"] == mb["addr"] and ma["val"] != mb["val"]:
                    prev = div_writes.get(ma["addr"])
                    if prev:
                        prev["count"] += 1
                    elif len(div_writes) < 64:
                        div_writes[ma["addr"]] = {
                            "addr": ma["addr"],
                            "pc": a["addr"],
                            "seq": a["seq"],
                            "valA": ma["val"],
                            "valB": mb["val"],
                            "count": 1,
                        }
        reg_diffs: list[dict[str, str]] = []
        regs_a, regs_b = a.get("regs"), b.get("regs")
        if isinstance(regs_a, list) and isinstance(regs_b, list):
            for ri in range(min(len(regs_a), len(regs_b))):
                if regs_a[ri] != regs_b[ri]:
                    reg_diffs.append({"reg": f"x{ri}", "valA": regs_a[ri], "valB": regs_b[ri]})
            if a.get("sp") and b.get("sp") and a["sp"] != b["sp"]:
                reg_diffs.append({"reg": "sp", "valA": a["sp"], "valB": b["sp"]})
        if first_data_div is None and (mem_diffs or reg_diffs):
            first_data_div = {
                "index": i,
                "seq": a["seq"],
                "pc": a["addr"],
                "text": a["text"],
                "memDiffs": mem_diffs[:4],
                "regDiffs": reg_diffs[:12],
            }

    shared = sum(1 for pc in pcs_a if pc in pcs_b)
    only_a = sorted(({"pc": pc, "hits": h} for pc, h in pcs_a.items() if pc not in pcs_b), key=lambda x: -x["hits"])
    only_b = sorted(({"pc": pc, "hits": h} for pc, h in pcs_b.items() if pc not in pcs_a), key=lambda x: -x["hits"])
    return {
        "countA": len(rows_a),
        "countB": len(rows_b),
        "alignedPrefix": first_pc_div["index"] if first_pc_div else min_len,
        "identicalControlFlow": first_pc_div is None and len(rows_a) == len(rows_b),
        "firstPcDivergence": first_pc_div,
        "firstDataDivergence": first_data_div,
        "divergentMemoryWrites": list(div_writes.values()),
        "pcSummary": {
            "uniquePcsA": len(pcs_a),
            "uniquePcsB": len(pcs_b),
            "sharedPcs": shared,
            "onlyInA": only_a[:16],
            "onlyInB": only_b[:16],
        },
    }


def _classify_table_span(span: int) -> str:
    if 192 <= span <= 320:
        return "~256B (S-box / byte-table candidate)"
    if 900 <= span <= 1280:
        return "~1KB (single T-table / 256x32b LUT candidate)"
    if 3500 <= span <= 4608:
        return "~4KB (4xT-table / AES lookup-table candidate)"
    if 4608 < span <= 65536:
        return f"{span}B (large / white-box LUT candidate)"
    return f"{span}B (read-only lookup table candidate)"


def analyze_vmp_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    dispatchers: dict[str, dict[str, Any]] = {}
    pages: dict[int, dict[str, Any]] = {}
    total_reads = 0
    total_writes = 0
    total_crypto = 0

    bucket_count = min(16, max(1, len(rows)))
    bucket_size = max(1, math.ceil(len(rows) / bucket_count)) if rows else 1
    windows = [
        {
            "window": bi,
            "startSeq": bi * bucket_size,
            "endSeq": min(max(0, len(rows) - 1), (bi + 1) * bucket_size - 1),
            "totalInsns": 0,
            "cryptoOps": 0,
            "indirectBranches": 0,
            "memReads": 0,
            "memWrites": 0,
        }
        for bi in range(bucket_count)
    ]

    for i, row in enumerate(rows):
        parts = row["text"].strip().split()
        mnem = parts[0].lower() if parts else ""
        win = windows[min(bucket_count - 1, i // bucket_size)]
        win["totalInsns"] += 1

        if _CRYPTO_OP_RE.match(mnem):
            total_crypto += 1
            win["cryptoOps"] += 1
        if _INDIRECT_BRANCH_RE.match(mnem):
            win["indirectBranches"] += 1
            if i + 1 < len(rows):
                nxt = rows[i + 1]["addr"]
                d = dispatchers.get(row["addr"])
                if d is None:
                    d = {"insn": row["text"].strip(), "hits": 0, "targets": {}, "seqs": []}
                    dispatchers[row["addr"]] = d
                d["hits"] += 1
                d["targets"][nxt] = d["targets"].get(nxt, 0) + 1
                if len(d["seqs"]) < 256:
                    d["seqs"].append((row["seq"], nxt))

        for acc in row.get("mem") or []:
            addr = _parse_int_addr(acc["addr"])
            size = max(1, int(acc.get("size", 1) or 1))
            page_base = addr & ~0xFFF
            p = pages.get(page_base)
            if p is None:
                p = {
                    "reads": 0, "writes": 0,
                    "min_addr": addr, "max_addr": addr + size - 1,
                    "read_offs": set(), "write_offs": set(),
                    "reader_pcs": {}, "writer_pcs": {},
                }
                pages[page_base] = p
            p["min_addr"] = min(p["min_addr"], addr)
            p["max_addr"] = max(p["max_addr"], addr + size - 1)
            off = addr - page_base
            if acc.get("op") in {"r", "rw"}:
                p["reads"] += 1
                total_reads += 1
                win["memReads"] += 1
                if len(p["read_offs"]) < 4096:
                    p["read_offs"].add(off)
                if len(p["reader_pcs"]) < 64 or row["addr"] in p["reader_pcs"]:
                    p["reader_pcs"][row["addr"]] = p["reader_pcs"].get(row["addr"], 0) + 1
            if acc.get("op") in {"w", "rw"}:
                p["writes"] += 1
                total_writes += 1
                win["memWrites"] += 1
                if len(p["write_offs"]) < 4096:
                    p["write_offs"].add(off)
                if len(p["writer_pcs"]) < 64 or row["addr"] in p["writer_pcs"]:
                    p["writer_pcs"][row["addr"]] = p["writer_pcs"].get(row["addr"], 0) + 1

    all_indirect = sorted(
        (
            {
                "pc": pc,
                "insn": d["insn"],
                "hits": d["hits"],
                "uniqueTargets": len(d["targets"]),
                "likelyVmpDispatcher": (d["hits"] >= 4 and len(d["targets"]) >= 3) or (d["hits"] >= 8 and len(d["targets"]) >= 2),
                "topTargets": [
                    {"target": t, "hits": h}
                    for t, h in sorted(d["targets"].items(), key=lambda kv: -kv[1])[:24]
                ],
                "_seqs": d["seqs"],
            }
            for pc, d in dispatchers.items()
        ),
        key=lambda item: -(item["hits"] * item["uniqueTargets"]),
    )

    primary = next((d for d in all_indirect if d["likelyVmpDispatcher"]), None)
    folded: dict[str, Any] | None = None
    if primary is not None:
        seqs = primary["_seqs"]
        transitions = [
            {
                "dispatchIndex": idx,
                "dispatchSeq": seq,
                "handlerPc": target,
                "insnsInHandler": (seqs[idx + 1][0] - seq) if idx + 1 < len(seqs) else None,
            }
            for idx, (seq, target) in enumerate(seqs[:128])
        ]
        spans = [t["insnsInHandler"] for t in transitions if isinstance(t["insnsInHandler"], int) and t["insnsInHandler"] > 0]
        folded = {
            "dispatcherPc": primary["pc"],
            "dispatcherInsn": primary["insn"],
            "totalDispatches": primary["hits"],
            "uniqueHandlers": primary["uniqueTargets"],
            "avgArmInsnsPerHandler": round(sum(spans) / len(spans), 1) if spans else None,
            "sequencePreview": transitions,
        }

    def _top_pcs(pc_map: dict[str, int]) -> list[dict[str, Any]]:
        return [{"pc": pc, "count": cnt} for pc, cnt in sorted(pc_map.items(), key=lambda kv: -kv[1])[:8]]

    lut_candidates: list[dict[str, Any]] = []
    vm_state_candidates: list[dict[str, Any]] = []
    for p in pages.values():
        span = int(p["max_addr"] - p["min_addr"] + 1)
        if p["writes"] == 0 and p["reads"] >= 16 and len(p["read_offs"]) >= 8 and span <= 65536:
            lut_candidates.append({
                "base": hex(p["min_addr"]),
                "end": hex(p["max_addr"] + 1),
                "spanBytes": span,
                "reads": p["reads"],
                "uniqueOffsets": len(p["read_offs"]),
                "hint": _classify_table_span(span),
                "topReaderPcs": _top_pcs(p["reader_pcs"]),
            })
        elif p["reads"] >= 8 and p["writes"] >= 8 and (len(p["read_offs"]) + len(p["write_offs"])) <= 256:
            vm_state_candidates.append({
                "base": hex(p["min_addr"]),
                "end": hex(p["max_addr"] + 1),
                "spanBytes": span,
                "reads": p["reads"],
                "writes": p["writes"],
                "uniqueReadOffsets": len(p["read_offs"]),
                "uniqueWriteOffsets": len(p["write_offs"]),
                "topReaderPcs": _top_pcs(p["reader_pcs"]),
                "topWriterPcs": _top_pcs(p["writer_pcs"]),
            })
    lut_candidates.sort(key=lambda x: -x["reads"])
    vm_state_candidates.sort(key=lambda x: -(x["reads"] + x["writes"]))

    win_out = [
        {**w, "cryptoRatio": round(w["cryptoOps"] / w["totalInsns"], 3) if w["totalInsns"] else 0.0}
        for w in windows
    ]
    hotspots = sorted(
        (w for w in win_out if w["cryptoOps"] >= 4),
        key=lambda w: (-w["cryptoRatio"], -w["cryptoOps"]),
    )[:5]

    return {
        "totalInstructions": len(rows),
        "hasMemoryTrace": (total_reads + total_writes) > 0,
        "totalMemReads": total_reads,
        "totalMemWrites": total_writes,
        "totalCryptoOps": total_crypto,
        "cryptoOpRatio": round(total_crypto / len(rows), 3) if rows else 0.0,
        "indirectBranches": [{k: v for k, v in d.items() if k != "_seqs"} for d in all_indirect[:16]],
        "likelyVmpDispatchers": [
            {k: v for k, v in d.items() if k != "_seqs"}
            for d in all_indirect if d["likelyVmpDispatcher"]
        ][:8],
        "foldedHandlers": folded,
        "lookupTableCandidates": lut_candidates[:16],
        "vmStateRegionCandidates": vm_state_candidates[:16],
        "cryptoHotspots": hotspots,
        "windows": win_out,
    }
