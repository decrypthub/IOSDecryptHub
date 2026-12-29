"""ARM64 instruction/register canonicalization, streaming JSONL trace loader & indirect-target helpers."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Iterator

_REG_TOKEN_RE = re.compile(r"\b(?:[xw](?:[12]?[0-9]|30|zr)|wsp|sp|fp|lr)\b")
_VEC_TOKEN_RE = re.compile(r"\b(?:[vqdshb](?:3[01]|[12]?[0-9]))(?:\.[0-9]*[bhsdq])?\b")
_CANON_REG_RE = re.compile(r"^(?:x(?:[0-9]|[12][0-9]|30)|sp)$")
_CANON_VEC_RE = re.compile(r"^v(?:3[01]|[12]?[0-9])$")
_HARMLESS_RE = re.compile(
    r"^(?:nop|hint|ret|retaa|retab|bti|b|b\.[a-z]+|br|braa|braaz|brab|brabz|cbz|cbnz|tbz|tbnz|dmb|dsb|isb|prfm)$"
)
_FLAG_ONLY_SET_RE = re.compile(r"^(?:cmp|cmn|tst|ccmp|ccmn)$")
_FLAG_ALU_SET_RE = re.compile(r"^(?:adds|subs|ands|bics|negs|adcs|sbcs)$")
_FLAG_READ_RE = re.compile(r"^(?:csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg|adc|adcs|sbc|sbcs)$")
_STORE_RE = re.compile(r"^(?:str|strb|strh|stur|sturb|sturh|stp|stnp|stlr|stlrb|stlrh|st1|st2|st3|st4)$")
_LOAD_RE = re.compile(r"^(?:ldr|ldrb|ldrh|ldrsw|ldrsh|ldrsb|ldur|ldurb|ldurh|ldursw|ldursh|ldursb|ldp|ldnp|ldar|ldarb|ldarh|ld1|ld2|ld3|ld4)$")
_SUPPORTED_ALU_RE = re.compile(
    r"^(?:mov|movz|movn|movk|add|adds|sub|subs|adc|adcs|sbc|sbcs|neg|negs|eor|eon|and|ands|"
    r"orr|orn|bic|bics|mvn|lsl|lsr|asr|ror|extr|rev|rev16|rev32|rbit|uxtb|uxth|uxtw|sxtb|"
    r"sxth|sxtw|ubfx|sbfx|bfi|bfxil|ubfm|sbfm|bfm|adr|adrp|mul|madd|msub|smull|umull|"
    r"umulh|smulh|udiv|sdiv|csel|csinc|csinv|csneg|cset|csetm|cinc|cinv|cneg)$"
)
_SIMD_CRYPTO_OP_RE = re.compile(
    r"^(?:aese|aesd|aesmc|aesimc|sha1c|sha1p|sha1m|sha1h|sha1su0|sha1su1|"
    r"sha256h|sha256h2|sha256su0|sha256su1|pmull|pmull2|"
    r"eor|orr|and|bic|not|mvn|mov|movi|dup|ext|tbl|tbx|ins|umov|smov|fmov|rev16|rev32|rev64|shl|ushr|sshr|add|sub)$"
)
_INDIRECT_BRANCH_RE = re.compile(r"^(?:br|blr|braa|braaz|brab|brabz|blraa|blraaz|blrab|blrabz)$")
_RET_OP_RE = re.compile(r"^(?:ret|retaa|retab)$")
_LR_WRITE_RE = re.compile(r"^(?:add|adds|sub|subs|mov|adr|adrp|ldr|ldur|orr|eor)\s+(?:x30|lr)\b")
_SIGNED_CONDS = {"lt", "le", "gt", "ge"}
_INVERT_COND = {
    "eq": "ne",
    "ne": "eq",
    "lo": "hs",
    "cc": "cs",
    "hs": "lo",
    "cs": "cc",
    "ls": "hi",
    "hi": "ls",
    "lt": "ge",
    "ge": "lt",
    "le": "gt",
    "gt": "le",
}


def _is_lr_compute_insn(text_low: str) -> bool:
    """Match genuine x30/LR target computation while excluding stack/frame epilogue restores."""
    s = text_low.strip()
    if not _LR_WRITE_RE.match(s):
        return False
    if re.search(r"\[\s*(?:sp|x29|fp)\b", s):
        return False
    return True
_CRYPTO_OP_RE = re.compile(
    r"^(?:eor|eon|ror|lsl|lsr|asr|and|ands|orr|orn|bic|bics|madd|msub|mul|umull|smull|"
    r"rev|rev16|rev32|rbit|aese|aesd|aesmc|aesimc|sha256h|sha256h2|sha256su0|sha256su1|"
    r"sha1c|sha1p|sha1m|sha1su0|sha1su1|pmull|pmull2)$"
)


def _canon_reg(token: str) -> str:
    low = token.strip().lower().split(".", 1)[0]
    if len(low) >= 2 and low[0] == "w" and low[1:].isdigit():
        return "x" + low[1:]
    if len(low) >= 2 and low[0] in {"v", "q", "d", "s", "h", "b"} and low[1:].isdigit():
        idx = int(low[1:])
        if 0 <= idx <= 31:
            return f"v{idx}"
    if low == "wsp":
        return "sp"
    if low == "fp":
        return "x29"
    if low == "lr":
        return "x30"
    return low


def _is_valid_reg(reg: str, track_simd: bool = False) -> bool:
    return bool(_CANON_REG_RE.match(reg) or (track_simd and _CANON_VEC_RE.match(reg)))


def _extract_regs(text: str, track_simd: bool = False) -> list[str]:
    out = list(_REG_TOKEN_RE.findall(text))
    if track_simd:
        # Preserve textual order of GPR + vector tokens
        tokens: list[tuple[int, str]] = []
        for m in _REG_TOKEN_RE.finditer(text):
            tokens.append((m.start(), m.group(0)))
        for m in _VEC_TOKEN_RE.finditer(text):
            tokens.append((m.start(), m.group(0)))
        tokens.sort(key=lambda kv: kv[0])
        out = [tok for _, tok in tokens]
    return out


def _is_zero_reg(token: str) -> bool:
    return token.strip().lower() in {"xzr", "wzr"}


def _parse_int_addr(value: Any) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    text = str(value).strip()
    if text.lower().startswith(("0x", "-0x", "+0x")):
        return int(text, 16)
    if re.search(r"[a-fA-F]", text):
        return int(text, 16)
    return int(text, 10)


def _hex64(value: Any) -> str:
    return hex(_parse_int_addr(value))


def normalize_trace_row(raw: dict[str, Any], default_seq: int) -> dict[str, Any]:
    """Normalize IDH trace_live_read / trace_function / ADH JSONL / Unicorn edge & dispatcher rows into one uniform shape."""
    if not isinstance(raw, dict):
        raise ValueError("trace row must be a JSON object")
    seq = raw.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool):
        idx_val = raw.get("index")
        seq = idx_val if (isinstance(idx_val, int) and not isinstance(idx_val, bool)) else default_seq
    pc_val = (
        raw.get("addr")
        if raw.get("addr") is not None
        else (raw.get("pc") if raw.get("pc") is not None else (raw.get("to") if raw.get("to") is not None else raw.get("handlerPc")))
    )
    if pc_val is None:
        pc_val = 0
    addr = _hex64(pc_val)
    text = str(raw.get("text") or raw.get("disassembly") or raw.get("disasm") or raw.get("mnemonic") or "").strip()
    row: dict[str, Any] = {"seq": seq, "addr": addr, "text": text}
    if raw.get("from") is not None:
        row["from"] = _hex64(raw["from"])
    if raw.get("to") is not None:
        row["to"] = _hex64(raw["to"])
    if raw.get("dispatchPc") is not None:
        row["dispatchPc"] = _hex64(raw["dispatchPc"])
    if raw.get("handlerPc") is not None:
        row["handlerPc"] = _hex64(raw["handlerPc"])
    if isinstance(raw.get("edgeIndex"), int) and not isinstance(raw.get("edgeIndex"), bool):
        row["edgeIndex"] = raw["edgeIndex"]
    if isinstance(raw.get("blockSize"), int) and not isinstance(raw.get("blockSize"), bool):
        row["blockSize"] = raw["blockSize"]
    if isinstance(raw.get("blockInsns"), int) and not isinstance(raw.get("blockInsns"), bool):
        row["blockInsns"] = raw["blockInsns"]
    if isinstance(raw.get("vpcReg"), str) and raw.get("vpcReg"):
        row["vpcReg"] = raw["vpcReg"].lower()
    if raw.get("vpcAddr") is not None:
        row["vpcAddr"] = _hex64(raw["vpcAddr"])
    if isinstance(raw.get("vpcPreDelta"), int) and not isinstance(raw.get("vpcPreDelta"), bool):
        row["vpcPreDelta"] = raw["vpcPreDelta"]
    if isinstance(raw.get("vpcBytesHex"), str) and raw.get("vpcBytesHex"):
        row["vpcBytesHex"] = raw["vpcBytesHex"].lower()
    mem = raw.get("mem")
    if isinstance(mem, list) and mem:
        norm_mem = []
        for acc in mem[:2]:
            if not isinstance(acc, dict) or acc.get("addr") is None:
                continue
            op = acc.get("op", "r")
            val_raw = acc.get("val")
            norm_mem.append({
                "op": op if op in {"r", "w", "rw"} else "r",
                "addr": _hex64(acc["addr"]),
                "size": int(acc.get("size", 0) or 0),
                "val": _hex64(val_raw if val_raw is not None else 0),
            })
        if norm_mem:
            row["mem"] = norm_mem
    sp = raw.get("sp")
    if isinstance(sp, (str, int)) and not isinstance(sp, bool):
        row["sp"] = _hex64(sp)
    regs = raw.get("regs") or raw.get("x0_x30") or raw.get("x0_x15")
    if isinstance(regs, list):
        row["regs"] = [_hex64(r if r is not None else 0) for r in regs[:31]]
    return row


def load_trace_iter(path: str | Path, *, max_rows: int = 2_000_000) -> Iterator[dict[str, Any]]:
    """Stream normalized trace rows line-by-line from JSONL (scales to millions of rows without full-file RAM)."""
    file_path = Path(path).expanduser()
    cap = max(1, min(int(max_rows), 5_000_000))
    with file_path.open("r", encoding="utf-8-sig") as fh:
        # Peek first non-whitespace char to detect JSON array/object vs JSONL
        first_line = ""
        for line in fh:
            if line.strip():
                first_line = line
                break
        if not first_line:
            return
        stripped = first_line.lstrip()
        if stripped.startswith("["):
            rest = fh.read()
            arr = json.loads(first_line + rest)
            if not isinstance(arr, list):
                raise ValueError("JSON trace root array is invalid")
            for idx, item in enumerate(arr[:cap]):
                if isinstance(item, dict):
                    yield normalize_trace_row(item, idx)
            return
        if stripped.startswith("{"):
            # Could be single-line JSONL object OR pretty-printed multi-line JSON object
            try:
                first_obj = json.loads(first_line)
            except json.JSONDecodeError:
                rest = fh.read()
                obj = json.loads(first_line + rest)
                if isinstance(obj, dict) and isinstance(obj.get("instructions"), list):
                    for idx, item in enumerate(obj["instructions"][:cap]):
                        if isinstance(item, dict):
                            yield normalize_trace_row(item, idx)
                    return
                if isinstance(obj, dict):
                    yield normalize_trace_row(obj, 0)
                return
            if isinstance(first_obj, dict) and isinstance(first_obj.get("instructions"), list):
                for idx, item in enumerate(first_obj["instructions"][:cap]):
                    if isinstance(item, dict):
                        yield normalize_trace_row(item, idx)
                return
            count = 0
            if isinstance(first_obj, dict):
                yield normalize_trace_row(first_obj, 0)
                count = 1
            for raw_line in fh:
                if count >= cap:
                    break
                s = raw_line.strip()
                if not s:
                    continue
                parsed = json.loads(s)
                if not isinstance(parsed, dict):
                    raise ValueError(f"JSONL trace line {count + 1} must be a JSON object")
                yield normalize_trace_row(parsed, count)
                count += 1
            return
        raise ValueError("Unrecognized trace file format (expected JSONL, JSON array, or JSON object)")


def load_trace_file(path: str | Path, *, max_rows: int = 2_000_000) -> list[dict[str, Any]]:
    return list(load_trace_iter(path, max_rows=max_rows))


def _resolve_indirect_target_from_regs(text: str, regs: Any) -> str | None:
    """Resolve the concrete branch target from PREINST GPR snapshot on `br xN` / `blr xN` / `ret`.

    Enables raw on-device QBDI `onlyAtPcs=[dispPc], recordRegs=true` traces (where the next row is
    the next dispatch hit rather than the handler's first instruction) to resolve `handlerPc` directly.
    """
    if not isinstance(regs, list) or len(regs) < 31:
        return None
    parts = text.strip().lower().split()
    if not parts:
        return None
    mnem = parts[0]
    if _INDIRECT_BRANCH_RE.match(mnem) and len(parts) >= 2:
        tok = parts[1].rstrip(",")
        if tok == "lr":
            return _hex64(regs[30])
        if tok.startswith("x") and tok[1:].isdigit():
            idx = int(tok[1:])
            if 0 <= idx <= 30:
                return _hex64(regs[idx])
    elif _RET_OP_RE.match(mnem):
        idx = 30
        if len(parts) >= 2 and parts[1].startswith("x") and parts[1][1:].isdigit():
            cand = int(parts[1][1:])
            if 0 <= cand <= 30:
                idx = cand
        return _hex64(regs[idx])
    return None


def _dispatcher_rank_key(hits: int, unique_targets: int) -> tuple[int, int]:
    """Rank real high-fanout VMP dispatchers (uniqueTargets >= 3) ahead of 2-caller helper `ret`s."""
    return (1 if unique_targets >= 3 else 0, hits * unique_targets * unique_targets)


def _iter_rows(rows_or_path: str | Path | Iterable[dict[str, Any]], *, max_rows: int = 2_000_000) -> Iterator[dict[str, Any]]:
    if isinstance(rows_or_path, (str, Path)):
        yield from load_trace_iter(rows_or_path, max_rows=max_rows)
        return
    for idx, r in enumerate(rows_or_path):
        if idx >= max_rows:
            break
        yield normalize_trace_row(r, idx)
