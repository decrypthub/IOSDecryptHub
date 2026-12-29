"""Trace-to-SSA symbolic expression AST, constant folder & linear-MBA algebraic simplifier."""
from __future__ import annotations

import re
from typing import Any

from .trace_io import (
    _CANON_REG_RE,
    _LOAD_RE,
    _STORE_RE,
    _canon_reg,
    _is_zero_reg,
)
from .trace_slicer import slice_trace_rows

_MASK64 = 0xFFFFFFFFFFFFFFFF
_MASK32 = 0xFFFFFFFF


def _const_e(v: int) -> tuple[Any, ...]:
    return ("const", v & _MASK64)


def _sym_e(name: str) -> tuple[Any, ...]:
    return ("sym", name)


def _expr_size(e: tuple[Any, ...]) -> int:
    tag = e[0]
    if tag in {"const", "sym", "field", "vstack"}:
        return 1
    if tag == "vr":
        return 1 + _expr_size(e[1])
    if tag in {"un", "mem"}:
        return 1 + _expr_size(e[2])
    return 1 + _expr_size(e[2]) + _expr_size(e[3])


def factor_complex_expr_temps(
    e: tuple[Any, ...],
    temp_counter: list[int],
    *,
    threshold: int = 12,
    sub_min: int = 5,
) -> tuple[list[tuple[str, tuple[Any, ...]]], tuple[Any, ...]]:
    """Decompose an oversized nested expression DAG into readable SSA temporary bindings `[(tName, subExpr), ...]`.

    Performs common-subexpression elimination (CSE) across repeated subtrees and keeps simple
    expressions (`_expr_size(e) <= threshold`) completely untouched.
    """
    if _expr_size(e) <= threshold:
        return [], e
    bindings: list[tuple[str, tuple[Any, ...]]] = []
    memo: dict[tuple[Any, ...], str] = {}

    def _walk(node: tuple[Any, ...], is_root: bool) -> tuple[Any, ...]:
        tag = node[0]
        if tag in {"const", "sym", "field", "vstack"}:
            return node
        if node in memo:
            return _sym_e(memo[node])
        if tag == "vr":
            rebuilt = ("vr", _walk(node[1], False))
            return rebuilt
        if tag == "mem":
            rebuilt = ("mem", node[1], _walk(node[2], False))
        elif tag == "un":
            rebuilt = ("un", node[1], _walk(node[2], False))
        elif tag == "bin":
            rebuilt = ("bin", node[1], _walk(node[2], False), _walk(node[3], False))
        else:
            return node
        if rebuilt in memo:
            return _sym_e(memo[rebuilt])
        if not is_root and _expr_size(rebuilt) >= sub_min:
            tname = f"t{temp_counter[0]}"
            temp_counter[0] += 1
            memo[node] = tname
            memo[rebuilt] = tname
            bindings.append((tname, rebuilt))
            return _sym_e(tname)
        return rebuilt

    root_reduced = _walk(e, True)
    return bindings, root_reduced


def _un_e(op: str, x: tuple[Any, ...], mba_cnt: list[int]) -> tuple[Any, ...]:
    if x[0] == "const":
        v = x[1]
        if op == "~":
            return _const_e(~v)
        if op == "-":
            return _const_e(-v)
        if op == "uxtb":
            return _const_e(v & 0xFF)
        if op == "uxth":
            return _const_e(v & 0xFFFF)
        if op == "uxtw":
            return _const_e(v & _MASK32)
        if op.startswith("sxt") and op[3:].isdigit():
            bits = int(op[3:])
            if 1 <= bits <= 63:
                m = (1 << bits) - 1
                raw = v & m
                return _const_e(raw - (1 << bits) if (raw & (1 << (bits - 1))) else raw)
        if op == "rev32":
            w = v & _MASK32
            return _const_e(((w & 0xFF) << 24) | (((w >> 8) & 0xFF) << 16) | (((w >> 16) & 0xFF) << 8) | ((w >> 24) & 0xFF))
        if op == "rev64":
            return _const_e(int.from_bytes((v & _MASK64).to_bytes(8, "little"), "big"))
    if op == "~":
        # Double negation ~~x -> x
        if x[0] == "un" and x[1] == "~":
            mba_cnt[0] += 1
            return x[2]
        # De Morgan MBA: ~(~a | ~b) -> a & b; ~(~a & ~b) -> a | b
        if x[0] == "bin" and x[1] in {"|", "&"}:
            l, r = x[2], x[3]
            if l[0] == "un" and l[1] == "~" and r[0] == "un" and r[1] == "~":
                mba_cnt[0] += 1
                return _bin_e("&" if x[1] == "|" else "|", l[2], r[2], mba_cnt)
    if op == "-" and x[0] == "un" and x[1] == "-":
        return x[2]
    if op in {"uxtb", "uxth", "uxtw"} and x[0] == "un" and x[1] == op:
        return x
    return ("un", op, x)


def _match_twice(e: tuple[Any, ...]) -> tuple[Any, ...] | None:
    """Match `2 * X` or `X << 1` and return `X`."""
    if e[0] == "bin":
        if e[1] == "<<" and e[3] == ("const", 1):
            return e[2]
        if e[1] == "*":
            if e[2] == ("const", 2):
                return e[3]
            if e[3] == ("const", 2):
                return e[2]
    return None


def _pair_set(a: tuple[Any, ...], b: tuple[Any, ...]) -> tuple[tuple[Any, ...], tuple[Any, ...]]:
    return (a, b) if repr(a) <= repr(b) else (b, a)


def _bin_e(op: str, a: tuple[Any, ...], b: tuple[Any, ...], mba_cnt: list[int]) -> tuple[Any, ...]:
    # Constant folding
    if a[0] == "const" and b[0] == "const":
        av, bv = a[1], b[1]
        if op == "+":
            return _const_e(av + bv)
        if op == "-":
            return _const_e(av - bv)
        if op == "*":
            return _const_e(av * bv)
        if op == "/" and bv != 0:
            return _const_e(av // bv)
        if op == "^":
            return _const_e(av ^ bv)
        if op == "&":
            return _const_e(av & bv)
        if op == "|":
            return _const_e(av | bv)
        if op == "<<":
            return _const_e(av << (bv & 63))
        if op == ">>":
            return _const_e((av & _MASK64) >> (bv & 63))
        if op == "ror":
            sh = bv & 63
            return _const_e(((av >> sh) | (av << (64 - sh))) & _MASK64) if sh else _const_e(av)
        if op == "rol":
            sh = bv & 63
            return _const_e(((av << sh) | (av >> (64 - sh))) & _MASK64) if sh else _const_e(av)
        if op == "ror32":
            w32 = av & _MASK32
            sh = bv & 31
            return _const_e((((w32 >> sh) | (w32 << (32 - sh))) & _MASK32) if sh else w32)
        if op == "rol32":
            w32 = av & _MASK32
            sh = bv & 31
            return _const_e((((w32 << sh) | (w32 >> (32 - sh))) & _MASK32) if sh else w32)

    # Canonical ordering for commutative operators (put const on the right)
    if op in {"+", "*", "^", "&", "|"}:
        if a[0] == "const" and b[0] != "const":
            a, b = b, a
        elif a[0] != "const" and b[0] != "const" and repr(a) > repr(b):
            a, b = b, a

    # Algebraic identities
    if op == "+":
        if b == ("const", 0):
            return a
        if a[0] == "bin" and a[1] == "+" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("+", a[2], _const_e(a[3][1] + b[1]), mba_cnt)
        # Linear MBA: (x ^ y) + 2*(x & y) -> x + y
        for lhs, rhs in ((a, b), (b, a)):
            inner = _match_twice(rhs)
            if lhs[0] == "bin" and lhs[1] == "^" and inner is not None and inner[0] == "bin" and inner[1] == "&":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(inner[2], inner[3]):
                    mba_cnt[0] += 1
                    return _bin_e("+", lhs[2], lhs[3], mba_cnt)
            # Linear MBA: (x | y) + (x & y) -> x + y
            if lhs[0] == "bin" and lhs[1] == "|" and rhs[0] == "bin" and rhs[1] == "&":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(rhs[2], rhs[3]):
                    mba_cnt[0] += 1
                    return _bin_e("+", lhs[2], lhs[3], mba_cnt)
    elif op == "-":
        if b == ("const", 0):
            return a
        if a == ("const", 0):
            return _un_e("-", b, mba_cnt)
        if a == b:
            return _const_e(0)
        # Linear MBA: (x | y) - (x & y) -> x ^ y
        if a[0] == "bin" and a[1] == "|" and b[0] == "bin" and b[1] == "&":
            if _pair_set(a[2], a[3]) == _pair_set(b[2], b[3]):
                mba_cnt[0] += 1
                return _bin_e("^", a[2], a[3], mba_cnt)
        # Linear MBA: (x + y) - (x & y) -> x | y ; (x + y) - (x | y) -> x & y
        if a[0] == "bin" and a[1] == "+" and b[0] == "bin" and b[1] in {"&", "|"}:
            if _pair_set(a[2], a[3]) == _pair_set(b[2], b[3]):
                mba_cnt[0] += 1
                return _bin_e("|" if b[1] == "&" else "&", a[2], a[3], mba_cnt)
        # Linear MBA: (x ^ y) - 2*(~x & y) -> x - y
        inner = _match_twice(b)
        if a[0] == "bin" and a[1] == "^" and inner is not None and inner[0] == "bin" and inner[1] == "&":
            x, y = a[2], a[3]
            il, ir = inner[2], inner[3]
            for neg_side, pos_side in ((il, ir), (ir, il)):
                if neg_side[0] == "un" and neg_side[1] == "~":
                    if neg_side[2] == x and pos_side == y:
                        mba_cnt[0] += 1
                        return _bin_e("-", x, y, mba_cnt)
                    if neg_side[2] == y and pos_side == x:
                        mba_cnt[0] += 1
                        return _bin_e("-", y, x, mba_cnt)
    elif op == "^":
        if b == ("const", 0):
            return a
        if a == b:
            return _const_e(0)
        if a[0] == "bin" and a[1] == "^" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("^", a[2], _const_e(a[3][1] ^ b[1]), mba_cnt)
    elif op == "&":
        if b == ("const", 0):
            return _const_e(0)
        if b == ("const", _MASK64):
            return a
        if a == b:
            return a
        if a[0] == "bin" and a[1] == "&" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("&", a[2], _const_e(a[3][1] & b[1]), mba_cnt)
    elif op == "|":
        if b == ("const", 0):
            return a
        if a == b:
            return a
        if a[0] == "bin" and a[1] == "|" and a[3][0] == "const" and b[0] == "const":
            return _bin_e("|", a[2], _const_e(a[3][1] | b[1]), mba_cnt)
        # (x & y) | (x ^ y) -> x | y
        for lhs, rhs in ((a, b), (b, a)):
            if lhs[0] == "bin" and lhs[1] == "&" and rhs[0] == "bin" and rhs[1] == "^":
                if _pair_set(lhs[2], lhs[3]) == _pair_set(rhs[2], rhs[3]):
                    mba_cnt[0] += 1
                    return _bin_e("|", lhs[2], lhs[3], mba_cnt)
    elif op == "*":
        if b == ("const", 0):
            return _const_e(0)
        if b == ("const", 1):
            return a
    elif op in {"<<", ">>", "asr", "ror", "rol", "ror32", "rol32"}:
        if b == ("const", 0):
            return a
        if op == "ror" and b[0] == "un" and b[1] == "-":
            return _bin_e("rol", a, b[2], mba_cnt)
        if op == "ror32" and b[0] == "un" and b[1] == "-":
            return _bin_e("rol32", a, b[2], mba_cnt)
        if op == "ror" and a[0] == "bin" and a[1] == "ror" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("ror", a[2], _const_e((a[3][1] + b[1]) & 63), mba_cnt)
        if op == "rol" and a[0] == "bin" and a[1] == "rol" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("rol", a[2], _const_e((a[3][1] + b[1]) & 63), mba_cnt)
        if op == "ror32" and a[0] == "bin" and a[1] == "ror32" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("ror32", a[2], _const_e((a[3][1] + b[1]) & 31), mba_cnt)
        if op == "rol32" and a[0] == "bin" and a[1] == "rol32" and a[3][0] == "const" and b[0] == "const":
            mba_cnt[0] += 1
            return _bin_e("rol32", a[2], _const_e((a[3][1] + b[1]) & 31), mba_cnt)

    return ("bin", op, a, b)


def _fmt_expr(e: tuple[Any, ...], depth: int = 0) -> str:
    if depth > 14:
        return "..."
    tag = e[0]
    if tag == "const":
        v = e[1]
        return str(v) if v < 16 else hex(v)
    if tag == "sym":
        return str(e[1])
    if tag == "un":
        op, inner = e[1], _fmt_expr(e[2], depth + 1)
        if op in {"~", "-"}:
            return f"{op}({inner})" if e[2][0] == "bin" else f"{op}{inner}"
        return f"{op}({inner})"
    op, l, r = e[1], e[2], e[3]
    ls = _fmt_expr(l, depth + 1)
    rs = _fmt_expr(r, depth + 1)
    if op in {"ror", "rol", "ror32", "rol32"}:
        return f"{op}({ls}, {rs})"
    lp = f"({ls})" if l[0] == "bin" else ls
    rp = f"({rs})" if r[0] == "bin" else rs
    return f"{lp} {op} {rp}"


def _collect_syms_consts(e: tuple[Any, ...], syms: set[str], consts: set[int]) -> None:
    tag = e[0]
    if tag == "sym":
        syms.add(e[1])
    elif tag == "const":
        if e[1] not in {0, 1, 2, 4, 8}:
            consts.add(e[1])
    elif tag == "un":
        _collect_syms_consts(e[2], syms, consts)
    elif tag == "bin":
        _collect_syms_consts(e[2], syms, consts)
        _collect_syms_consts(e[3], syms, consts)


def _parse_arm_operand(tok: str, reg_env: dict[str, tuple[Any, ...]]) -> tuple[Any, ...]:
    s = tok.strip().lower()
    if s in {"xzr", "wzr"}:
        return _const_e(0)
    if s.startswith("#"):
        return _const_e(int(s[1:], 0))
    if re.match(r"^(?:0x[0-9a-f]+|-?\d+)$", s):
        return _const_e(int(s, 0))
    creg = _canon_reg(s)
    if _CANON_REG_RE.match(creg):
        if creg not in reg_env:
            reg_env[creg] = _sym_e(creg)
        return reg_env[creg]
    return _sym_e(s)


def _apply_shift_mod(val: tuple[Any, ...], mod: str, mba_cnt: list[int]) -> tuple[Any, ...]:
    parts = mod.strip().lower().split()
    if not parts:
        return val
    op = parts[0]
    amt = int(parts[1].lstrip("#"), 0) if len(parts) >= 2 else 0
    if op == "lsl":
        return _bin_e("<<", val, _const_e(amt), mba_cnt)
    if op == "lsr":
        return _bin_e(">>", val, _const_e(amt), mba_cnt)
    if op == "asr":
        return _bin_e("asr", val, _const_e(amt), mba_cnt)
    if op == "ror":
        return _bin_e("ror", val, _const_e(amt), mba_cnt)
    if op in {"uxtb", "uxth", "uxtw"}:
        v2 = _un_e(op, val, mba_cnt)
        return _bin_e("<<", v2, _const_e(amt), mba_cnt) if amt else v2
    return val


def lift_trace_slice(
    rows: list[dict[str, Any]],
    *,
    register: str | None = None,
    mem_addr: str | None = None,
    mem_size: int = 8,
    before_seq: int | None = None,
    max_scan: int = 16384,
    include_address_deps: bool = False,
) -> dict[str, Any]:
    """Lift a backward trace slice into simplified SSA expressions with constant folding & linear-MBA reduction."""
    sliced = slice_trace_rows(
        rows,
        register=register,
        mem_addr=mem_addr,
        mem_size=mem_size,
        before_seq=before_seq,
        max_scan=max_scan,
        include_address_deps=include_address_deps,
    )
    selected = sliced["selected"]
    reg_env: dict[str, tuple[Any, ...]] = {}
    mem_env: dict[str, tuple[Any, ...]] = {}
    mba_cnt = [0]
    ir_steps: list[dict[str, Any]] = []
    temp_idx = 0

    for row in selected:
        text = (row.get("text") or "").strip().lower()
        parts = text.split(None, 1)
        if not parts:
            continue
        mnem = parts[0]
        ops_str = parts[1] if len(parts) > 1 else ""
        # Split operands outside brackets
        ops: list[str] = []
        depth_b = 0
        cur_buf: list[str] = []
        for ch in ops_str:
            if ch == "[":
                depth_b += 1
            elif ch == "]":
                depth_b = max(0, depth_b - 1)
            if ch == "," and depth_b == 0:
                ops.append("".join(cur_buf).strip())
                cur_buf = []
            else:
                cur_buf.append(ch)
        if cur_buf:
            ops.append("".join(cur_buf).strip())

        if _STORE_RE.match(mnem):
            writes = [a for a in (row.get("mem") or ()) if a.get("op") in {"w", "rw"}]
            is_pair = mnem in {"stp", "stnp"}
            src_ops = ops[:2] if is_pair else ops[:1]
            for idx_w, w in enumerate(writes):
                src_tok = src_ops[idx_w] if idx_w < len(src_ops) else (src_ops[0] if src_ops else "")
                if not src_tok:
                    continue
                val_e = _parse_arm_operand(src_tok, reg_env)
                mem_env[w["addr"]] = val_e
                if len(ir_steps) < 64:
                    ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"mem{w.get('size', 8)*8}[{w['addr']}] = {_fmt_expr(val_e)}"})
            continue

        if _LOAD_RE.match(mnem):
            reads = [a for a in (row.get("mem") or ()) if a.get("op") in {"r", "rw"}]
            is_pair = mnem in {"ldp", "ldnp"}
            dst_ops = ops[:2] if is_pair else ops[:1]
            for idx_d, dst_tok in enumerate(dst_ops):
                if _is_zero_reg(dst_tok):
                    continue
                dreg = _canon_reg(dst_tok)
                if not _CANON_REG_RE.match(dreg):
                    continue
                acc = reads[idx_d] if idx_d < len(reads) else (reads[0] if reads else None)
                if acc is not None and acc["addr"] in mem_env:
                    expr = mem_env[acc["addr"]]
                elif acc is not None:
                    expr = _sym_e(f"mem{acc.get('size', 8)*8}[{acc['addr']}]")
                else:
                    expr = _sym_e(f"mem[{row['addr']}]")
                reg_env[dreg] = expr
                if len(ir_steps) < 64:
                    ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{dreg} = {_fmt_expr(expr)}"})
            continue

        if not ops or _is_zero_reg(ops[0]):
            continue
        dreg = _canon_reg(ops[0])
        if not _CANON_REG_RE.match(dreg):
            continue

        expr: tuple[Any, ...] | None = None
        if mnem in {"mov", "movz"} and len(ops) >= 2:
            v = _parse_arm_operand(ops[1], reg_env)
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            expr = v
        elif mnem == "movn" and len(ops) >= 2:
            v = _parse_arm_operand(ops[1], reg_env)
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            expr = _un_e("~", v, mba_cnt)
        elif mnem == "movk" and len(ops) >= 2:
            base_v = reg_env.get(dreg, _sym_e(dreg))
            imm_v = _parse_arm_operand(ops[1], reg_env)
            sh = 0
            if len(ops) >= 3 and "lsl" in ops[2]:
                mm = re.search(r"#(0x[0-9a-f]+|\d+)", ops[2])
                if mm:
                    sh = int(mm.group(1), 0)
            cleared = _bin_e("&", base_v, _const_e(_MASK64 ^ (0xFFFF << sh)), mba_cnt)
            shifted = _bin_e("<<", imm_v, _const_e(sh), mba_cnt)
            expr = _bin_e("|", cleared, shifted, mba_cnt)
        elif mnem == "mvn" and len(ops) >= 2:
            v = _parse_arm_operand(ops[1], reg_env)
            if len(ops) >= 3:
                v = _apply_shift_mod(v, ops[2], mba_cnt)
            expr = _un_e("~", v, mba_cnt)
        elif mnem in {"neg", "negs"} and len(ops) >= 2:
            expr = _un_e("-", _parse_arm_operand(ops[1], reg_env), mba_cnt)
        elif mnem in {"uxtb", "uxth", "uxtw"} and len(ops) >= 2:
            expr = _un_e(mnem, _parse_arm_operand(ops[1], reg_env), mba_cnt)
        elif mnem in {"rev", "rev32"} and len(ops) >= 2:
            is32 = ops[0].startswith("w") or mnem == "rev32"
            expr = _un_e("rev32" if is32 else "rev64", _parse_arm_operand(ops[1], reg_env), mba_cnt)
        elif mnem in {"add", "adds", "sub", "subs", "eor", "eon", "and", "ands", "orr", "orn", "bic", "bics", "mul", "udiv", "sdiv", "lsl", "lsr", "asr", "ror"} and len(ops) >= 3:
            lhs = _parse_arm_operand(ops[1], reg_env)
            rhs = _parse_arm_operand(ops[2], reg_env)
            if len(ops) >= 4:
                rhs = _apply_shift_mod(rhs, ops[3], mba_cnt)
            if mnem in {"add", "adds"}:
                expr = _bin_e("+", lhs, rhs, mba_cnt)
            elif mnem in {"sub", "subs"}:
                expr = _bin_e("-", lhs, rhs, mba_cnt)
            elif mnem == "eor":
                expr = _bin_e("^", lhs, rhs, mba_cnt)
            elif mnem == "eon":
                expr = _bin_e("^", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem in {"and", "ands"}:
                expr = _bin_e("&", lhs, rhs, mba_cnt)
            elif mnem == "orr":
                expr = _bin_e("|", lhs, rhs, mba_cnt)
            elif mnem == "orn":
                expr = _bin_e("|", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem in {"bic", "bics"}:
                expr = _bin_e("&", lhs, _un_e("~", rhs, mba_cnt), mba_cnt)
            elif mnem == "mul":
                expr = _bin_e("*", lhs, rhs, mba_cnt)
            elif mnem in {"udiv", "sdiv"}:
                expr = _bin_e("/", lhs, rhs, mba_cnt)
            elif mnem == "lsl":
                expr = _bin_e("<<", lhs, rhs, mba_cnt)
            elif mnem == "lsr":
                expr = _bin_e(">>", lhs, rhs, mba_cnt)
            elif mnem == "asr":
                expr = _bin_e("asr", lhs, rhs, mba_cnt)
            elif mnem == "ror":
                expr = _bin_e("ror32" if ops[0].strip().startswith("w") else "ror", lhs, rhs, mba_cnt)
        elif mnem in {"madd", "msub"} and len(ops) >= 4:
            prod = _bin_e("*", _parse_arm_operand(ops[1], reg_env), _parse_arm_operand(ops[2], reg_env), mba_cnt)
            acc = _parse_arm_operand(ops[3], reg_env)
            expr = _bin_e("+" if mnem == "madd" else "-", acc, prod, mba_cnt)
        elif mnem == "ubfx" and len(ops) >= 4:
            src = _parse_arm_operand(ops[1], reg_env)
            lsb = _parse_arm_operand(ops[2], reg_env)
            wid = _parse_arm_operand(ops[3], reg_env)
            if lsb[0] == "const" and wid[0] == "const":
                mask = (1 << wid[1]) - 1
                expr = _bin_e("&", _bin_e(">>", src, lsb, mba_cnt), _const_e(mask), mba_cnt)
        if expr is None:
            temp_idx += 1
            expr = _sym_e(f"op_{temp_idx}({text})")

        # Bind oversized sub-expressions to an SSA temp name so DAG stays linear & readable
        if _expr_size(expr) > 48:
            temp_idx += 1
            tname = f"t{temp_idx}"
            if len(ir_steps) < 64:
                ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{tname} = {_fmt_expr(expr)}"})
            expr = _sym_e(tname)
        elif len(ir_steps) < 64:
            ir_steps.append({"seq": row["seq"], "pc": row["addr"], "ir": f"{dreg} = {_fmt_expr(expr)}"})
        reg_env[dreg] = expr

    if sliced["register"]:
        final_node = reg_env.get(sliced["register"], _sym_e(sliced["register"]))
        target_label = sliced["register"]
    elif sliced["memSeed"]:
        mkey = sliced["memSeed"]["addr"]
        final_node = mem_env.get(mkey, _sym_e(f"mem[{mkey}]"))
        target_label = f"mem[{mkey}]"
    else:
        final_node = _sym_e("unknown")
        target_label = "unknown"

    syms: set[str] = set()
    consts: set[int] = set()
    _collect_syms_consts(final_node, syms, consts)

    return {
        "target": target_label,
        "finalExpr": _fmt_expr(final_node),
        "mbaSimplifications": mba_cnt[0],
        "constantsFound": [hex(c) for c in sorted(consts)[:32]],
        "inputSources": sorted(syms)[:32],
        "slicedInsnCount": len(selected),
        "memoryHops": sliced["memoryHops"],
        "sliceComplete": sliced["complete"],
        "barrier": sliced["barrier"],
        "unresolved": sliced["unresolved"],
        "unresolvedMem": sliced["unresolvedMem"],
        "irSteps": ir_steps,
    }
