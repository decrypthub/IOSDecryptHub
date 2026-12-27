"""Stage-4 Closed-Loop Algorithm Parity & Anti-Tamper Oracle Verifier.

Verifies a candidate re-implementation (Python script / module / CLI command) byte-for-byte
against:
  1. Local Unicorn ARM64 emulation oracle over an ELF/Mach-O or `emu_bundle/`
  2. Optional live device RPC oracle (ADH `native_call`/`java_call` or IDH `objc_call`)
  3. Optional inline-tamper poison probe (verifies clean vs inline-patched divergence)
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import random
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable


def generate_test_vectors(count: int = 100, *, seed: int = 20261227) -> list[dict[str, Any]]:
    """Deterministic pseudo-random vector generator for reproducible 100/100 parity checks."""
    rng = random.Random(seed)
    vectors: list[dict[str, Any]] = []
    for i in range(max(1, min(count, 1000))):
        plen = rng.randint(1, 96) if i > 0 else 16
        payload = bytes(rng.getrandbits(8) for _ in range(plen))
        ts = 1798300000 + rng.randint(0, 86400 * 30)
        nonce = rng.getrandbits(32)
        dev = f"dev_{i:03d}_{rng.getrandbits(32):08x}"
        vectors.append({
            "index": i,
            "payloadHex": payload.hex(),
            "ts": ts,
            "nonce": nonce,
            "deviceId": dev,
        })
    return vectors


def load_python_candidate(script_path: str | Path, func_name: str) -> Callable[[bytes, int, int, str], bytes]:
    """Load a Python callable `fn(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes | str`."""
    p = Path(script_path).resolve()
    spec = importlib.util.spec_from_file_location(f"dh_candidate_{hashlib.md5(str(p).encode()).hexdigest()[:8]}", str(p))
    if spec is None or spec.loader is None:
        raise ValueError(f"cannot import candidate script: {p}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    fn = getattr(mod, func_name, None)
    if not callable(fn):
        raise ValueError(f"candidate function {func_name!r} not found in {p}")

    def _wrapped(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
        try:
            res = fn(payload, ts, nonce, device_id)
        except TypeError:
            res = fn(payload, ts, nonce, device_id.encode("utf-8"))
        if isinstance(res, str):
            return bytes.fromhex(res)
        return bytes(res)

    return _wrapped


def make_subprocess_candidate(command: list[str]) -> Callable[[bytes, int, int, str], bytes]:
    """Wrap an external executable/script taking JSON on stdin and printing hex/JSON on stdout."""
    def _wrapped(payload: bytes, ts: int, nonce: int, device_id: str) -> bytes:
        inp = json.dumps({"payloadHex": payload.hex(), "ts": ts, "nonce": nonce, "deviceId": device_id})
        proc = subprocess.run(command, input=inp, text=True, capture_output=True, timeout=15)
        if proc.returncode != 0:
            raise RuntimeError(f"candidate exited {proc.returncode}: {proc.stderr.strip()}")
        out = proc.stdout.strip()
        if out.startswith("{"):
            obj = json.loads(out)
            out = obj.get("outputHex") or obj.get("sigHex") or obj.get("result") or ""
        return bytes.fromhex(out)

    return _wrapped


def verify_oracle_parity(
    candidate_fn: Callable[[bytes, int, int, str], bytes],
    oracle_fn: Callable[[bytes, int, int, str], bytes],
    vectors: list[dict[str, Any]],
    *,
    secondary_oracle_fn: Callable[[bytes, int, int, str], bytes] | None = None,
    secondary_label: str = "live-device",
) -> dict[str, Any]:
    """Compare candidate output against primary oracle (and optional live-device oracle) on all vectors."""
    passed = 0
    secondary_passed = 0
    mismatches: list[dict[str, Any]] = []

    for v in vectors:
        payload = bytes.fromhex(v["payloadHex"])
        ts = int(v["ts"])
        nonce = int(v["nonce"])
        dev = str(v["deviceId"])
        try:
            expected = oracle_fn(payload, ts, nonce, dev)
            actual = candidate_fn(payload, ts, nonce, dev)
        except Exception as exc:
            mismatches.append({"index": v["index"], "error": str(exc)})
            continue
        ok = actual == expected
        if ok:
            passed += 1
        elif len(mismatches) < 10:
            first_diff = next((i for i in range(min(len(expected), len(actual))) if expected[i] != actual[i]), min(len(expected), len(actual)))
            mismatches.append({
                "index": v["index"],
                "expectedHex": expected.hex(),
                "actualHex": actual.hex(),
                "firstDiffByte": first_diff,
                "vector": v,
            })
        if secondary_oracle_fn is not None:
            try:
                sec_exp = secondary_oracle_fn(payload, ts, nonce, dev)
                if actual == sec_exp:
                    secondary_passed += 1
                elif len(mismatches) < 10:
                    mismatches.append({
                        "index": v["index"],
                        "source": secondary_label,
                        "expectedHex": sec_exp.hex(),
                        "actualHex": actual.hex(),
                    })
            except Exception as exc:
                if len(mismatches) < 10:
                    mismatches.append({"index": v["index"], "source": secondary_label, "error": str(exc)})

    total = len(vectors)
    out: dict[str, Any] = {
        "ok": passed == total and (secondary_oracle_fn is None or secondary_passed == total),
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "parityRate": round(passed / total, 4) if total else 0.0,
        "mismatches": mismatches,
    }
    if secondary_oracle_fn is not None:
        out["secondaryOracle"] = {
            "label": secondary_label,
            "passed": secondary_passed,
            "total": total,
            "parityRate": round(secondary_passed / total, 4) if total else 0.0,
        }
    return out
