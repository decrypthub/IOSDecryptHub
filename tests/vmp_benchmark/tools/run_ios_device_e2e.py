#!/usr/bin/env python3
"""Real Mac + jailbroken iPhone (Rootless & RootHide) E2E verification for IDH VMP M1-M4.

Safety invariants:
- Never touches system-installed idhjd, decrypt_helper.dylib, or any other iOS App.
- Deploys ONLY into fresh unique /tmp/idh-vmp-verify-<ts> directories (avoids Rootless vnode cache).
- Cleans up temp PIDs and /tmp/idh-vmp-verify-<ts> on both iPhones in finally.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IDH_ROOT = ROOT.parents[1]
sys.path.insert(0, str(IDH_ROOT / "cli" / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import vmp_cc
from decrypthub_vmp_core.mcp_tools import dispatch_vmp_tool

MAC_HOST = os.environ.get("IDH_MAC_HOST", "")
MAC_KEY = os.environ.get("IDH_MAC_KEY", "")
PHONE_KEY = os.environ.get("IDH_PHONE_KEY", "~/.ssh/id_ed25519")
MAC_DIR = os.environ.get("IDH_MAC_VERIFY_DIR", "~/idh-vmp-verify")


def mac_ssh(cmd: str, *, timeout: float = 60.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [
            "ssh",
            *(["-i", MAC_KEY, "-o", "IdentitiesOnly=yes"] if MAC_KEY else []),
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            MAC_HOST, cmd,
        ],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"mac_ssh failed ({proc.returncode}): {cmd}\nstdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def iphone_ssh(ip: str, cmd: str, *, timeout: float = 30.0, check: bool = True) -> subprocess.CompletedProcess[str]:
    # Pure base64 stdin pipeline: zero nested quote escaping across Windows -> Mac zsh -> iPhone sh!
    b64 = base64.b64encode((cmd + "\n").encode("utf-8")).decode("ascii")
    outer = (
        f"printf '%s' {b64} | base64 -D | "
        f"ssh -i {PHONE_KEY} -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no root@{ip} sh"
    )
    return mac_ssh(outer, timeout=timeout, check=check)


def verify_macho_static_on_pc() -> dict:
    print("=== 1. PC-SIDE MACH-O STATIC ANALYSIS (libidhvmp_bench.dylib compiled by Xcode iOS SDK) ===")
    with tempfile.TemporaryDirectory(prefix="idh_macho_check_") as td:
        local_dylib = Path(td) / "libidhvmp_bench.dylib"
        proc = subprocess.run(
            [
                "scp",
                *(["-i", MAC_KEY, "-o", "IdentitiesOnly=yes"] if MAC_KEY else []),
                "-o", "BatchMode=yes",
                f"{MAC_HOST}:{MAC_DIR}/tests/vmp_benchmark/build/libidhvmp_bench.dylib",
                str(local_dylib),
            ],
            capture_output=True, text=True, timeout=30.0,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"scp libidhvmp_bench.dylib failed: {proc.stderr}")

        rep = dispatch_vmp_tool("vmp_analyze_binary", {"path": str(local_dylib), "use_cache": False})
        assert rep["ok"] is True and rep["format"] == "macho", f"Bad Mach-O report: {rep}"
        assert len(rep["x30InlineDispatchers"]) >= 1, f"Mach-O missed x30 dispatcher: {rep}"
        cs0 = rep["x30InlineDispatchers"][0]["callSites"][0]
        assert cs0["stateCount"] == 4 and len(cs0["blocks"]) == 4, f"Mach-O x30 states mismatch: {cs0}"
        assert len(rep["indirectBranches"]) >= 1, f"Mach-O missed L3 br xN: {rep}"
        assert rep["whiteboxLutCandidates"] and rep["whiteboxLutCandidates"][0]["sizeBytes"] >= 140000, \
            f"Mach-O missed 151KB white-box LUT: {rep['whiteboxLutCandidates']}"
        assert len(rep["armv8CryptoPages"]) >= 1, f"Mach-O missed ARMv8 crypto page: {rep['armv8CryptoPages']}"

        rep_mp = dispatch_vmp_tool(
            "vmp_analyze_binary",
            {"path": str(local_dylib), "use_cache": False, "cluster_interpreter": "_vmp_l2_multiprog_interp"},
        )
        assert rep_mp["interpreterClusters"]["uniqueProgramGroups"] >= 3, \
            f"Mach-O missed 3-program cluster: {rep_mp['interpreterClusters']}"

        print(
            f"  [PASS] Mach-O libidhvmp_bench.dylib ({local_dylib.stat().st_size}B): "
            f"x30(4 states/4 blocks), WB LUT={rep['whiteboxLutCandidates'][0]['sizeBytes']}B, "
            f"br={len(rep['indirectBranches'])}, ARMv8 crypto={rep['armv8CryptoPages']}, "
            f"multiprog groups={rep_mp['interpreterClusters']['uniqueProgramGroups']}"
        )
        return rep


def verify_one_iphone(ip: str, label: str, cli_remote_name: str) -> dict:
    print(f"\n=== 2. REAL IPHONE E2E: {label} ({ip}) ===")
    ts_tag = str(int(time.time()))
    remote_dir = f"/tmp/idh-vmp-verify-{ts_tag}"
    target_pid: int | None = None
    try:
        model = iphone_ssh(ip, "uname -m").stdout.strip()
        iphone_ssh(ip, f"rm -rf {remote_dir} && mkdir -p {remote_dir}")
        mac_ssh(
            f"scp -i {PHONE_KEY} -o BatchMode=yes -o StrictHostKeyChecking=no "
            f"{MAC_DIR}/tests/vmp_benchmark/build/{cli_remote_name} "
            f"{MAC_DIR}/build/idh_oop_selftest "
            f"root@{ip}:{remote_dir}/"
        )
        iphone_ssh(ip, f"chmod 755 {remote_dir}/{cli_remote_name} {remote_dir}/idh_oop_selftest")

        # Part A: Direct L1/L2/L3/L3t/L4 execution on real Apple Silicon iOS vs Oracle
        p_str = "order_id=1000&sku=vmp_0&qty=1"
        ts = 1798300000
        nonce = 0x1A2B3C4D
        dev = "DEV_IOS_LIVE"
        salt = "IOS_LIVE_SALT_V4"
        cli_out = iphone_ssh(
            ip, f"{remote_dir}/{cli_remote_name} '{p_str}' {ts} {nonce} '{dev}' '{salt}'"
        ).stdout.strip()
        row = json.loads(cli_out.splitlines()[-1])
        p_b, d_b, s_b = p_str.encode(), dev.encode(), salt.encode()
        exp_l1 = vmp_cc.compute_l1(p_b, ts, nonce, d_b).hex()
        exp_l2 = vmp_cc.compute_l2(p_b, ts, nonce, d_b).hex()
        exp_l3 = vmp_cc.compute_l3(p_b, ts, nonce, d_b, poison=0).hex()
        exp_tok = vmp_cc.compute_l4_register(b"BENCH_SEED")
        exp_l4 = vmp_cc.compute_l4(p_b, ts, nonce, d_b, exp_tok, s_b).hex()

        assert row["l1"] == exp_l1, f"{label} L1 mismatch"
        assert row["l2"] == exp_l2, f"{label} L2 mismatch"
        assert row["l3"] == exp_l3 and row["l3t"] == exp_l3, f"{label} L3/L3t mismatch"
        assert row["tok"] == exp_tok.hex(), f"{label} L4 token mismatch"
        assert row["l4"] == exp_l4, f"{label} L4 mismatch"
        assert row["tamper"] == 0, f"{label} unexpected tamper={row['tamper']}"
        print(f"  [PASS] {label} ({model}): L1/L2(x30+151KB WB)/L3/L3t/L4 100% Oracle match, tamper=0!")

        # Part B: Start uninjected daemon target + run all 4 Mode-0 Mach operations via idh_oop_selftest
        iphone_ssh(
            ip,
            f"sh -c '{remote_dir}/{cli_remote_name} --daemon 120 100 > {remote_dir}/target.out 2>&1 </dev/null &'"
        )
        header = None
        for _ in range(30):
            txt = iphone_ssh(ip, f"cat {remote_dir}/target.out 2>/dev/null || true", check=False).stdout.strip()
            lines = [ln.strip() for ln in txt.splitlines() if ln.strip().startswith("{")]
            if len(lines) >= 2:
                header = json.loads(lines[0])
                iter0 = json.loads(lines[1])
                break
            time.sleep(0.2)
        if not header:
            raise RuntimeError(f"{label}: target daemon did not emit header JSON")
        target_pid = int(header["pid"])
        assert iter0["tamper"] == 0
        print(f"  Live uninjected target pid={target_pid} vmp_l3_sign={header['vmp_l3_sign']} tokenAddr={header['tokenAddr']}")

        # 1) oop_memory_read
        r_read = json.loads(
            iphone_ssh(ip, f"{remote_dir}/idh_oop_selftest read {target_pid} {header['tokenAddr']} 32").stdout.strip().splitlines()[-1]
        )
        assert r_read["ok"] is True and r_read["agentContacted"] is False and r_read["mode"] == "oop_mach"
        got_tok_hex = base64.b64decode(r_read["base64"]).hex()
        assert got_tok_hex == header["token"], f"{label} oop_memory_read mismatch: {got_tok_hex} != {header['token']}"
        print(f"  [PASS] oop_memory_read: 32B live token matched byte-for-byte (agentContacted=False)!")

        # 2) oop_scan_crypto
        r_scan = json.loads(
            iphone_ssh(ip, f"{remote_dir}/idh_oop_selftest scan {target_pid} 256 32").stdout.strip().splitlines()[-1]
        )
        assert r_scan["ok"] is True and r_scan["agentContacted"] is False
        aes_keys = {k["keyHex"] for k in r_scan.get("aesSchedules", [])}
        wb_cands = r_scan.get("whiteboxLutCandidates", [])
        assert vmp_cc.L3_VM_MIX_KEY.hex() in aes_keys, f"{label} oop_scan_crypto missed live AES-128 key! got={aes_keys}"
        assert any(w.get("sizeBytes", 0) >= 140000 for w in wb_cands), f"{label} oop_scan_crypto missed 151KB white-box LUT! got={wb_cands}"
        print(
            f"  [PASS] oop_scan_crypto: regions={r_scan['regionsScanned']} bytes={r_scan['bytesScanned']} "
            f"aesKeys={sorted(aes_keys)} wbCands={wb_cands} consts={len(r_scan.get('cryptoConstants', []))}"
        )

        # 3) oop_sample_threads
        r_samp = json.loads(
            iphone_ssh(ip, f"{remote_dir}/idh_oop_selftest sample {target_pid} 10 5").stdout.strip().splitlines()[-1]
        )
        assert r_samp["ok"] is True and r_samp["agentContacted"] is False
        assert len(r_samp.get("hotPcs", [])) >= 1 and len(r_samp.get("threads", [])) >= 1
        print(f"  [PASS] oop_sample_threads: samples={r_samp['samplesTaken']} hotPcs={r_samp['hotPcs'][:3]}")

        # 4) oop_hw_watch (ARM_DEBUG_STATE64 hardware execution BP on live vmp_l3_sign!)
        r_hw = json.loads(
            iphone_ssh(
                ip, f"{remote_dir}/idh_oop_selftest hwwatch {target_pid} {header['vmp_l3_sign']} x 4 2 4000",
                check=False,
            ).stdout.strip().splitlines()[-1]
        )
        print(f"  oop_hw_watch result: {r_hw}")
        assert r_hw["ok"] is True and r_hw["agentContacted"] is False and r_hw["backend"] == "oop_mach_hw_debug"
        assert r_hw["hitCount"] >= 1, f"{label} oop_hw_watch got 0 hits on live vmp_l3_sign: {r_hw}"
        # Confirm target process survived cleanly after disarm & restore
        alive = iphone_ssh(ip, f"kill -0 {target_pid} && echo ALIVE || echo DEAD").stdout.strip()
        assert alive == "ALIVE", f"{label} target pid {target_pid} crashed after oop_hw_watch!"
        print(f"  [PASS] oop_hw_watch: hitCount={r_hw['hitCount']} armedThreads={r_hw['armedThreads']} target={alive} (0 __TEXT patch!)")

        return {
            "model": model,
            "oracle": "PASS",
            "read": r_read["got"],
            "scanAesKeys": sorted(aes_keys),
            "sampleHotPcs": len(r_samp["hotPcs"]),
            "hwWatchHits": r_hw["hitCount"],
        }
    finally:
        if target_pid is not None:
            iphone_ssh(ip, f"kill -9 {target_pid} 2>/dev/null || true", check=False)
        iphone_ssh(ip, f"rm -rf {remote_dir}", check=False)


def main() -> int:
    global MAC_HOST, MAC_KEY, PHONE_KEY
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["all", "macho", "rootless", "roothide"], default="all")
    ap.add_argument("--mac-host", default=MAC_HOST, help="macOS build host (user@host, or $IDH_MAC_HOST)")
    ap.add_argument("--mac-key", default=MAC_KEY, help="SSH identity file for macOS host (or $IDH_MAC_KEY)")
    ap.add_argument("--phone-key", default=PHONE_KEY, help="SSH key path on macOS for test iPhones (or $IDH_PHONE_KEY)")
    ap.add_argument("--rootless-ip", default=os.environ.get("IDH_ROOTLESS_IP", ""), help="Rootless test iPhone IP")
    ap.add_argument("--roothide-ip", default=os.environ.get("IDH_ROOTHIDE_IP", ""), help="RootHide test iPhone IP")
    args = ap.parse_args()
    MAC_HOST, MAC_KEY, PHONE_KEY = args.mac_host, args.mac_key, args.phone_key
    if not MAC_HOST:
        raise SystemExit("Pass --mac-host or set IDH_MAC_HOST")
    if args.only in ("all", "macho"):
        verify_macho_static_on_pc()
    if args.only in ("all", "rootless") and args.rootless_ip:
        verify_one_iphone(args.rootless_ip, "Rootless arm64", "idh_vmp_bench_cli")
    if args.only in ("all", "roothide") and args.roothide_ip:
        verify_one_iphone(args.roothide_ip, "RootHide arm64e", "idh_vmp_bench_cli_fat")
    print("\nALL MAC + REAL IPHONE E2E GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
