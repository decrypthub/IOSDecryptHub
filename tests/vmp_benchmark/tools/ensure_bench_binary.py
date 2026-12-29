#!/usr/bin/env python3
"""Self-contained in-repo ARM64 VMP benchmark binary builder for `IOSDecryptHub`.

Builds `tests/vmp_benchmark/build/libidhvmp_bench.dylib` (on macOS via Xcode clang)
or `tests/vmp_benchmark/build/libidhvmp_bench.so` (on Windows/Linux via ARM64 cross-clang)
purely from `IOSDecryptHub/tests/vmp_benchmark/src/*.c` with zero cross-repo dependencies.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parents[1]
BUILD_DIR = BENCH_DIR / "build"
GEN_HEADER = BENCH_DIR / "src" / "generated_vmp_assets.h"
VMP_CC = BENCH_DIR / "tools" / "vmp_cc.py"
CORE_SRCS = [
    "src/vmp_crypto_priv.c",
    "src/vmp_l1_obf.c",
    "src/vmp_l2_x30_wb.c",
    "src/vmp_l3_vm.c",
    "src/vmp_l4_chain.c",
]


def _find_arm64_cross_cc() -> tuple[list[str], str] | None:
    if sys.platform == "darwin":
        xcrun = shutil.which("xcrun")
        if xcrun:
            return [xcrun, "--sdk", "macosx", "clang", "-arch", "arm64", "-dynamiclib"], "libidhvmp_bench.dylib"
        clang = shutil.which("clang")
        if clang:
            return [clang, "-arch", "arm64", "-dynamiclib"], "libidhvmp_bench.dylib"

    sdk_candidates: list[Path] = []
    for env_key in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        if os.environ.get(env_key):
            sdk_candidates.append(Path(os.environ[env_key]))
    if os.environ.get("LOCALAPPDATA"):
        sdk_candidates.append(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk")
    sdk_candidates.append(Path.home() / "Library" / "Android" / "sdk")
    sdk_candidates.append(Path.home() / "Android" / "Sdk")

    suffixes = ("aarch64-linux-android29-clang.cmd", "aarch64-linux-android29-clang")
    for sdk in sdk_candidates:
        ndk_root = sdk / "ndk"
        if not ndk_root.is_dir():
            continue
        for ndk_ver in sorted(ndk_root.iterdir(), reverse=True):
            prebuilt = ndk_ver / "toolchains" / "llvm" / "prebuilt"
            if not prebuilt.is_dir():
                continue
            for host_dir in prebuilt.iterdir():
                for name in suffixes:
                    cc = host_dir / "bin" / name
                    if cc.is_file():
                        return [str(cc), "-shared", "-fPIC"], "libidhvmp_bench.so"

    gnu_cc = shutil.which("aarch64-linux-gnu-gcc")
    if gnu_cc:
        return [gnu_cc, "-shared", "-fPIC"], "libidhvmp_bench.so"
    return None


def ensure_bench_binary() -> Path | None:
    for existing in (BUILD_DIR / "libidhvmp_bench.dylib", BUILD_DIR / "libidhvmp_bench.so"):
        if existing.is_file():
            return existing

    found = _find_arm64_cross_cc()
    if found is None:
        return None
    cc_cmd, out_name = found
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    if not GEN_HEADER.is_file():
        gen = subprocess.run([sys.executable, str(VMP_CC), "--gen-header", str(GEN_HEADER)], cwd=str(BENCH_DIR), capture_output=True, text=True)
        if gen.returncode != 0 or not GEN_HEADER.is_file():
            return None
    out_path = BUILD_DIR / out_name
    cmd = [*cc_cmd, "-O2", "-fno-omit-frame-pointer", "-Isrc", *CORE_SRCS, "-o", str(out_path)]
    proc = subprocess.run(cmd, cwd=str(BENCH_DIR), capture_output=True, text=True)
    if proc.returncode != 0 or not out_path.is_file():
        return None
    return out_path


if __name__ == "__main__":
    built = ensure_bench_binary()
    if built is None:
        print("SKIP: no local ARM64 clang/Xcode toolchain available", file=sys.stderr)
        raise SystemExit(1)
    print(built)
