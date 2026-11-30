"""Compile the production numeric range expressions against the active iOS SDK.

This is a code-generation regression, not an arm64e runtime simulator. Runtime
coverage is tests/unwind_proc_info_abi_test.m in a standalone owned process.
"""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1] / "src/core/dh_unwind.m")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.read_text()
    args.output.mkdir(parents=True, exist_ok=True)
    bounds = re.search(r"\*start=(.*?);\*end=(.*?);return", source)
    walk = re.search(r"out->procedureStart=(.*?);out->procedureEnd=(.*?);", source)
    if not bounds or not walk or bounds.groups() != walk.groups():
        raise SystemExit("FAIL: both production range consumers must use the same expressions")
    helper = re.search(r"static uint64_t procedure_address\([^)]*\) \{.*?\n\}", source, re.S)
    probe = "#include <libunwind.h>\n#include <ptrauth.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n"
    if helper:
        probe += helper.group() + "\n"
    for field, expression in zip(("start", "end"), bounds.groups()):
        expression = expression.replace("&info", "input").replace("info.", "input->")
        probe += f"__attribute__((noinline)) uint64_t probe_{field}(unw_proc_info_t *input) {{return {expression};}}\n"
    path = args.output / "numeric-procedure-probe.c"
    path.write_text(probe)
    asm = args.output / "numeric-procedure-probe-arm64e.s"
    command = ["xcrun", "--sdk", "iphoneos", "clang", "-arch", "arm64e", "-miphoneos-version-min=15.0", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-S", str(path), "-o", str(asm)]
    print("COMMAND", " ".join(command), flush=True)
    subprocess.run(command, check=True)
    text = asm.read_text()
    auth = re.findall(r"^\s*(autia\w*|brk)\b.*$", text, re.M)
    strip_count = len(re.findall(r"^\s*xpaci\s", text, re.M))
    print(f"SOURCE_SHA256 {hashlib.sha256(args.source.read_bytes()).hexdigest()}")
    print(f"ARM64E_NUMERIC_FIELDS auth_or_trap={len(auth)} instruction_strip={strip_count}")
    if auth or strip_count != 2:
        print("FAIL: numeric-only range reads authenticate an old unsigned field or omit IA stripping")
        return 1
    print("PASS: both numeric metadata consumers compile to raw loads + IA strip, without field authentication/traps")
    return 0


if __name__ == "__main__":
    sys.exit(main())
