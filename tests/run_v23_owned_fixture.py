#!/usr/bin/env python3
"""Compile/run the owned V23 fixture on an explicitly selected existing Mac.

No phone, forwarding, scope, product file, installed application or PC listener
is changed. Every subprocess keeps raw stdout/stderr and its real exit status.
Each invocation gets a new local attempt and a fresh remote mktemp directory.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import shlex
import subprocess
import sys
import tarfile
import time


ROOT = Path(__file__).resolve().parents[1]
OVERLAY = ("tests/v23_owned_fixture.m", "tests/v23_capture_runtime_test.m", "tests/v23_owned_probe_test.m")
PRODUCTION = ("src/hooks/behavior/hook_file.m", "src/hooks/behavior/hook_network.m",
              "src/core/dh_capture.c", "src/core/dh_capture_bindings.c", "sim_uitest/main.m")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-host", required=True, help="Existing authorized build Mac, user@host")
    parser.add_argument("--ssh-key", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--probe-inputs-only", action="store_true", help="Test only new owned-input lifetime and iOS linkage; do not rerun V23 capture gates")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    index = 1
    while True:
        label = "owned-probe-compile" if args.probe_inputs_only else "compile-attempt"
        attempt = output / f"{label}-{index:02d}"
        try:
            attempt.mkdir()
            break
        except FileExistsError:
            index += 1
    commands: list[dict] = []
    required: dict[str, int] = {}
    before = {name: sha(ROOT / name) for name in PRODUCTION + OVERLAY}

    def run(label: str, command: list[str], *, timeout: int = 180, data: bytes | None = None) -> subprocess.CompletedProcess:
        started = time.time()
        try:
            result = subprocess.run(command, input=data, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=timeout, cwd=ROOT)
        except subprocess.TimeoutExpired as exc:
            result = subprocess.CompletedProcess(command, 124, exc.stdout or b"", (exc.stderr or b"") + b"\nrunner: timeout\n")
        except OSError as exc:
            result = subprocess.CompletedProcess(command, 127, b"", f"runner: {type(exc).__name__}: {exc}\n".encode())
        stdout = attempt / f"{label}.stdout.txt"
        stderr = attempt / f"{label}.stderr.txt"
        stdout.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        row = {"label": label, "command": command, "cwd": str(ROOT),
               "exit": result.returncode, "seconds": round(time.time() - started, 3),
               "stdout": str(stdout), "stdoutSha256": sha(stdout),
               "stderr": str(stderr), "stderrSha256": sha(stderr)}
        commands.append(row)
        (attempt / "COMMANDS.json").write_text(json.dumps(commands, indent=2), encoding="utf-8")
        print(json.dumps({"label": label, "exit": result.returncode,
                          "stdout": str(stdout), "stderr": str(stderr)}, ensure_ascii=True), flush=True)
        return result

    ssh = ["ssh", "-i", str(args.ssh_key.resolve()), "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=10", args.ssh_host]
    scp = ["scp", "-i", str(args.ssh_key.resolve()), "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=10"]
    status = run("status-before", ["git", "status", "--porcelain"])
    head = run("head", ["git", "rev-parse", "HEAD"])
    archive = run("archive", ["git", "-c", "core.autocrlf=false", "archive", "--format=tar", "HEAD"])
    required.update(status_before=status.returncode, head=head.returncode, archive=archive.returncode)
    if any(required.values()):
        return 1
    # A source archive is only a transport artifact. It does not modify the checkout.
    source_tar = attempt / "source-with-fixture.tar"
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as original, tarfile.open(source_tar, "w") as combined:
        for member in original.getmembers():
            if member.name in OVERLAY:
                continue
            combined.addfile(member, original.extractfile(member) if member.isfile() else None)
        for name in OVERLAY:
            info = tarfile.TarInfo(name)
            payload = (ROOT / name).read_bytes()
            info.size = len(payload)
            info.mode = 0o644
            combined.addfile(info, io.BytesIO(payload))
    setup = run("mac-toolchain", ssh + ["set -eu; work=$(mktemp -d /tmp/idh-v23-owned.XXXXXXXX); printf 'V23_REMOTE=%s\\n' \"$work\"; sw_vers; uname -m; xcrun --sdk macosx --find clang; xcrun --sdk iphoneos --show-sdk-path; command -v ldid || true"])
    required["mac_toolchain"] = setup.returncode
    remote = next((line.split("=", 1)[1] for line in setup.stdout.decode("utf-8", "replace").splitlines() if line.startswith("V23_REMOTE=")), "")
    if setup.returncode or not remote.startswith("/tmp/idh-v23-owned.") or len(PurePosixPath(remote).parts) != 3:
        return 1
    (attempt / "REMOTE.txt").write_text(remote + "\n", encoding="utf-8")
    upload = run("upload-source", scp + [str(source_tar), f"{args.ssh_host}:{remote}/source.tar"])
    required["upload_source"] = upload.returncode
    if upload.returncode:
        return 1
    prefix = f"set -eu; cd {shlex.quote(remote)}; "
    unpack = run("unpack", ssh + [prefix + "mkdir source; tar -xf source.tar -C source; mkdir source/build"])
    required["unpack"] = unpack.returncode
    if unpack.returncode:
        return 1
    root = f"set -eu; cd {shlex.quote(remote + '/source')}; "
    if args.probe_inputs_only:
        host_compile = run("owned-probe-host-compile", ssh + [root +
            "xcrun --sdk macosx clang -fobjc-arc -fblocks -framework Foundation tests/v23_owned_fixture.m tests/v23_owned_probe_test.m -o build/v23_owned_probe_test"])
        required["owned_probe_host_compile"] = host_compile.returncode
        if host_compile.returncode == 0:
            host_run = run("owned-probe-host-runtime", ssh + [root + "./build/v23_owned_probe_test"], timeout=20)
            required["owned_probe_host_runtime"] = host_run.returncode
    else:
        host_compile = run("host-compile", ssh + [root +
            "xcrun --sdk macosx clang -std=gnu11 -fobjc-arc -fblocks -Wno-incomplete-implementation -Wno-deprecated-declarations -Isrc/core -Isrc/hooks/behavior -framework Foundation -framework Security src/core/dh_capture.c src/core/dh_capture_bindings.c tests/v23_capture_runtime_test.m -o build/v23_capture_runtime_test"])
        required["host_compile"] = host_compile.returncode
        if host_compile.returncode == 0:
            host_run = run("host-runtime", ssh + [root + f"./build/v23_capture_runtime_test {shlex.quote(remote + '/source/build/runtime-results')}"], timeout=45)
            required["host_runtime"] = host_run.returncode
    for arch in ("arm64", "arm64e"):
        command = (root + "sdk=$(xcrun --sdk iphoneos --show-sdk-path); " +
                   f"xcrun --sdk iphoneos clang -arch {arch} -isysroot \"$sdk\" -miphoneos-version-min=15.0 -fobjc-arc -fblocks -ObjC -O1 " +
                   "-framework UIKit -framework Foundation -framework Security -framework AdSupport -framework WebKit " +
                   f"sim_uitest/main.m tests/v23_owned_fixture.m -o build/CryptoTestHost-{arch}; " +
                   f"xcrun lipo -archs build/CryptoTestHost-{arch}")
        result = run(f"ios-link-{arch}", ssh + [command])
        required[f"ios_link_{arch}"] = result.returncode
    package = run("package-build-evidence", ssh + [root + "tar -cf ../build-evidence.tar build"])
    required["package_build_evidence"] = package.returncode
    if package.returncode == 0:
        download = run("download-build-evidence", scp + [f"{args.ssh_host}:{remote}/build-evidence.tar", str(attempt / "build-evidence.tar")])
        required["download_build_evidence"] = download.returncode
        if download.returncode == 0:
            with tarfile.open(attempt / "build-evidence.tar", "r:") as built:
                built.extractall(attempt / "mac", filter="data")
    status_after = run("status-after", ["git", "status", "--porcelain"])
    required["status_after"] = status_after.returncode
    after = {name: sha(ROOT / name) for name in before}
    unchanged = before == after
    result = {"schema": 1, "attempt": str(attempt), "baseHead": head.stdout.decode().strip(),
              "required": required, "allRequiredCommandsExit0": all(code == 0 for code in required.values()) and ("host_runtime" in required or "owned_probe_host_runtime" in required),
              "sourceHashesBefore": before, "sourceHashesAfter": after, "checkoutUnchangedDuringRunner": unchanged,
              "scope": "new owned-object/data ARC-lifetime check and iOS linkage; V23 capture gates NOT rerun" if args.probe_inputs_only else "real typed production wrappers + real POSIX + NSURLSession/NSURLProtocol; fishhook install/log sink/spoof are fixture boundaries",
              "physicalV23": "NOT_EXECUTED", "phonesChanged": False, "pcPreviewStarted": False,
              "artifacts": [{"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path)} for path in sorted((attempt / "mac").rglob("*")) if path.is_file()]}
    (attempt / "RESULT.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"result": str(attempt / "RESULT.json"), "pass": result["allRequiredCommandsExit0"] and unchanged}), flush=True)
    return 0 if result["allRequiredCommandsExit0"] and unchanged else 1


if __name__ == "__main__":
    raise SystemExit(main())
