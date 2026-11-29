"""Real export handler + real DHLogStore selection + non-root macOS file I/O.

Discovery is scoped to disposable owned directories, never the user's actual
Documents. Exact production functions are extracted unchanged and fingerprinted.
No phone, listener, fake export implementation, or fabricated persistence result.
"""
from pathlib import Path
from capability_source import read_capability_source, capability_source_paths
import argparse
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--artifacts", type=Path)
args = parser.parse_args()
if sys.platform != "darwin":
    print("SKIP: objc export fixture requires macOS Foundation")
    raise SystemExit(0)
if os.geteuid() == 0:
    print("FAIL: permission cases require a non-root process")
    raise SystemExit(2)
root = Path(__file__).resolve().parent.parent
artifacts = (args.artifacts or Path(tempfile.mkdtemp(prefix="idh-owned-export-"))).resolve()
artifacts.mkdir(parents=True, exist_ok=True)


def function(source, marker):
    start = source.index(marker)
    brace = source.index("{", start)
    depth, quoted, escaped = 0, False, False
    for index in range(brace, len(source)):
        char = source[index]
        if quoted:
            if escaped: escaped = False
            elif char == "\\": escaped = True
            elif char == '"': quoted = False
            continue
        if char == '"': quoted = True
        elif char == "{": depth += 1
        elif char == "}":
            depth -= 1
            if not depth: return source[start:index + 1]
    raise AssertionError(marker)


source = read_capability_source(root)
start = source.index("// objc_export_data ")
end = source.index("// objc_call ", start)
functions = [function(source, "static NSDictionary *tool_ok("), function(source, "static NSDictionary *tool_err("),
             function((root / "src/core/dh_event.m").read_text(encoding="utf-8"), "NSString *DHProcessGeneration(")]
fragments = "\n\n".join(functions + [source[start:end]]) + "\n"
(artifacts / "objc_export_production.inc.m").write_text(fragments, encoding="utf-8")
hashes = {str(path.relative_to(root)):hashlib.sha256(path.read_bytes()).hexdigest() for path in
          [*capability_source_paths(root), root / "src/core/log_store.m", root / "src/core/dh_event.m", root / "src/core/dh_files.m",
           root / "tests/objc_export_path_fixture.m", root / "tests/objc_export_path_test.py"]}
(artifacts / "SOURCE_SHA256.json").write_text(json.dumps(hashes, indent=2), encoding="utf-8")
binary = artifacts / "objc_export_path_fixture"
command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Wno-incompatible-pointer-types",
           "-DDH_DEVICE_SESSIONS=0", "-Isrc/core", "-Isrc/server", "-I" + str(artifacts),
           "-framework", "Foundation", "tests/objc_export_path_fixture.m", "src/core/dh_health.c", "-o", str(binary)]
compiled = subprocess.run(command, cwd=root, text=True, capture_output=True)
(artifacts / "compile.json").write_text(json.dumps({"command":command, "exit":compiled.returncode,
    "stdout":compiled.stdout, "stderr":compiled.stderr}, indent=2), encoding="utf-8")
print(json.dumps({"compileExit":compiled.returncode, "euid":os.geteuid()}), flush=True)
if compiled.returncode:
    print(compiled.stderr)
    raise SystemExit(compiled.returncode)

checks, runs, exports, generations = [], [], [], []
marker = b"IDH_V23_OWNED_DATA_20261128\n"


def check(name, condition):
    checks.append({"name":name, "pass":bool(condition)})
    print(("PASS: " if condition else "FAIL: ") + name, flush=True)


def seed(directory):
    (directory / "decrypt_helper.log").write_bytes(b"preserved owned history\n")
    (directory / "decrypt_helper.journal").write_text(json.dumps({"s":77,"c":1,"t":"history","m":1,"a":"owned-old","o":"fixture"}) + "\n", encoding="utf-8")
    (directory / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({}))


for case in ("preferred", "fallback", "fallback-history", "environment-outside", "discovery-missing", "selected-missing", "selected-file", "selected-readonly",
             "exports-blocked", "symlink-directory", "generation-blocked", "generation-symlink", "collision", "symlink-file", "multiple"):
    directory = artifacts / case
    docs, support = directory / "Documents", directory / "Library/Application Support"
    docs.mkdir(parents=True); support.mkdir(parents=True)
    if case.startswith("fallback"):
        docs.chmod(0o555)
        if case == "fallback-history":
            selected = support / "IDH/com.fixture.owned-export"
            selected.mkdir(parents=True); seed(selected)
    else:
        seed(docs)
    command = [str(binary), case, "" if case == "discovery-missing" else str(docs),
               "" if case == "discovery-missing" else str(support)]
    env = os.environ.copy(); env.pop("DH_LOG_DIR", None)
    if case == "environment-outside":
        outside = directory / "explicit-external-root"
        outside.mkdir(); seed(outside); env["DH_LOG_DIR"] = str(outside)
    completed = subprocess.run(command, env=env, text=True, capture_output=True, timeout=45)
    record = {"case":case, "command":command, "exit":completed.returncode,
              "stdout":completed.stdout, "stderr":completed.stderr}
    runs.append(record)
    (artifacts / (case + ".json")).write_text(json.dumps(record, indent=2), encoding="utf-8")
    check(case + ": real child completed", completed.returncode == 0)
    if completed.returncode: continue
    result = json.loads(completed.stdout)
    generations.append(result["generation"])
    persistence = result["pipeline"]["persistence"]
    selected = Path(persistence["directory"])
    expected_directory = selected / "exports" / result["generation"]
    check(case + ": actual generation is UUID", re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", result["generation"]) is not None)
    check(case + ": original input and persisted record bytes unchanged", result["inputUnchanged"] and result["inputHex"] == marker.hex()
          and result["before"] == result["after"])
    # rss is a live process metric and legitimately changes during Foundation I/O.
    check(case + ": no export changed logger state", {k:v for k,v in result["pipeline"].items() if k != "rss"}
          == {k:v for k,v in result["pipelineAfter"].items() if k != "rss"})
    calls = result["calls"]
    successful = case in {"preferred", "fallback", "fallback-history", "environment-outside", "multiple"}
    check(case + ": production handler result", calls[0]["result"].get("ok") is successful)
    if case.startswith("fallback"):
        check(case + ": production logger selected persistent fallback", persistence["fallbackUsed"] and persistence["source"] == "application-support"
              and selected == support / "IDH/com.fixture.owned-export" and not list(docs.iterdir()))
    if case == "selected-missing":
        check(case + ": export did not recreate vanished selected directory", not result["selectedStillExists"])
    if case == "collision":
        check(case + ": existing final bytes not overwritten", result["collisionHex"] == b"EXISTING-OWNED-FILE".hex())
    for call in calls:
        reply = call["result"]
        if not reply.get("ok"):
            check(case + ": explicit domain error", reply.get("error", {}).get("code") == "operation_failed" and bool(reply["error"].get("message")))
            continue
        data = reply["data"]; path = Path(data["path"])
        if path.is_file(): exports.append({"case":case, "path":str(path), "bytes":path.stat().st_size,
            "sha256":hashlib.sha256(path.read_bytes()).hexdigest()})
        ivar = call["request"]["ivar"]
        expected = b"owned UTF-8: \xe6\xb5\x8b\xe8\xaf\x95\n" if ivar == "_v23Text" else bytes(range(96)) if ivar == "_largeData" else b"" if ivar == "_emptyData" else marker
        check(case + ": complete exact export in selected generation only", path.parent == expected_directory and path.is_file()
              and path.read_bytes() == expected and data["bytes"] == len(expected) and data["head_hex"] == expected[:64].hex())
        if case == "environment-outside":
            check(case + ": external storage does not fabricate a relative path", "relativePath" not in data
                  and "absolute path only" in data.get("note", ""))
        else:
            resource = call.get("fileResource", {})
            check(case + ": actual file-resource resolver returns the exact exported bytes", bool(data.get("relativePath"))
                  and bool(resource.get("resolved")) and Path(resource["resolved"]).samefile(path) and resource.get("hex") == expected.hex()
                  and resource.get("bytes") == len(expected) and not resource.get("error"))
    check(case + ": no abandoned staging files", all(not name.startswith(".idh-export-") for name in result["exportFiles"]))
    if case == "multiple":
        check("multiple: second same name rejected", not calls[1]["result"].get("ok"))
        for call in calls:
            name = call["request"].get("name")
            if name in {"..", "/", "nul\x00"}:
                check("multiple: invalid filename rejected", not call["result"].get("ok"))
            elif call["result"].get("ok"):
                expected_name = "v23Data.bin" if name is None else name.split("/")[-1]
                if "." not in expected_name: expected_name += ".bin"
                check("multiple: filename basename/extension retained", Path(call["result"]["data"]["path"]).name == expected_name)
        race = [call for call in calls if call["request"].get("name") == "race.bin"]
        check("multiple: concurrent export has exactly one complete winner", len(race) == 8 and sum(call["result"].get("ok", False) for call in race) == 1)

check("independent processes have distinct actual generations", len(set(generations)) == len(generations))
summary = {"passed":sum(item["pass"] for item in checks), "failed":sum(not item["pass"] for item in checks),
           "checks":checks, "runs":runs, "sourceSHA256":hashes, "euid":os.geteuid(), "exports":exports,
           "boundary":"Real Mac production handler/selection/I/O; not iOS sandbox or physical acceptance"}
(artifacts / "RESULT.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps({key:summary[key] for key in ("passed", "failed", "euid")}))
raise SystemExit(1 if summary["failed"] else 0)
