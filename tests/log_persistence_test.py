"""Execute the real log store on macOS; no simulated permission or I/O success."""
from pathlib import Path
import argparse
import json
import os
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--artifacts", type=Path)
args = parser.parse_args()
if sys.platform != "darwin":
    print("SKIP: log persistence fixture needs macOS Foundation")
    raise SystemExit(0)
if os.geteuid() == 0:
    print("FAIL: run as a non-root user; root permission probes are not valid")
    raise SystemExit(2)

root = Path(__file__).resolve().parent.parent
artifacts = (args.artifacts or Path(tempfile.mkdtemp(prefix="idh-log-persistence-"))).resolve()
artifacts.mkdir(parents=True, exist_ok=True)
binary = artifacts / "log_persistence_fixture"
compile_command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra",
                   "-Wno-incompatible-pointer-types", "-DDH_DEVICE_SESSIONS=0",
                   "-Isrc/core", "-Isrc/server", "-framework", "Foundation",
                   "tests/log_persistence_fixture.m", "src/core/dh_health.c", "-o", str(binary)]
compiled = subprocess.run(compile_command, cwd=root, text=True, capture_output=True)
(artifacts / "compile.json").write_text(json.dumps({"command": compile_command, "status": compiled.returncode,
                                                   "stdout": compiled.stdout, "stderr": compiled.stderr}, indent=2))
print(json.dumps({"compile": compile_command, "status": compiled.returncode, "euid": os.geteuid(), "artifacts": str(artifacts)}))
if compiled.returncode:
    print(compiled.stderr)
    raise SystemExit(compiled.returncode)

checks = []
runs = []


def check(name, condition):
    checks.append({"name": name, "pass": bool(condition)})
    print(("PASS: " if condition else "FAIL: ") + name)


def setup(name, denied=False):
    case = artifacts / name
    docs = case / "Documents"
    support = case / "Application Support"
    docs.mkdir(parents=True)
    support.mkdir()
    if denied:
        docs.chmod(0o555)
    return docs, support


def run(name, docs, support, operation="append", bundle="com.fixture.alpha", explicit=False):
    env = os.environ.copy()
    env.pop("DH_LOG_DIR", None)
    if explicit:
        env["DH_LOG_DIR"] = str(docs)
    command = [str(binary), operation, str(docs), str(support), bundle]
    completed = subprocess.run(command, env=env, text=True, capture_output=True)
    record = {"name": name, "command": command, "DH_LOG_DIR": env.get("DH_LOG_DIR"),
              "status": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr}
    runs.append(record)
    (artifacts / f"{name}.json").write_text(json.dumps(record, indent=2))
    print(json.dumps({"run": name, "command": command, "status": completed.returncode}))
    if completed.returncode:
        check(name + ": process completed", False)
        return {}
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError:
        check(name + ": parseable result", False)
        return {}


def persistence(result):
    return result.get("pipeline", {}).get("persistence", {})


def surface(result, name):
    return persistence(result).get("surfaces", {}).get(name, {})


def seed(docs):
    (docs / "decrypt_helper.log").write_text("preserved-history\n")
    event = {"s": 77, "c": 1, "t": "history", "m": 1, "a": "old", "o": "fixture"}
    (docs / "decrypt_helper.journal").write_text(json.dumps(event) + "\n")


docs, support = setup("existing")
seed(docs)
old_log = (docs / "decrypt_helper.log").read_bytes()
old_journal = (docs / "decrypt_helper.journal").read_bytes()
r = run("existing", docs, support)
check("writable Documents keeps historical path and bytes", r.get("logPath") == str(docs / "decrypt_helper.log")
      and (docs / "decrypt_helper.log").read_bytes().startswith(old_log)
      and (docs / "decrypt_helper.journal").read_bytes().startswith(old_journal))
check("journal reload preserves seq before append", r.get("before") == 1
      and [entry["seq"] for entry in r.get("entries", [])] == [77, 78] and not r.get("stickyFailed", True))

docs, support = setup("fallback", denied=True)
r = run("fallback", docs, support)
selected = support / "IDH" / "com.fixture.alpha"
check("denied empty Documents selects verified persistent Application Support", r.get("logPath") == str(selected / "decrypt_helper.log")
      and r.get("logBytes", 0) > 0 and r.get("pipeline", {}).get("journalBytes", 0) > 0 and r.get("marksExists"))
check("successful fallback diagnoses preference without false sticky failure", persistence(r).get("fallbackUsed")
      and persistence(r).get("preferredFailures") and not persistence(r).get("currentFailed", True) and not r.get("stickyFailed", True))
r2 = run("bundle-beta", docs, support, bundle="com.fixture.beta")
check("containerless bundles have separate persistent directories", r2.get("logPath") == str(support / "IDH/com.fixture.beta/decrypt_helper.log")
      and r2.get("logPath") != r.get("logPath") and r2.get("before") == 0)
unsafe = run("bundle-unsafe", docs, support, bundle="../slash/tenant")
unsafe_path = Path(unsafe.get("logPath", "/invalid")).parent
check("unsafe bundle stays in one stable path component", unsafe_path.parent == support / "IDH" and unsafe_path.name not in {".", ".."})
unsafe_read = run("bundle-unsafe-reload", docs, support, operation="read", bundle="../slash/tenant")
check("escaped bundle path is stable across restart", unsafe_read.get("logPath") == unsafe.get("logPath") and unsafe_read.get("before") == 1)
docs.chmod(0o755)
r = run("fallback-history-kept", docs, support, operation="read")
check("existing fallback history is retained if empty Documents later becomes writable", r.get("logPath") == str(selected / "decrypt_helper.log")
      and r.get("before") == 1 and persistence(r).get("selectionReason") == "existing-fallback-history")

docs, support = setup("explicit-denied", denied=True)
r = run("explicit-denied", docs, support, explicit=True)
check("explicit DH_LOG_DIR is fail-loud with no fallback", r.get("logPath") == str(docs / "decrypt_helper.log")
      and r.get("stickyFailed") and not persistence(r).get("fallbackUsed")
      and all(surface(r, name).get("currentFailed") for name in ("log", "journal", "clearMarks")))
check("permission error has exact POSIX identity and stage", surface(r, "log").get("lastFailure", {}).get("posixCode") == 13
      and surface(r, "log").get("lastFailure", {}).get("stage") == "file.open")

docs, support = setup("readonly-history")
seed(docs)
before_log = (docs / "decrypt_helper.log").read_bytes()
before_journal = (docs / "decrypt_helper.journal").read_bytes()
(docs / "decrypt_helper.log").chmod(0o444)
(docs / "decrypt_helper.journal").chmod(0o444)
docs.chmod(0o555)
r = run("readonly-history", docs, support)
check("readable but unwritable historical Documents is never replaced by empty fallback", r.get("logPath") == str(docs / "decrypt_helper.log")
      and r.get("before") == 1 and r.get("stickyFailed") and persistence(r).get("historyPresent")
      and (docs / "decrypt_helper.log").read_bytes() == before_log and (docs / "decrypt_helper.journal").read_bytes() == before_journal)
docs, support = setup("readonly-rotated-history")
seed(docs)
(docs / "decrypt_helper.journal").rename(docs / "decrypt_helper.journal.1")
(docs / "decrypt_helper.log").unlink()
docs.chmod(0o555)
r = run("readonly-rotated-history", docs, support, operation="read")
check("rotated history alone also blocks empty-directory fallback", r.get("logPath") == str(docs / "decrypt_helper.log")
      and r.get("before") == 1 and persistence(r).get("historyPresent") and r.get("stickyFailed"))

for name, filename, operation in [("log", "decrypt_helper.log", "append"),
                                  ("journal", "decrypt_helper.journal", "append"),
                                  ("clearMarks", ".dh_clear_marks.plist", "clear")]:
    docs, support = setup("blocked-" + name)
    (docs / filename).mkdir()
    r = run("blocked-" + name, docs, support, operation=operation, explicit=True)
    check(name + " failure is reported independently", r.get("stickyFailed") and surface(r, name).get("currentFailed")
          and all(not surface(r, other).get("currentFailed", True) for other in ("log", "journal", "clearMarks") if other != name))
    check(name + " failure carries exact phase and error", surface(r, name).get("lastFailure", {}).get("stage") in {"file.open", "file.type", "marks.write"}
          and surface(r, name).get("lastFailure", {}).get("code") is not None)

docs, support = setup("all-fail", denied=True)
support.rmdir()
support.write_text("blocks persistent fallback parent")
r = run("all-fail", docs, support)
check("all persistent candidates failing never selects temporary storage", r.get("stickyFailed") and persistence(r).get("currentFailed")
      and len(persistence(r).get("preferredFailures", {})) == 3 and len(persistence(r).get("fallbackFailures", {})) == 3
      and r.get("logPath") == str(docs / "decrypt_helper.log"))
check("failure buffers remain bounded and drain after attempted flush", persistence(r).get("bufferedLogBytes") == 0
      and persistence(r).get("bufferedJournalBytes") == 0 and len(r.get("entries", [])) == 1
      and all(surface(r, name).get("failedBatches") == 1 and surface(r, name).get("discardedBufferBytes", 0) > 0
              for name in ("log", "journal")))

for name in ("log", "journal"):
    docs, support = setup("write-" + name)
    r = run("write-" + name, docs, support, operation="fault-" + name, explicit=True)
    check(name + " write failure captures EBADF rather than stale errno", r.get("stickyFailed")
          and surface(r, name).get("lastFailure", {}).get("posixCode") == 9
          and surface(r, name).get("lastFailure", {}).get("stage") == "file.write")

docs, support = setup("recover")
r = run("recover", docs, support, operation="recover-log", explicit=True)
check("successful retry does not clear historical sticky failure", r.get("stickyFailed")
      and not surface(r, "log").get("currentFailed", True) and surface(r, "log").get("everFailed")
      and surface(r, "log").get("lastFailure", {}).get("posixCode") == 9)

docs, support = setup("marks-reload")
r = run("marks-clear", docs, support, operation="clear", explicit=True)
marks_path = docs / ".dh_clear_marks.plist"
import plistlib
try:
    marks = plistlib.loads(marks_path.read_bytes())
except (FileNotFoundError, plistlib.InvalidFileException):
    marks = {}
check("clear marks are a real valid persisted plist", isinstance(marks.get("0"), int) and marks["0"] > 0 and not r.get("stickyFailed", True))
r = run("marks-reload", docs, support, operation="read", explicit=True)
check("restart honors clear marks without resurrecting cleared events", r.get("before") == 1
      and [entry["algorithm"] for entry in r.get("entries", [])] == ["surviving"])
r = run("marks-next-seq", docs, support, explicit=True)
check("restart appends after retained journal sequence", [entry["seq"] for entry in r.get("entries", [])] == [2, 3])

docs, support = setup("limits")
r = run("limits", docs, support, operation="limits", explicit=True)
check("maxEntries and text rotation retain their original limits", len(r.get("entries", [])) == 3
      and [entry["seq"] for entry in r.get("entries", [])] == [7, 8, 9]
      and (docs / "decrypt_helper.log.3").is_file() and not (docs / "decrypt_helper.log.4").exists()
      and 0 < r.get("logBytes", 0) < 24 * 1024 and not r.get("stickyFailed", True))
docs, support = setup("journal-rotation")
r = run("journal-rotation", docs, support, operation="journal-rotation", explicit=True)
check("journal rotation retains two backups at the real 8MiB limit", (docs / "decrypt_helper.journal.2").is_file()
      and not (docs / "decrypt_helper.journal.3").exists() and len(r.get("entries", [])) == 3
      and all(path.stat().st_size <= 8 * 1024 * 1024 + 300 * 1024 for path in docs.glob("decrypt_helper.journal*"))
      and not r.get("stickyFailed", True))
r = run("journal-rotation-reload", docs, support, operation="read", explicit=True)
check("rotated journal reload keeps seq upper bound", r.get("entries") and r["entries"][-1]["seq"] == 105)

summary = {"checks": checks, "passed": sum(item["pass"] for item in checks),
           "failed": sum(not item["pass"] for item in checks), "runs": runs, "euid": os.geteuid()}
(artifacts / "RESULT.json").write_text(json.dumps(summary, indent=2))
print(json.dumps({key: summary[key] for key in ("passed", "failed", "euid")}))
raise SystemExit(1 if summary["failed"] else 0)
