"""Independent clear_events technical review: exact production functions and I/O.

No product source, real records, Keychain, device, or listener is touched. The
existing fixture isolates only discovery/capture/unwind, not store serialization,
clear, schema validation, filesystem, append, buffering, or restart recovery.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("--artifacts", type=Path, required=True)
args = p.parse_args()
root = Path(__file__).resolve().parent.parent
out = args.artifacts.resolve()
out.mkdir(parents=True, exist_ok=True)
if sys.platform != "darwin":
    print("NOT_RUN: real production Objective-C/Foundation requires the authorized Mac")
    raise SystemExit(77)
if os.geteuid() == 0:
    print("NOT_RUN: non-root real I/O is required")
    raise SystemExit(77)


def function(text, signature):
    start = text.index(signature)
    begin = text.index("{", start)
    depth = 0
    quote = escape = False
    for i in range(begin, len(text)):
        c = text[i]
        if quote:
            if escape:
                escape = False
            elif c == "\\":
                escape = True
            elif c == '"':
                quote = False
        elif c == '"':
            quote = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if not depth:
                return text[start:i+1]
    raise ValueError(signature)


core = (root / "src/core/dh_capability_dispatch.m").read_text()
scaffold = (root / "tests/log_persistence_fixture.m").read_text().split("static void appendEntry(")[0]
scaffold = scaffold.replace('#import "../src/core/log_store.m"', '#import "' + str(root / "src/core/log_store.m") + '"')
# Use the actual production category-name authority instead of fixture names.
stub = function(scaffold, "const char *dh_log_category_name(")
scaffold = scaffold.replace(stub, "")
cat = (root / "src/server/dh_log_json.m").read_text()
cat = cat[cat.index("static const char *kCategoryNames[]"):cat.index("void dh_net_split_detail(")]
fixture = scaffold + "\n" + cat
fixture += '\n#import "' + str(root / "src/core/dh_capability_dispatch.h") + '"\n'
fixture += '#import "' + str(root / "src/core/dh_capability_validation.h") + '"\n'
for symbol in ["static NSDictionary *tool_ok(", "static NSDictionary *tool_err(",
               "static NSInteger category_from_string(", "static NSDictionary *tool_clear_events(",
               "static NSArray *operation_definitions(void)"]:
    fixture += function(core, symbol) + "\n"
fixture += r'''
static NSMutableArray *calls;
static NSDictionary *dispatch_tool_guarded(NSString *name, NSDictionary *arguments) {
    return IDHCapabilityExecuteSafely(name, ^{
        if ([name isEqual:@"clear_events"]) return tool_clear_events(arguments);
        return IDHCapabilityError(@"fixture_unselected_operation", nil);
    });
}
@implementation DHCapabilityDispatcher
'''
fixture += function(core, "+ (NSArray<NSDictionary *> *)operations") + "\n"
fixture += function(core, "+ (NSDictionary *)execute:") + "\n@end\n"
fixture += r'''
static DHLogEntry *entry(NSString *label, DHCategory category, uint64_t stamp) {
    DHLogEntry *e=[DHLogEntry new]; e.category=category; e.algorithm=label;
    e.operation=@"owned-fixture"; e.timestamp=@"owned-fixture"; e.timestampMs=stamp;
    e.callStack=@""; e.input=[label dataUsingEncoding:NSUTF8StringEncoding]; return e;
}
static NSArray *entries(DHLogStore *s) {
    NSMutableArray *a=[NSMutableArray new];
    for (DHLogEntry *e in s.snapshot)
        [a addObject:@{@"seq":@(e.seq),@"category":@(e.category),@"label":e.algorithm,
                       @"timestampMs":@(e.timestampMs),@"restored":@(e.restoredFromJournal)}];
    return a;
}
static NSDictionary *hashFiles(NSString *dir) {
    NSMutableDictionary *r=[NSMutableDictionary new];
    for (NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:NULL]) {
        NSString *path=[dir stringByAppendingPathComponent:name];
        NSData *d=[NSData dataWithContentsOfFile:path];
        if (!d) continue;
        unsigned char hash[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(d.bytes,(CC_LONG)d.length,hash);
        NSMutableString *h=[NSMutableString new];
        for (int i=0;i<CC_SHA256_DIGEST_LENGTH;i++) [h appendFormat:@"%02x",hash[i]];
        r[name]=@{@"bytes":@(d.length),@"sha256":h};
    }
    return r;
}
static NSArray *journal(DHLogStore *s) {
    NSString *text=[NSString stringWithContentsOfFile:s.journalFilePath encoding:NSUTF8StringEncoding error:NULL];
    NSMutableArray *r=[NSMutableArray new];
    for (NSString *line in [text componentsSeparatedByString:@"\n"]) {
        if (!line.length) continue;
        id d=[NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        if (d) [r addObject:d];
    }
    return r;
}
static NSDictionary *invoke(id a) {
    NSDictionary *r=[DHCapabilityDispatcher execute:@"clear_events" arguments:a];
    [calls addObject:@{@"arguments":a?:NSNull.null,@"result":r}]; return r;
}
int main(int argc,const char *argv[]) { @autoreleasepool {
    if(argc!=4) return 64;
    NSString *mode=@(argv[1]),*dir=@(argv[2]);
    fixtureDocuments=dir; fixtureSupport=[dir stringByAppendingPathComponent:@"Support"];
    fixtureBundle=@"com.owned.independent.clear";
    Method method=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));
    method_setImplementation(method,(IMP)fixtureBundleIdentifier);
    DHLogStore *s=[DHLogStore shared]; [s flush]; calls=[NSMutableArray new];
    NSData *argumentData=[@(argv[3]) dataUsingEncoding:NSUTF8StringEncoding];
    id argument=[NSJSONSerialization JSONObjectWithData:argumentData options:NSJSONReadingFragmentsAllowed error:NULL];
    NSMutableDictionary *r=[@{@"mode":mode,@"initial":entries(s),@"initialCounter":@(s.totalCount)} mutableCopy];
    if([mode isEqual:@"matrix"] || [mode isEqual:@"invalid"]) {
        for (int c=0;c<9;c++) [s append:entry([NSString stringWithFormat:@"seed-%d",c],c,1)];
        [s flush]; r[@"before"]=entries(s); r[@"filesBefore"]=hashFiles(dir);
        invoke(argument); r[@"after"]=entries(s); r[@"filesAfter"]=hashFiles(dir);
        r[@"afterCounter"]=@(s.totalCount);
    } else if([mode isEqual:@"pending"]) {
        for (int c=4;c<=8;c++) if(c==4||c==5||c==8) [s append:entry([NSString stringWithFormat:@"pending-%d",c],c,1)];
        r[@"before"]=entries(s); r[@"pipelineBefore"]=s.pipelineStats;
        invoke(argument); r[@"after"]=entries(s); r[@"pipelineAfter"]=s.pipelineStats;
        [s append:entry(@"after-clear",DHCategoryFile,0)]; [s flush];
        r[@"afterAppend"]=entries(s); r[@"afterCounter"]=@(s.totalCount);
    } else if([mode isEqual:@"network"]) {
        DHLogEntry *request=entry(@"request",DHCategoryNetwork,1); [s append:request]; [s flush];
        r[@"before"]=entries(s); r[@"filesBefore"]=hashFiles(dir);
        invoke(argument); r[@"after"]=entries(s); r[@"filesAfter"]=hashFiles(dir);
        DHLogEntry *response=entry(@"response",DHCategoryNetwork,0);
        [s replaceNetworkEntry:request with:response]; [s flush];
        r[@"afterAppend"]=entries(s); r[@"afterCounter"]=@(s.totalCount);
    } else if([mode isEqual:@"sequence"]) {
        [s append:entry(@"retained",DHCategoryDigest,1)];
        [s append:entry(@"highest-seq-cleared",DHCategoryHMAC,1)]; [s flush];
        r[@"before"]=entries(s); invoke(@{@"category":@"hmac"}); r[@"after"]=entries(s);
    } else if([mode isEqual:@"same-ms"]) {
        [s append:entry(@"before-clear",DHCategoryHMAC,1)]; [s flush];
        invoke(@{@"category":@"hmac"}); r[@"after"]=entries(s);
        NSDictionary *marks=[NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:@".dh_clear_marks.plist"]];
        uint64_t mark=[marks[@"1"] unsignedLongLongValue]; r[@"clearMark"]=@(mark);
        [s append:entry(@"enqueued-after-clear-at-same-ms",DHCategoryHMAC,mark)]; [s flush];
        r[@"afterAppend"]=entries(s); r[@"afterCounter"]=@(s.totalCount);
    } else if([mode isEqual:@"append"]) {
        [s append:entry(@"after-restart",DHCategoryNetwork,0)]; [s flush];
        r[@"afterAppend"]=entries(s); r[@"afterCounter"]=@(s.totalCount);
    } else if(![mode isEqual:@"inspect"]) return 64;
    r[@"entries"]=entries(s); r[@"counter"]=@(s.totalCount); r[@"calls"]=calls;
    r[@"journal"]=journal(s); r[@"files"]=hashFiles(dir); r[@"pipeline"]=s.pipelineStats;
    NSError *error=nil; NSData *data=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:&error];
    if(!data){fprintf(stderr,"%s\n",error.description.UTF8String);return 66;}
    fwrite(data.bytes,1,data.length,stdout); fputc('\n',stdout); return 0;
}}
'''
source = out / "independent_fixture.m"
binary = out / "independent_fixture"
source.write_text(fixture)
records = []
checks = []


def command(label, cmd, env=None):
    done = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=90, env=env)
    row = {"label": label, "command": cmd, "exit": done.returncode,
           "stdout": done.stdout, "stderr": done.stderr}
    records.append(row)
    (out / "COMMANDS.json").write_text(json.dumps(records, ensure_ascii=False, indent=2))
    print(json.dumps({"command": label, "exit": done.returncode}), flush=True)
    return done


def check(name, value, classification="contract"):
    checks.append({"name": name, "pass": bool(value), "classification": classification})
    print(("PASS: " if value else "FAIL: ") + name, flush=True)


compile_cmd = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra",
               "-Wno-incompatible-pointer-types", "-Wno-deprecated-declarations",
               "-DDH_DEVICE_SESSIONS=0", "-I" + str(root / "src/core"),
               "-I" + str(root / "src/server"), "-framework", "Foundation",
               str(source), str(root / "src/core/dh_health.c"), "-o", str(binary)]
compiled = command("compile", compile_cmd)
if compiled.returncode:
    print(compiled.stderr)
    raise SystemExit(compiled.returncode)


def run(label, mode, arguments=None, state=None):
    directory = state or out / "state" / label
    directory.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, DH_LOG_DIR=str(directory))
    done = command(label, [str(binary), mode, str(directory), json.dumps(arguments if arguments is not None else {})], env)
    if done.returncode:
        check(label + " process exit", False)
        return {}, directory
    result = json.loads(done.stdout)
    (out / (label + ".json")).write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return result, directory


def history(files):
    return {k: v for k, v in files.items() if k.startswith("decrypt_helper.")}


for label, a in [("default", {}), ("all", {"category": "all"})]:
    r, d = run(label, "matrix", a)
    check(label + ": public success, all nine ordinary categories removed", r.get("calls", [{}])[0].get("result", {}).get("ok") and r.get("after") == [])
    check(label + ": log, journal and marks byte-identical", r.get("filesBefore") == r.get("filesAfter"))
    check(label + ": seq counter is not reset", r.get("afterCounter") == 9)
    restored, _ = run(label + "-restart", "inspect", state=d)
    check(label + ": restart still recovers all preserved history", len(restored.get("entries", [])) == 9)
    later, _ = run(label + "-append", "append", state=d)
    check(label + ": after restart next write uses seq 10", later.get("afterCounter") == 10)

categories = {"digest": 0, "hmac": 1, "sym": 2, "asym": 3, "file": 4,
              "sys": 5, "net": 6, "keychain": 7, "other": 8,
              "symmetric": 2, "asymmetric": 3, "system": 5, "network": 6, "kc": 7}
for name, category in categories.items():
    r, d = run("single-" + name, "matrix", {"category": name})
    after = r.get("after", [])
    check(name + ": exactly requested category is cleared", len(after) == 8 and all(e["category"] != category for e in after) and r.get("afterCounter") == 9)
    check(name + ": history bytes are untouched", history(r.get("filesBefore", {})) == history(r.get("filesAfter", {})))
    reload, _ = run("single-" + name + "-restart", "inspect", state=d)
    check(name + ": existing clear mark hides only that category after restart", len(reload.get("entries", [])) == 8 and all(e["category"] != category for e in reload.get("entries", [])), "observed-existing-semantics")

invalid = [42, True, [], "all", {"category": None}, {"category": 0}, {"category": False},
           {"category": []}, {"category": {}}, {"category": ""}, {"category": "ALL"},
           {"category": "other-misspelled"}, {"category": "-1"}, {"extra": True},
           {"category": "all", "extra": True}]
for index, a in enumerate(invalid):
    label = "invalid-" + str(index)
    r, _ = run(label, "invalid", a)
    result = r.get("calls", [{}])[0].get("result", {})
    check(label + ": rejected without memory or disk mutation", result.get("ok") is False and r.get("after") == r.get("before") and r.get("filesBefore") == r.get("filesAfter") and r.get("afterCounter") == 9)

for label, a in [("pending-default", {}), ("pending-all", {"category": "all"})]:
    r, d = run(label, "pending", a)
    before = r.get("pipelineBefore", {}).get("persistence", {})
    after = r.get("pipelineAfter", {}).get("persistence", {})
    check(label + ": exercised actual nonempty unflushed buffers", before.get("bufferedLogBytes", 0) > 0 and before.get("bufferedJournalBytes", 0) > 0)
    check(label + ": clear does not discard pending bytes", after.get("bufferedLogBytes") == before.get("bufferedLogBytes") and after.get("bufferedJournalBytes") == before.get("bufferedJournalBytes"))
    check(label + ": pending history plus later write all reach real journal", len(r.get("journal", [])) == 4 and r.get("afterCounter") == 4 and len(r.get("afterAppend", [])) == 1)
    r2, _ = run(label + "-restart", "inspect", state=d)
    check(label + ": fresh process restores all four", len(r2.get("entries", [])) == 4)

r, d = run("network-completion", "network", {"category": "all"})
check("late network completion: clear preserves existing disk", r.get("filesBefore") == r.get("filesAfter"))
check("late network completion: new response is visible with noncolliding seq", [e["seq"] for e in r.get("afterAppend", [])] == [2] and len(r.get("journal", [])) == 2)

r, d = run("sequence-boundary", "sequence")
r2, _ = run("sequence-boundary-restart-append", "append", state=d)
check("extra boundary: per-category clear does not reuse archived sequence on restart", r2.get("afterCounter", 0) > 2, "additional-counterexample")

r, d = run("same-ms-boundary", "same-ms")
r2, _ = run("same-ms-boundary-restart", "inspect", state=d)
check("extra boundary: event appended after clear at equal millisecond survives restart", len(r.get("afterAppend", [])) == 1 and len(r2.get("entries", [])) == 1, "additional-counterexample")

hashes = {}
for rel in ["src/core/log_store.h", "src/core/log_store.m", "src/core/dh_capability_dispatch.m",
            "src/core/dh_capability_validation.h", "src/server/dh_log_json.m",
            "tests/log_persistence_fixture.m", "tests/independent_clear_review_test.py"]:
    data = (root / rel).read_bytes()
    hashes[rel] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
for path in [source, binary]:
    data = path.read_bytes()
    hashes[str(path)] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
summary = {"scope": "independent technical review, not full product UX", "euid": os.geteuid(),
           "checks": checks, "passed": sum(c["pass"] for c in checks),
           "failed": sum(not c["pass"] for c in checks), "hashes": hashes,
           "seams": ["test-only discovery", "unrelated capture/unwind hooks", "nonselected-operation dispatch"],
           "commands": "COMMANDS.json"}
(out / "RESULT.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
print(json.dumps({k: summary[k] for k in ["passed", "failed", "euid"]}), flush=True)
raise SystemExit(1 if summary["failed"] else 0)
