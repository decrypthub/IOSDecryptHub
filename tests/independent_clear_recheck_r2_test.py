"""Independent r2: execute real clear_events/store and real filesystem/restarts.

The production store, schema, operation metadata, public execute, scope and
guarded dispatch functions are executed unchanged. Only dispatch of unrelated
operations and environment discovery/capture/unwind are isolated. No listener,
phone, real capture directory or Keychain is accessed. Non-Mac is NOT_RUN (77).
The old review and its assertions are not imported or changed.
"""
from pathlib import Path
from capability_source import read_capability_source
import argparse
import hashlib
import json
import os
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("--artifacts", required=True, type=Path)
a = p.parse_args()
root = Path(__file__).resolve().parent.parent
out = a.artifacts.resolve()
out.mkdir(parents=True, exist_ok=False)
if sys.platform != "darwin" or os.geteuid() == 0:
    print("NOT_RUN: authorized non-root macOS Foundation required; never PASS")
    raise SystemExit(77)


def extract(s, signature):
    start = s.index(signature)
    brace = s.index("{", start)
    depth = 0
    quote = escape = False
    for i in range(brace, len(s)):
        c = s[i]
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
            if depth == 0:
                return s[start:i + 1]
    raise ValueError(signature)


core = read_capability_source(root)
http = (root / "src/server/http_server.m").read_text()
prefix = (root / "tests/log_persistence_fixture.m").read_text().split("static void appendEntry(")[0]
prefix = prefix.replace('#import "../src/core/log_store.m"', '#import "' + str(root / "src/core/log_store.m") + '"')
prefix = prefix.replace(extract(prefix, "const char *dh_log_category_name("), "")
cat = (root / "src/server/dh_log_json.m").read_text()
fixture = prefix + cat[cat.index("static const char *kCategoryNames[]"):cat.index("void dh_net_split_detail(")]
fixture += '\n#import "' + str(root / "src/core/dh_capability_dispatch.h") + '"\n'
fixture += '#import "' + str(root / "src/core/dh_capability_validation.h") + '"\n'
exact = []
for sig in ["static NSDictionary *tool_ok(", "static NSDictionary *tool_err(",
            "static NSInteger category_from_string(", "static NSDictionary *tool_clear_events(",
            "NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)"]:
    body = extract(core, sig)
    exact.append({"signature": sig, "sha256": hashlib.sha256(body.encode()).hexdigest()})
    fixture += body + "\n"
fixture += '''
static NSDictionary *dispatch_tool(NSString *name, NSDictionary *args) {
 if ([name isEqual:@"clear_events"]) return tool_clear_events(args);
 return IDHCapabilityError(@"fixture_unselected_operation", nil);
}
'''
for sig in ["static BOOL tool_is_heavy(", "static BOOL tool_executes_target_code(",
            "static NSDictionary *dispatch_tool_scoped(", "static NSDictionary *dispatch_tool_guarded("]:
    body = extract(core, sig)
    exact.append({"signature": sig, "sha256": hashlib.sha256(body.encode()).hexdigest()})
    fixture += body + "\n"
fixture += "@implementation DHCapabilityDispatcher\n"
for sig in ["+ (NSArray<NSDictionary *> *)operations", "+ (NSDictionary *)execute:"]:
    body = extract(core, sig)
    exact.append({"signature": sig, "sha256": hashlib.sha256(body.encode()).hexdigest()})
    fixture += body + "\n"
fixture += "@end\n"
fixture += '''
static NSDictionary *httpResult; static int httpStatus;
static void send_json(int fd,int status,NSDictionary *data){(void)fd;httpStatus=status;httpResult=data;}
'''
for sig in ["static BOOL parse_local_category(", "static void handle_clear("]:
    body = extract(http, sig)
    exact.append({"signature": sig, "sha256": hashlib.sha256(body.encode()).hexdigest()})
    fixture += body + "\n"
fixture += r'''
static uint64_t wallMs(void){struct timeval tv;gettimeofday(&tv,NULL);return (uint64_t)tv.tv_sec*1000+tv.tv_usec/1000;}
static DHLogEntry *event(NSString *name,NSInteger category,uint64_t stamp){
 DHLogEntry *e=[DHLogEntry new];e.category=category;e.algorithm=name;e.operation=@"owned-r2";
 e.timestamp=@"owned-r2";e.timestampMs=stamp;e.callStack=@"";e.input=[name dataUsingEncoding:NSUTF8StringEncoding];return e;
}
static NSArray *view(DHLogStore *s){NSMutableArray *r=[NSMutableArray new];for(DHLogEntry *e in s.snapshot)
 [r addObject:@{@"seq":@(e.seq),@"category":@(e.category),@"name":e.algorithm,@"timestampMs":@(e.timestampMs),@"restored":@(e.restoredFromJournal)}];return r;}
static NSDictionary *files(NSString *dir){NSMutableDictionary *r=[NSMutableDictionary new];
 for(NSString *name in [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:NULL]){
  NSData *d=[NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:name]];if(!d)continue;
  unsigned char digest[CC_SHA256_DIGEST_LENGTH];CC_SHA256(d.bytes,(CC_LONG)d.length,digest);NSMutableString *h=[NSMutableString new];
  for(int i=0;i<CC_SHA256_DIGEST_LENGTH;i++)[h appendFormat:@"%02x",digest[i]];
  r[name]=@{@"bytes":@(d.length),@"sha256":h};}return r;}
static NSArray *journal(DHLogStore *s){NSMutableArray *r=[NSMutableArray new];
 for(int segment=0;segment<=2;segment++){
  NSString *path=segment?[s.journalFilePath stringByAppendingFormat:@".%d",segment]:s.journalFilePath;
  NSString *text=[NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
  for(NSString *line in [text componentsSeparatedByString:@"\n"]){if(!line.length)continue;
   id d=[NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];if(d)[r addObject:d];}}
 return r;}
static NSMutableArray *calls;
static NSDictionary *invoke(id args){NSDictionary *r=[DHCapabilityDispatcher execute:@"clear_events" arguments:args];
 [calls addObject:@{@"arguments":args?:NSNull.null,@"result":r}];return r;}
static void hideAll(DHLogStore *s){for(int c=0;c<9;c++)[s clearCategory:c];(void)s.snapshot;}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=4)return 64;NSString *mode=@(argv[1]),*dir=@(argv[2]);
 fixtureDocuments=dir;fixtureSupport=[dir stringByAppendingPathComponent:@"Support"];fixtureBundle=@"owned.independent.recheck.r2";
 Method m=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(m,(IMP)fixtureBundleIdentifier);
 DHLogStore *s=DHLogStore.shared;(void)s.snapshot;calls=[NSMutableArray new];
 id args=[NSJSONSerialization JSONObjectWithData:[@(argv[3]) dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingFragmentsAllowed error:NULL];
 NSMutableDictionary *r=[@{@"mode":mode,@"initial":view(s),@"initialCounter":@(s.totalCount),@"initialJournal":journal(s)} mutableCopy];
 if([mode isEqual:@"matrix"]||[mode isEqual:@"invalid"]||[mode isEqual:@"http"]){
  for(int c=0;c<9;c++)[s append:event([NSString stringWithFormat:@"seed-%d",c],c,1)];[s flush];
  r[@"before"]=view(s);r[@"filesBefore"]=files(dir);
  if([mode isEqual:@"http"]){handle_clear(-1,args);r[@"httpStatus"]=@(httpStatus);r[@"httpResult"]=httpResult;}
  else invoke(args);
  r[@"after"]=view(s);r[@"filesAfter"]=files(dir);r[@"afterCounter"]=@(s.totalCount);
 }else if([mode isEqual:@"public-sequence"]||[mode isEqual:@"raw-highest"]){
  [s append:event(@"retained",DHCategoryDigest,1)];[s append:event(@"highest",DHCategoryHMAC,1)];[s flush];
  r[@"before"]=view(s);r[@"filesBefore"]=files(dir);
  if([mode isEqual:@"raw-highest"])[s clearCategory:DHCategoryHMAC];else invoke(@{@"category":@"hmac"});
  r[@"after"]=view(s);r[@"filesAfter"]=files(dir);
 }else if([mode isEqual:@"raw-all-hidden"]){
  for(int c=0;c<9;c++)[s append:event([NSString stringWithFormat:@"hidden-%d",c],c,1)];[s flush];hideAll(s);r[@"after"]=view(s);
 }else if([mode isEqual:@"hide-existing"]){hideAll(s);r[@"after"]=view(s);
 }else if([mode isEqual:@"public-natural"]||[mode isEqual:@"raw-natural"]){
  BOOL raw=[mode isEqual:@"raw-natural"],found=NO;
  for(int attempt=1;attempt<=512;attempt++){
   [s append:event([NSString stringWithFormat:@"before-%d",attempt],DHCategoryHMAC,0)];(void)s.snapshot;
   uint64_t begin=wallMs();
   if(raw)[s clearCategory:DHCategoryHMAC];else invoke(@{@"category":@"hmac"});(void)s.snapshot;
   uint64_t complete=wallMs();
   NSDictionary *marks=[s valueForKey:@"_clearMarks"];uint64_t mark=[marks[@(DHCategoryHMAC)] unsignedLongLongValue];
   DHLogEntry *e=event([NSString stringWithFormat:@"natural-after-%d",attempt],DHCategoryHMAC,0);[s append:e];(void)s.snapshot;
   if((raw && mark==e.timestampMs)||(!raw && begin==complete && complete==e.timestampMs)){
    found=YES;r[@"attempt"]=@(attempt);r[@"clearBeginMs"]=@(begin);r[@"clearCompleteMs"]=@(complete);
    r[@"clearMark"]=@(mark);r[@"eventTimestampMs"]=@(e.timestampMs);r[@"eventName"]=e.algorithm;r[@"eventSeq"]=@(e.seq);break;
   }
  }[s flush];r[@"sameMillisecondExercised"]=@(found);r[@"afterAppend"]=view(s);
 }else if([mode isEqual:@"pending"]){
  for(int c=4;c<=8;c++)if(c==4||c==5||c==8)[s append:event([NSString stringWithFormat:@"pending-%d",c],c,1)];
  r[@"before"]=view(s);r[@"pipelineBefore"]=s.pipelineStats;invoke(args);r[@"after"]=view(s);r[@"pipelineAfter"]=s.pipelineStats;
  [s append:event(@"pending-followup",DHCategoryFile,0)];[s flush];r[@"afterAppend"]=view(s);
 }else if([mode isEqual:@"network"]){
  DHLogEntry *old=event(@"request",DHCategoryNetwork,1);[s append:old];[s flush];r[@"filesBefore"]=files(dir);invoke(args);
  r[@"after"]=view(s);r[@"filesAfter"]=files(dir);[s replaceNetworkEntry:old with:event(@"response",DHCategoryNetwork,0)];[s flush];r[@"afterAppend"]=view(s);
 }else if([mode isEqual:@"real-rotation"]){
  [s setMaxLogFileBytes:4000];[s setValue:@2000 forKey:@"_journalMaxBytes"];
  for(int i=0;i<16;i++){DHLogEntry *e=event([NSString stringWithFormat:@"rotation-%d",i],DHCategoryDigest,1);
   e.detail=[@"r" stringByPaddingToLength:600 withString:@"r" startingAtIndex:0];[s append:e];[s flush];}
  r[@"before"]=view(s);r[@"filesBefore"]=files(dir);r[@"journalBefore"]=journal(s);invoke(args);r[@"after"]=view(s);r[@"filesAfter"]=files(dir);
  [s setMaxLogFileBytes:0];[s setValue:@(8*1024*1024) forKey:@"_journalMaxBytes"];
  [s append:event(@"rotation-followup",DHCategoryNetwork,0)];[s flush];r[@"afterAppend"]=view(s);
 }else if([mode isEqual:@"tail-replacement-public"]||[mode isEqual:@"tail-replacement-raw"]){
  NSMutableArray *requests=[NSMutableArray new];
  for(int i=0;i<96;i++){DHLogEntry *e=event([NSString stringWithFormat:@"request-%d",i],DHCategoryNetwork,1);[requests addObject:e];[s append:e];}
  [s append:event(@"ARCHIVE-HIGH-WATER",DHCategoryDigest,1)];[s flush];r[@"highWaterBeforeResponses"]=@(s.totalCount);
  for(int i=0;i<96;i++){DHLogEntry *e=event([NSString stringWithFormat:@"response-%d",i],DHCategoryNetwork,1);
   e.output=[NSMutableData dataWithLength:8192];[s replaceNetworkEntry:requests[i] with:e];}
  [s flush];r[@"journalBytesBeforeClear"]=@([[NSData dataWithContentsOfFile:s.journalFilePath] length]);
  r[@"filesBefore"]=files(dir);
  if([mode isEqual:@"tail-replacement-raw"])hideAll(s);else invoke(@{@"category":@"all"});
  r[@"after"]=view(s);r[@"filesAfter"]=files(dir);
 }else if([mode isEqual:@"append"]){[s append:event(@"after-restart",DHCategoryNetwork,0)];[s flush];r[@"afterAppend"]=view(s);
 }else if(![mode isEqual:@"inspect"])return 64;
 r[@"entries"]=view(s);r[@"counter"]=@(s.totalCount);r[@"journal"]=journal(s);r[@"files"]=files(dir);r[@"pipeline"]=s.pipelineStats;r[@"calls"]=calls;
 NSData *d=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:NULL];if(!d)return 66;
 fwrite(d.bytes,1,d.length,stdout);putchar(10);return 0;
}}
'''
(out / "fixture.m").write_text(fixture)
(out / "EXACT_FUNCTION_HASHES.json").write_text(json.dumps(exact, indent=2))
rows, checks = [], []


def command(label, args, env=None):
    c = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=120, env=env)
    rows.append(dict(label=label, command=args, exit=c.returncode, stdout=c.stdout, stderr=c.stderr))
    (out / "COMMANDS.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    print(f"COMMAND {label}: exit={c.returncode}", flush=True)
    return c


def check(name, condition, domain="public-contract"):
    checks.append(dict(name=name, passed=bool(condition), domain=domain))
    (out / "CHECKS.json").write_text(json.dumps(checks, ensure_ascii=False, indent=2))
    print(("PASS " if condition else "FAIL ") + name, flush=True)


binary = out / "fixture"
c = command("compile", ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra",
    "-Wno-incompatible-pointer-types", "-Wno-deprecated-declarations", "-DDH_DEVICE_SESSIONS=0",
    "-I" + str(root / "src/core"), "-I" + str(root / "src/server"), "-framework", "Foundation",
    str(out / "fixture.m"), str(root / "src/core/dh_health.c"), "-o", str(binary)])
if c.returncode:
    print(c.stderr)
    raise SystemExit(c.returncode)


def run(label, mode, args=None, directory=None):
    directory = directory or out / "state" / label
    directory.mkdir(parents=True, exist_ok=True)
    c = command(label, [str(binary), mode, str(directory), json.dumps({} if args is None else args)],
                dict(os.environ, DH_LOG_DIR=str(directory)))
    if c.returncode:
        check(label + " process executed", False, "infrastructure")
        return {}, directory
    r = json.loads(c.stdout)
    (out / (label + ".json")).write_text(json.dumps(r, ensure_ascii=False, indent=2))
    return r, directory


cats = ["digest", "hmac", "sym", "asym", "file", "sys", "net", "keychain", "other"]
# Actual aliases are independently exercised below; not inferred by a schema PASS.
aliases = {"symmetric": 2, "asymmetric": 3, "system": 5, "network": 6, "kc": 7}
for name, args, removed in [("default", {}, set(range(9))), ("all", {"category": "all"}, set(range(9)))]+[
    ("category-" + name, {"category": name}, {i}) for i, name in enumerate(cats)]:
    r, d = run(name, "matrix", args)
    check(name + " correct success receipt", r["calls"][0]["result"].get("ok") is True)
    check(name + " exact current buckets", {e["category"] for e in r["after"]} == set(range(9)) - removed)
    check(name + " all bytes including durable marks unchanged", r["filesBefore"] == r["filesAfter"])
    restarted, _ = run(name + "-restart", "append", directory=d)
    check(name + " all nine history events recover", len(restarted["initial"]) == 9)
    check(name + " post-restart append is unique seq10", restarted["afterAppend"][-1]["seq"] == 10 and len({x["s"] for x in restarted["journal"]}) == 10)

for alias, category in aliases.items():
    r, d = run("alias-" + alias, "matrix", {"category": alias})
    check(alias + " executes correct alias bucket without disk mutation", r["calls"][0]["result"].get("ok") is True and {e["category"] for e in r["after"]} == set(range(9)) - {category} and r["filesBefore"] == r["filesAfter"])

bad = [None, 1, True, [], "hmac", {"category": None}, {"category": 1}, {"category": False},
       {"category": []}, {"category": {}}, {"category": ""}, {"category": "HMAC"},
       {"category": "unknown"}, {"category": "hmac", "extra": 1}]
for i, args in enumerate(bad):
    # JSON null is distinct from omitted arguments.
    d = out / "state" / ("invalid-" + str(i));d.mkdir(parents=True)
    c = command("invalid-" + str(i), [str(binary), "invalid", str(d), json.dumps(args)], dict(os.environ, DH_LOG_DIR=str(d)))
    r = json.loads(c.stdout);(out / ("invalid-" + str(i) + ".json")).write_text(json.dumps(r, indent=2))
    # Wrong shapes fail schema validation; unknown string values reach the
    # production handler and return operation_failed. Both must reject and must
    # leave every state surface unchanged; do not falsely require one code.
    expected_code = "operation_failed" if i in {10, 11, 12} else "invalid_arguments"
    check("invalid-" + str(i) + " rejected without side effects", r["calls"][0]["result"].get("ok") is False and r["calls"][0]["result"].get("error", {}).get("code") == expected_code and r["before"] == r["after"] and r["filesBefore"] == r["filesAfter"] and r["afterCounter"] == 9)

r, d = run("public-sequence", "public-sequence")
rr, _ = run("public-sequence-restart", "append", directory=d)
check("original seq counterexample via execute restores seq1/2 then allocates seq3", [x["seq"] for x in rr["initial"]] == [1, 2] and rr["afterAppend"][-1]["seq"] == 3 and [x["s"] for x in rr["journal"]] == [1, 2, 3])
r, d = run("public-natural", "public-natural")
rr, _ = run("public-natural-restart", "inspect", directory=d)
check("production clear and append naturally share a millisecond", r["sameMillisecondExercised"], "boundary-exercised")
check("natural same-ms post-clear event recovers via public execute", r["sameMillisecondExercised"] and any(e["name"] == r["eventName"] for e in rr["entries"]))

for label, mode, high, visible in [("raw-highest", "raw-highest", 2, 1), ("raw-all-hidden", "raw-all-hidden", 9, 0)]:
    r, d = run(label, mode);rr, _ = run(label + "-restart", "append", directory=d)
    check(label + " preserves hidden archive high-water", len(rr["initial"]) == visible and rr["initialCounter"] == high and rr["afterAppend"][-1]["seq"] == high + 1 and len({x["s"] for x in rr["journal"]}) == high + 1, "archive-sequence")
r, d = run("raw-natural", "raw-natural");rr, _ = run("raw-natural-restart", "inspect", directory=d)
check("raw clearCategory natural same-ms boundary exercised", r["sameMillisecondExercised"], "boundary-exercised")
check("raw time-mark still hides a later same-ms event (explicit remaining boundary)", r["sameMillisecondExercised"] and any(e["name"] == r["eventName"] for e in r["afterAppend"]) and not any(e["name"] == r["eventName"] for e in rr["entries"]) and any(e["a"] == r["eventName"] for e in rr["journal"]), "raw-boundary-observation")

for name, args, remaining in [("default", {}, 0), ("all", {"category": "all"}, 0), ("file", {"category": "file"}, 2), ("sys", {"category": "sys"}, 2), ("other", {"category": "other"}, 2)]:
    r, d = run("pending-" + name, "pending", args)
    before = r["pipelineBefore"]["persistence"];after = r["pipelineAfter"]["persistence"]
    check("pending-" + name + " exercised nonempty real buffers", before["bufferedLogBytes"] > 0 and before["bufferedJournalBytes"] > 0, "boundary-exercised")
    check("pending-" + name + " preserves pending bytes and exact memory selection", before["bufferedLogBytes"] == after["bufferedLogBytes"] and before["bufferedJournalBytes"] == after["bufferedJournalBytes"] and len(r["after"]) == remaining)
    rr, _ = run("pending-" + name + "-restart", "append", directory=d)
    check("pending-" + name + " flush/restart/reappend preserves all five sequence IDs", len(rr["initial"]) == 4 and [x["s"] for x in rr["journal"]] == [1, 2, 3, 4, 5])

for name, args in [("default", {}), ("all", {"category": "all"}), ("net", {"category": "net"})]:
    r, d = run("network-" + name, "network", args);rr, _ = run("network-" + name + "-restart", "inspect", directory=d)
    check("network-" + name + " late response appends instead of overwriting archived request", r["filesBefore"] == r["filesAfter"] and [x["s"] for x in r["journal"]] == [1, 2] and [e["seq"] for e in rr["entries"]] == [1, 2])

# Read all rotated segments, including a highest hidden ID only in the oldest.
for name, args in [("default", {}), ("all", {"category": "all"}), ("hmac", {"category": "hmac"})]:
    d = out / "state" / ("seed-rotation-" + name);d.mkdir(parents=True)
    for seg in range(4):
        (d / ("decrypt_helper.log" + ("." + str(seg) if seg else ""))).write_text("owned archived text " + str(seg))
    for seg, seq in enumerate([47, 701, 1203]):
        (d / ("decrypt_helper.journal" + ("." + str(seg) if seg else ""))).write_text(json.dumps({"s":seq,"c":1,"t":"owned","m":1,"a":"archive-" + str(seq),"o":"owned"}) + "\n")
    r, _ = run("seed-rotation-" + name, "matrix", args, d)
    check("seed-rotation-" + name + " preserves seven log/journal segments plus marks byte-for-byte", r["filesBefore"] == r["filesAfter"] and len(r["filesBefore"]) == 8)
    rr, _ = run("seed-rotation-" + name + "-restart", "append", directory=d)
    check("seed-rotation-" + name + " restores all archived categories and appends past max", len(rr["initial"]) == 12 and rr["initialCounter"] == 1212 and rr["afterAppend"][-1]["seq"] == 1213)
    run("seed-rotation-" + name + "-hide-existing", "hide-existing", directory=d)
    rr, _ = run("seed-rotation-" + name + "-all-hidden-restart", "append", directory=d)
    check("seed-rotation-" + name + " all hidden still uses rotated high-water", rr["initial"] == [] and rr["initialCounter"] == 1213 and rr["afterAppend"][-1]["seq"] == 1214, "archive-sequence")

for name, args in [("default", {}), ("all", {"category": "all"}), ("digest", {"category": "digest"})]:
    r, d = run("real-rotation-" + name, "real-rotation", args)
    check("real-rotation-" + name + " uses real production rollover", "decrypt_helper.log.3" in r["filesBefore"] and "decrypt_helper.journal.2" in r["filesBefore"], "boundary-exercised")
    check("real-rotation-" + name + " clear leaves every existing segment identical", r["filesBefore"] == r["filesAfter"] and r["after"] == [])
    rr, _ = run("real-rotation-" + name + "-restart", "append", directory=d)
    expected = {x["s"] for x in r["journalBefore"]} | {17}
    check("real-rotation-" + name + " retained history recovers and followup append advances", {x["seq"] for x in rr["initial"]} == expected and rr["afterAppend"][-1]["seq"] == 18)

for name, args in [("all", {}), ("category", {"cat": "1"})]:
    r, d = run("explicit-http-" + name, "http", args)
    if name == "all":
        check("explicit HTTP no-cat is destructive and distinct from public clear_events", r["httpStatus"] == 200 and r["after"] == [] and r["counter"] == 0 and r["filesAfter"] == {}, "explicit-persistent-path")
    else:
        check("explicit HTTP cat uses raw durable mark, not public operation", r["httpStatus"] == 200 and len(r["after"]) == 8 and r["filesBefore"]["decrypt_helper.journal"] == r["filesAfter"]["decrypt_helper.journal"] and r["filesBefore"][".dh_clear_marks.plist"] != r["filesAfter"][".dh_clear_marks.plist"], "explicit-persistent-path")

# Extra sequence boundary: valid highest seq can leave the bounded 512KiB tail
# after delayed responses rewrite lower-seq network records. No synthetic file
# editing is used for this case; all 193 rows are real append/replace calls.
for name, mode in [("public", "tail-replacement-public"), ("all-hidden-raw", "tail-replacement-raw")]:
    r, d = run("tail-replacement-" + name, mode)
    check("tail-replacement-" + name + " exercises >512KiB real journal without rollover", r["journalBytesBeforeClear"] > 512 * 1024 and "decrypt_helper.journal.1" not in r["filesBefore"], "boundary-exercised")
    rr, _ = run("tail-replacement-" + name + "-restart", "append", directory=d)
    check("tail-replacement-" + name + " archive high-water 97 is never reused", r["highWaterBeforeResponses"] == 97 and rr["initialCounter"] >= 97 and rr["afterAppend"][-1]["seq"] > 97, "additional-archive-sequence")

summary = dict(passed=sum(x["passed"] for x in checks), failed=sum(not x["passed"] for x in checks), checks=checks,
               platform=sys.platform, uid=os.geteuid(), scope="non-root Foundation, real production functions, no phone/IPC/listener/Keychain")
(out / "SUMMARY.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
hashes = {}
for f in out.rglob("*"):
    if f.is_file() and f.name != "HASHES.json":
        d = f.read_bytes();hashes[str(f.relative_to(out))] = dict(sha256=hashlib.sha256(d).hexdigest(), bytes=len(d))
(out / "HASHES.json").write_text(json.dumps(hashes, ensure_ascii=False, indent=2))
print(json.dumps({k:v for k,v in summary.items() if k != "checks"}), flush=True)
raise SystemExit(1 if summary["failed"] else 0)
