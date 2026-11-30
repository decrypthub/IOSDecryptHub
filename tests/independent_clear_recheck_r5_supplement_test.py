"""Independent R5 admitted-record, public clear and capacity observations.

Old R2/R3/R4 and the new product exhaustion test are executed unchanged. This
separate probe inspects actual production snapshot, journal, restart, diagnostics
and bytes; it never equates an input object's default seq=0 with an admitted row.
"""
from pathlib import Path

builder=(Path(__file__).parent / "independent_clear_recheck_r2_test.py").read_text()
builder=builder[:builder.index('(out / "fixture.m").write_text(fixture)')]
exec(compile(builder,str(Path(__file__).resolve()),"exec"))

import plistlib

fixture=fixture[:fixture.index("int main(")]
fixture+=r'''
static NSArray *payloads(DHLogStore *s){NSMutableArray *r=[NSMutableArray new];
 for(DHLogEntry *e in s.snapshot)[r addObject:@{@"seq":@(e.seq),@"category":@(e.category),
  @"name":e.algorithm,@"operation":e.operation,@"output":DHUTF8FromData(e.output)}];return r;}
static DHLogEntry *response(NSString *name,NSString *body){DHLogEntry *e=event(name,DHCategoryNetwork,0);
 e.operation=body;e.output=[body dataUsingEncoding:NSUTF8StringEncoding];return e;}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=4)return 64;NSString *mode=@(argv[1]),*dir=@(argv[2]);
 fixtureDocuments=dir;fixtureSupport=[dir stringByAppendingPathComponent:@"Support"];fixtureBundle=@"owned.independent.r5";
 Method method=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(method,(IMP)fixtureBundleIdentifier);
 DHLogStore *s=DHLogStore.shared;(void)s.snapshot;calls=[NSMutableArray new];
 id args=[NSJSONSerialization JSONObjectWithData:[@(argv[3]) dataUsingEncoding:NSUTF8StringEncoding] options:NSJSONReadingFragmentsAllowed error:NULL];
 NSMutableDictionary *r=[@{@"mode":mode,@"initial":view(s),@"initialCounter":@(s.totalCount),
  @"initialPipeline":s.pipelineStats,@"filesBefore":files(dir)} mutableCopy];
 if([mode isEqual:@"public-exhausted"]){
  r[@"clearReply"]=invoke(args);r[@"afterClear"]=view(s);r[@"afterClearCounter"]=@(s.totalCount);
  r[@"afterClearPipeline"]=s.pipelineStats;r[@"filesAfterClear"]=files(dir);
  DHLogEntry *e=event(@"rejected-after-clear",DHCategoryNetwork,0);[s append:e];[s flush];r[@"unadmittedInputSeq"]=@(e.seq);
 }else if([mode isEqual:@"batch-one-slot"]){
  NSMutableArray *inputs=[NSMutableArray new];
  for(int i=0;i<32;i++){DHLogEntry *e=event([NSString stringWithFormat:@"batch-%d",i],i%9,0);[inputs addObject:e];[s append:e];}
  [s flush];NSMutableArray *ids=[NSMutableArray new];for(DHLogEntry *e in inputs)[ids addObject:@(e.seq)];r[@"inputObjectSeqs"]=ids;
 }else if([mode isEqual:@"existing-responses"]){
  DHLogEntry *old=s.snapshot.lastObject;
  DHLogEntry *first=response(old.algorithm,@"first-owned-response");[s replaceNetworkEntry:old with:first];[s flush];
  DHLogEntry *second=response(old.algorithm,@"second-owned-response");[s replaceNetworkEntry:first with:second];[s flush];
  r[@"responseSeqs"]=@[@(first.seq),@(second.seq)];r[@"afterResponses"]=payloads(s);
  r[@"responsePipeline"]=s.pipelineStats;r[@"responseJournal"]=journal(s);
  r[@"filesBeforeClear"]=files(dir);r[@"clearReply"]=invoke(@{@"category":@"net"});(void)s.snapshot;
  r[@"filesAfterClear"]=files(dir);r[@"afterClear"]=view(s);
  DHLogEntry *late=response(old.algorithm,@"late-after-view-clear");[s replaceNetworkEntry:second with:late];[s flush];
  r[@"unadmittedLateInputSeq"]=@(late.seq);
 }else if([mode isEqual:@"append-once"]){DHLogEntry *e=event(@"append-once",DHCategoryNetwork,0);[s append:e];[s flush];r[@"inputObjectSeq"]=@(e.seq);
 }else if(![mode isEqual:@"inspect"])return 64;
 r[@"entries"]=view(s);r[@"payloads"]=payloads(s);r[@"counter"]=@(s.totalCount);r[@"pipeline"]=s.pipelineStats;
 r[@"journal"]=journal(s);r[@"files"]=files(dir);r[@"calls"]=calls;r[@"diagnostics"]=@(dh_diag_dump(DH_DIAG_GENERAL));
 NSData *data=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:NULL];if(!data)return 66;
 fwrite(data.bytes,1,data.length,stdout);putchar(10);return 0;
}}
'''
source=out / "independent_r5_fixture.m"
binary=out / "independent_r5_fixture"
source.write_text(fixture)
rows,checks=[],[]


def command(label,argv,env=None):
    c=subprocess.run(argv,cwd=root,capture_output=True,text=True,timeout=120,env=env)
    rows.append(dict(label=label,command=argv,exit=c.returncode,stdout=c.stdout,stderr=c.stderr))
    (out / "COMMANDS.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2))
    print("COMMAND "+label+": exit="+str(c.returncode),flush=True)
    return c


def check(name,value,domain="independent-admission-check"):
    checks.append(dict(name=name,passed=bool(value),domain=domain))
    (out / "CHECKS.json").write_text(json.dumps(checks,ensure_ascii=False,indent=2))
    print(("PASS " if value else "FAIL ")+name,flush=True)


c=command("compile-independent-r5",["xcrun","clang","-fobjc-arc","-fblocks","-Wall","-Wextra",
    "-Wno-incompatible-pointer-types","-Wno-deprecated-declarations","-DDH_DEVICE_SESSIONS=0",
    "-I"+str(root / "src/core"),"-I"+str(root / "src/server"),"-framework","Foundation",
    str(source),str(root / "src/core/dh_health.c"),"-o",str(binary)])
if c.returncode:
    print(c.stderr)
    raise SystemExit(c.returncode)

MAX_VALID=18446744073709551614
cats=["digest","hmac","sym","asym","file","sys","net","keychain","other"]


def record(seq,name,category=0):
    return (json.dumps(dict(s=seq,c=category,m=1,a=name,o="owned-r5"),separators=(",",":"))+"\n").encode()


def state(name):
    d=out / "state" / name;d.mkdir(parents=True)
    (d / "decrypt_helper.log").write_bytes(b"owned-r5-original-log\n")
    (d / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({}))
    return d


def run(name,d,mode="inspect",args=None):
    c=command(name,[str(binary),mode,str(d),json.dumps(args or {})],dict(os.environ,DH_LOG_DIR=str(d)))
    if c.returncode:
        check(name+" process completes",False,"infrastructure");return {}
    r=json.loads(c.stdout);(out / (name+".json")).write_text(json.dumps(r,ensure_ascii=False,indent=2));return r


def admitted_ids(r):return [e["seq"] for e in r["entries"]]
def valid_rows(r):return all(isinstance(e.get("s"),int) and not isinstance(e.get("s"),bool) and 1<=e["s"]<=MAX_VALID for e in r["journal"])


# Public clear must never create a new sequence space even at capacity.
for name,args,removed in [("default",{},set(range(9))),("all",{"category":"all"},set(range(9)))]+[
    (cat,{"category":cat},{i}) for i,cat in enumerate(cats)]:
    d=state("public-exhausted-"+name)
    (d / "decrypt_helper.journal").write_bytes(b"".join(record(MAX_VALID-8+i,"archive-"+str(i),i) for i in range(9)))
    r=run("public-exhausted-"+name,d,"public-exhausted",args)
    remaining=[MAX_VALID-8+i for i in range(9) if i not in removed]
    check(name+" at capacity clears only selected current buckets",r["clearReply"].get("ok") is True and [x["seq"] for x in r["afterClear"]]==remaining)
    check(name+" clear preserves complete bytes and exhausted floor",r["filesBefore"]==r["filesAfterClear"] and r["afterClearCounter"]==MAX_VALID)
    check(name+" refused new record never enters actual snapshot or journal",admitted_ids(r)==remaining and len(r["journal"])==9 and valid_rows(r) and r["files"]==r["filesBefore"])
    p=r["pipeline"]
    check(name+" refusal is explicit, counted and queue drains",p.get("sequenceExhausted") is True and p.get("sequenceError")=="sequence_exhausted" and p.get("sequenceExhaustedDrops")==1 and p["dropped"]==1 and p["droppedByCategory"].get("net")==1 and p["pending"]==0)
    check(name+" diagnostic records sequence_exhausted", "sequence_exhausted" in r["diagnostics"])
    rr=run("public-exhausted-"+name+"-restart",d)
    check(name+" restart restores every admitted archive ID without reset",admitted_ids(rr)==list(range(MAX_VALID-8,MAX_VALID+1)) and rr["counter"]==MAX_VALID and rr["pipeline"].get("sequenceExhausted") is True)
    check(name+" per-process refusal count restarts at zero, capacity remains",rr["pipeline"].get("sequenceExhaustedDrops")==0 and rr["pipeline"].get("sequenceError")=="sequence_exhausted")

d=state("queued-one-slot")
old=record(MAX_VALID-1,"penultimate",7)
(d / "decrypt_helper.journal").write_bytes(old)
r=run("queued-one-slot",d,"batch-one-slot")
rr=run("queued-one-slot-restart",d)
check("32 queued inputs admit exactly one remaining valid ID",admitted_ids(r)==[MAX_VALID-1,MAX_VALID] and r["counter"]==MAX_VALID)
check("accepted batch record persists as one additional journal row",len(r["journal"])==2 and valid_rows(r) and [e["s"] for e in r["journal"]]==[MAX_VALID-1,MAX_VALID])
check("unadmitted zero input fields are not stored IDs",r["inputObjectSeqs"]==[MAX_VALID]+[0]*31 and 0 not in admitted_ids(r))
check("31 finite-capacity rejections are not backpressure confusion",r["pipeline"].get("sequenceExhaustedDrops")==31 and r["pipeline"]["dropped"]==31 and sum(r["pipeline"]["droppedByCategory"].values())==31 and r["pipeline"]["pending"]==0)
check("every actually admitted queued record survives restart",admitted_ids(rr)==admitted_ids(r) and rr["counter"]==MAX_VALID)
check("queued boundary preserves every original byte",(d / "decrypt_helper.journal").read_bytes().startswith(old))

d=state("network-response-at-capacity")
(d / "decrypt_helper.journal").write_bytes(record(MAX_VALID,"owned-network",6))
r=run("network-response-at-capacity",d,"existing-responses")
rr=run("network-response-at-capacity-restart",d)
check("two live network responses reuse only their existing valid identity",r["responseSeqs"]==[MAX_VALID,MAX_VALID] and len(r["responseJournal"])==3 and all(e["s"]==MAX_VALID and e["a"]=="owned-network" for e in r["responseJournal"]))
check("live identity updates do not allocate or count refused events",r["responsePipeline"].get("sequenceExhaustedDrops")==0 and r["responsePipeline"]["dropped"]==0 and r["responsePipeline"]["pending"]==0)
check("latest completed response is real data, not only an input seq receipt",r["afterResponses"][0]["output"]=="second-owned-response" and rr["payloads"][0]["output"]=="second-owned-response")
check("public net clear preserves response journal and floor",r["clearReply"].get("ok") is True and r["filesBeforeClear"]==r["filesAfterClear"] and r["afterClear"]==[])
check("late response after its live identity was cleared is explicitly refused",r["entries"]==[] and r["counter"]==MAX_VALID and r["files"]==r["filesAfterClear"] and r["pipeline"].get("sequenceExhaustedDrops")==1 and r["pipeline"]["pending"]==0)
check("refused late response never replaces admitted persisted response",len(r["journal"])==3 and valid_rows(r) and rr["counter"]==MAX_VALID and admitted_ids(rr)==[MAX_VALID])

for location in ["current","oldest-rotated"]:
    d=state("complete-eof-max-"+location)
    (d / "decrypt_helper.journal").write_bytes(record(41,"anchor"))
    file=d / ("decrypt_helper.journal" if location=="current" else "decrypt_helper.journal.2")
    prefix=file.read_bytes() if file.exists() else b""
    file.write_bytes(prefix+record(MAX_VALID,"complete-eof-floor").rstrip(b"\n"))
    r=run("complete-eof-max-"+location,d,"append-once")
    rr=run("complete-eof-max-"+location+"-restart",d)
    check(location+" complete EOF body reserves floor but is not replayed",[e["seq"] for e in r["initial"]]==[41] and r["initialCounter"]==MAX_VALID)
    check(location+" exhausted append neither commits EOF nor mutates any file",r["files"]==r["filesBefore"] and admitted_ids(r)==[41] and r["pipeline"].get("sequenceExhaustedDrops")==1)
    check(location+" restart still distinguishes reserved floor from replayed event",admitted_ids(rr)==[41] and rr["counter"]==MAX_VALID and rr["pipeline"].get("sequenceExhausted") is True)

summary=dict(passed=sum(x["passed"] for x in checks),failed=sum(not x["passed"] for x in checks),checks=checks,
    maxValidSequence=MAX_VALID,platform=sys.platform,uid=os.geteuid(),
    scope="independent public execute and actual admitted snapshot/journal/restart/health; no phone/listener/IPC/Keychain",
    oldR2R3R4AndExhaustionAssertionsUnmodified=True)
(out / "SUMMARY.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
print(json.dumps({k:v for k,v in summary.items() if k!="checks"}),flush=True)
raise SystemExit(1 if summary["failed"] else 0)
