"""Independent R3 malformed-tail, replay-budget and startup-cost probes.

The previous R2 runner and its 123 assertions remain byte-identical. This file
uses its production-function builder, but runs new checks in new own directories.
The minimal cost probe does not read/hash/serialize whole journals in the child.
"""
from pathlib import Path

builder = (Path(__file__).parent / "independent_clear_recheck_r2_test.py").read_text()
builder = builder[:builder.index('(out / "fixture.m").write_text(fixture)')]
exec(compile(builder, str(Path(__file__).resolve()), "exec"))

import time
import plistlib
import statistics

minimal = prefix + cat[cat.index("static const char *kCategoryNames[]"):cat.index("void dh_net_split_detail(")]
minimal += r'''
#include <sys/resource.h>
#include <time.h>
static uint64_t tick(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t rssBytes(void){mach_task_basic_info_data_t i;mach_msg_type_number_t n=MACH_TASK_BASIC_INFO_COUNT;
 return task_info(mach_task_self(),MACH_TASK_BASIC_INFO,(task_info_t)&i,&n)==KERN_SUCCESS?i.resident_size:0;}
static NSArray *ids(DHLogStore *s){NSMutableArray *r=[NSMutableArray new];for(DHLogEntry *e in s.snapshot)[r addObject:@(e.seq)];return r;}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=3)return 64;NSString *dir=@(argv[1]),*mode=@(argv[2]);
 fixtureDocuments=dir;fixtureSupport=[dir stringByAppendingPathComponent:@"Support"];fixtureBundle=@"owned.independent.r3";
 Method m=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(m,(IMP)fixtureBundleIdentifier);
 struct rusage beforeUsage,afterUsage;getrusage(RUSAGE_SELF,&beforeUsage);uint64_t rssBefore=rssBytes(),begin=tick();
 DHLogStore *s=[DHLogStore new];NSArray *initial=ids(s);uint64_t initialCounter=s.totalCount;
 uint64_t elapsed=tick()-begin,rssAfter=rssBytes();getrusage(RUSAGE_SELF,&afterUsage);
 NSMutableDictionary *r=[@{@"initialIDs":initial,@"initialCounter":@(initialCounter),@"restoreNanoseconds":@(elapsed),
  @"rssBytesBefore":@(rssBefore),@"rssBytesAfter":@(rssAfter),@"ruMaxRSSRaw":@(afterUsage.ru_maxrss),
  @"cpuUserMicroseconds":@((afterUsage.ru_utime.tv_sec-beforeUsage.ru_utime.tv_sec)*1000000LL+afterUsage.ru_utime.tv_usec-beforeUsage.ru_utime.tv_usec),
  @"cpuSystemMicroseconds":@((afterUsage.ru_stime.tv_sec-beforeUsage.ru_stime.tv_sec)*1000000LL+afterUsage.ru_stime.tv_usec-beforeUsage.ru_stime.tv_usec)} mutableCopy];
 if([mode isEqual:@"append"]){DHLogEntry *e=[DHLogEntry new];e.category=DHCategoryNetwork;e.algorithm=@"after-corruption";
  e.operation=@"owned-r3";e.timestamp=@"owned-r3";e.callStack=@"";[s append:e];[s flush];r[@"appendSeq"]=@(e.seq);}
 r[@"IDs"]=ids(s);r[@"counter"]=@(s.totalCount);r[@"pipeline"]=s.pipelineStats;
 NSData *data=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:NULL];if(!data)return 66;
 fwrite(data.bytes,1,data.length,stdout);putchar(10);return 0;
}}
'''
source=out / "minimal_fixture.m"
source.write_text(minimal)
binary=out / "minimal_fixture"
rows, checks, measurements=[], [], []


def command(label, argv, env=None):
    started=time.perf_counter()
    c=subprocess.run(argv,cwd=root,capture_output=True,text=True,timeout=120,env=env)
    row=dict(label=label,command=argv,exit=c.returncode,stdout=c.stdout,stderr=c.stderr,
             wallSeconds=time.perf_counter()-started)
    rows.append(row)
    (out / "COMMANDS.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2))
    print("COMMAND "+label+": exit="+str(c.returncode),flush=True)
    return c


def check(name, value, domain="additional-boundary"):
    checks.append(dict(name=name,passed=bool(value),domain=domain))
    (out / "CHECKS.json").write_text(json.dumps(checks,ensure_ascii=False,indent=2))
    print(("PASS " if value else "FAIL ")+name,flush=True)


c=command("compile-minimal",["xcrun","clang","-fobjc-arc","-fblocks","-Wall","-Wextra",
    "-Wno-incompatible-pointer-types","-Wno-deprecated-declarations","-DDH_DEVICE_SESSIONS=0",
    "-I"+str(root / "src/core"),"-I"+str(root / "src/server"),"-framework","Foundation",
    str(source),str(root / "src/core/dh_health.c"),"-o",str(binary)])
if c.returncode:
    print(c.stderr)
    raise SystemExit(c.returncode)


def state(name):
    directory=out / "state" / name
    directory.mkdir(parents=True)
    (directory / "decrypt_helper.log").write_text("owned preserved text\n")
    (directory / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({}))
    return directory


def journal_row(seq,name="owned",category=0):
    return (json.dumps(dict(s=seq,c=category,t="owned",m=1,a=name,o="owned-r3"),separators=(",",":"))+"\n").encode()


def run(name,directory,mode="inspect"):
    c=command(name,[str(binary),str(directory),mode],dict(os.environ,DH_LOG_DIR=str(directory)))
    if c.returncode:
        check(name+" process completes",False,"infrastructure")
        return {}
    r=json.loads(c.stdout)
    (out / (name+".json")).write_text(json.dumps(r,ensure_ascii=False,indent=2))
    return r


def hashes(directory):
    result={}
    for f in directory.iterdir():
        if f.is_file():
            h=hashlib.sha256()
            with f.open("rb") as stream:
                for block in iter(lambda:stream.read(65536),b""):h.update(block)
            result[f.name]=dict(sha256=h.hexdigest(),bytes=f.stat().st_size)
    return result


# The newest segment alone reaches the 1000-event budget. A higher valid seq is
# only in an old segment outside its last 512KiB, so replay must NOT expand to it.
d=state("budget-old-segment")
(d / "decrypt_helper.journal").write_bytes(b"".join(journal_row(i) for i in range(1,1101)))
(d / "decrypt_helper.journal.1").write_bytes(journal_row(55000,"old-one"))
(d / "decrypt_helper.journal.2").write_bytes(journal_row(60000,"old-two")+b"{broken}\n"*70000)
before=hashes(d)
r=run("budget-old-segment",d)
check("all retained segments establish seq60000 even after replay budget is full",r.get("initialCounter")==60000)
check("event replay remains exactly 1000 without importing old high seq into view",r.get("initialIDs")==list(range(101,1101)),"replay-budget")
check("read-only recovery leaves log, all journal segments and marks byte-identical",before==hashes(d),"disk-preservation")
r=run("budget-old-segment-append",d,"append")
check("next append advances beyond all retained segment high-water",r.get("appendSeq")==60001)

d=state("budget-all-hidden")
(d / "decrypt_helper.journal").write_bytes(b"".join(journal_row(i) for i in range(1,1101)))
(d / "decrypt_helper.journal.2").write_bytes(journal_row(60000)+b"{broken}\n"*70000)
(d / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({str(i):2 for i in range(9)}))
before=hashes(d)
r=run("budget-all-hidden",d)
check("all-visible-hidden still reserves seq60000",r.get("initialIDs")==[] and r.get("initialCounter")==60000)
check("existing persistent marks are not rewritten by the new scan",before==hashes(d),"disk-preservation")
r=run("budget-all-hidden-append",d,"append")
check("hidden old journal high-water still allocates60001",r.get("appendSeq")==60001)

d=state("corrupt-complete-and-truncated")
(d / "decrypt_helper.journal").write_bytes(journal_row(41)+b'{"s":90000,\n'+b'["s",99999]\n'+
    b'{"s":"99999"}\n'+journal_row(42)+b'{"s":777777,"a":"torn')
before=hashes(d)
r=run("corrupt-complete-and-truncated",d)
check("malformed complete and truncated EOF rows do not hide subsequent valid rows",r.get("initialIDs")==[41,42] and r.get("initialCounter")==42)
check("corrupt/truncated read never repairs, deletes or rewrites original bytes",before==hashes(d),"disk-preservation")

# Extra counterexample: negative sequence is a structurally JSON-valid corrupted
# scalar. It is outside the replay window; do not weaken the expected next ID.
d=state("negative-seq-before-tail")
(d / "decrypt_helper.journal").write_bytes(b'{"s":-1,"a":"corrupted-sequence"}\n'+b"{broken}\n"*70000+journal_row(42))
r=run("negative-seq-before-tail",d,"append")
check("corrupt negative seq outside replay window cannot poison counter or wrap next seq",r.get("initialCounter")==42 and r.get("appendSeq")==43,"counterexample-negative-sequence")

# A torn final line must not absorb the first subsequent real append into an
# invalid combined line. The append and the following restart use production I/O.
d=state("append-after-torn-eof")
(d / "decrypt_helper.journal").write_bytes(journal_row(41)+b'{"s":90000,"a":"torn')
r=run("append-after-torn-eof",d,"append")
check("first append after torn EOF is initially visible as seq42",r.get("initialCounter")==41 and r.get("appendSeq")==42 and r.get("IDs")==[41,42])
r2=run("append-after-torn-eof-restart",d)
check("first append after torn EOF remains recoverable on the next restart",r2.get("initialIDs")==[41,42] and r2.get("initialCounter")==42,"counterexample-torn-tail-append")

# Cost measurements are observations, not a new or relaxed acceptance standard.
# All byte counts are <= the normal total retained 3*8MiB, except no large
# process output or per-run full-file hashing occurs inside the measured child.
for name,segments,target_bytes,kind in [("empty",1,0,"small"),("eight-mib-small-rows",1,8*1024*1024-1024,"small"),
    ("twentyfour-mib-small-rows",3,8*1024*1024-1024,"small"),("long-corrupt-row",1,7*1024*1024,"long")]:
    d=state("cost-"+name)
    row=journal_row(42,"cost-row")
    for segment in range(segments):
        suffix="" if segment==0 else "."+str(segment)
        with (d / ("decrypt_helper.journal"+suffix)).open("wb") as f:
            if kind=="long":
                f.write(b'{"a":"');f.write(b"x"*target_bytes);f.write(b"\n");f.write(row)
            else:
                block=row*min(1024,target_bytes//len(row))
                while block and f.tell()+len(block)<=target_bytes:f.write(block)
                while f.tell()+len(row)<=target_bytes:f.write(row)
    size=sum(f.stat().st_size for f in d.glob("decrypt_helper.journal*"))
    before=hashes(d)
    results=[]
    for iteration in range(3):results.append(run("cost-"+name+"-"+str(iteration+1),d))
    check("cost-"+name+" does not expand event replay beyond1000",all(len(r.get("initialIDs",[]))<=1000 for r in results),"replay-budget")
    check("cost-"+name+" leaves every retained byte unchanged",before==hashes(d),"disk-preservation")
    measurements.append(dict(name=name,retainedJournalBytes=size,rows=results,
        restoreMedianNanoseconds=statistics.median(r["restoreNanoseconds"] for r in results),
        rssAfterMedianBytes=statistics.median(r["rssBytesAfter"] for r in results),
        peakRSSRawMedian=statistics.median(r["ruMaxRSSRaw"] for r in results)))

summary=dict(passed=sum(c["passed"] for c in checks),failed=sum(not c["passed"] for c in checks),
    checks=checks,measurements=measurements,platform=sys.platform,uid=os.geteuid(),
    budget_constants={"kJournalTailBytes":512*1024,"kJournalRestoreMaxEvents":1000,"kJournalRotatedBackups":2},
    scope="non-root Mac production store I/O and minimal measured first snapshot; no device/listener/Keychain")
(out / "SUMMARY.json").write_text(json.dumps(summary,ensure_ascii=False,indent=2))
print(json.dumps({k:v for k,v in summary.items() if k not in ["checks","measurements"]}),flush=True)
raise SystemExit(1 if summary["failed"] else 0)
