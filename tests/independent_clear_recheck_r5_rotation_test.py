"""Separate final response-content probe; old 95 checks remain unchanged."""
from pathlib import Path

builder=(Path(__file__).parent / "independent_clear_recheck_r5_supplement_test.py").read_text()
builder=builder[:builder.index('c=command("compile-independent-r5"')]
exec(compile(builder,str(Path(__file__).resolve()),"exec"))

# Exercise the real production rollover, with only its test-owned threshold
# reduced. The first completed response goes to .1; the second stays current.
old='DHLogEntry *first=response(old.algorithm,@"first-owned-response");'
assert old in fixture
fixture=fixture.replace(old,'[s setValue:@1 forKey:@"_journalMaxBytes"];'+old)
old='[s replaceNetworkEntry:old with:first];[s flush];'
assert old in fixture
fixture=fixture.replace(old,old+'[s setValue:@(8*1024*1024) forKey:@"_journalMaxBytes"];')
source=out / "rotation_fixture.m"
binary=out / "rotation_fixture"
source.write_text(fixture)
c=command("compile-r5-real-rotation",["xcrun","clang","-fobjc-arc","-fblocks","-Wall","-Wextra",
    "-Wno-incompatible-pointer-types","-Wno-deprecated-declarations","-DDH_DEVICE_SESSIONS=0",
    "-I"+str(root / "src/core"),"-I"+str(root / "src/server"),"-framework","Foundation",
    str(source),str(root / "src/core/dh_health.c"),"-o",str(binary)])
if c.returncode:
    print(c.stderr);raise SystemExit(c.returncode)

MAX_VALID=18446744073709551614
d=out / "state" / "network-rotation";d.mkdir(parents=True)
(d / "decrypt_helper.log").write_bytes(b"owned-rotation-original\n")
(d / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({}))
seed=dict(s=MAX_VALID,c=6,m=1,a="owned-network",o="request")
(d / "decrypt_helper.journal").write_bytes((json.dumps(seed)+"\n").encode())


def run(name,mode):
    c=command(name,[str(binary),mode,str(d),"{}"],dict(os.environ,DH_LOG_DIR=str(d)))
    if c.returncode:
        check(name+" process executed",False,"infrastructure");return {}
    r=json.loads(c.stdout);(out / (name+".json")).write_text(json.dumps(r,indent=2));return r


r=run("real-response-rollover","existing-responses")
rr=run("real-response-rollover-restart","inspect")
check("probe actually crosses production journal rollover","decrypt_helper.journal.1" in r["filesBeforeClear"] and len(r["responseJournal"])==3,"boundary-exercised")
check("both existing response updates are accepted with latest real payload",r["afterResponses"][0]["output"]=="second-owned-response" and r["responseSeqs"]==[MAX_VALID,MAX_VALID] and r["responsePipeline"].get("sequenceExhaustedDrops")==0)
check("no invalid sequence is persisted during rollover or refused late append",r["counter"]==MAX_VALID and all(1<=x["s"]<=MAX_VALID for x in r["journal"]))
check("public clear plus capacity refusal changes no response archive bytes",r["filesBeforeClear"]==r["filesAfterClear"]==r["files"] and r["pipeline"].get("sequenceExhaustedDrops")==1)
check("restart retains archive floor and existing network identity",rr["counter"]==MAX_VALID and [x["seq"] for x in rr["entries"]]==[MAX_VALID])
check("restart preserves newest accepted response across rotated segments",rr["payloads"][0]["output"]=="second-owned-response","counterexample-rotated-response-content")
summary=dict(passed=sum(x["passed"] for x in checks),failed=sum(not x["passed"] for x in checks),checks=checks,
    platform=sys.platform,uid=os.geteuid(),testOnlyJournalThreshold=1,
    scope="actual production replacement/rollover/replay; existing identity content, no phone/listener/real records")
(out / "SUMMARY.json").write_text(json.dumps(summary,indent=2))
print(json.dumps({k:v for k,v in summary.items() if k!="checks"}),flush=True)
raise SystemExit(1 if summary["failed"] else 0)
