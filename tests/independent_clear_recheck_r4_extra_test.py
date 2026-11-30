"""R4 independent numeric/replay/scan and EOF append probes; old tests untouched.

Build on the unchanged R3 minimal real-production-store fixture, not a model.
Only add owned temp-state cases. No device, listener or real record access.
"""
from pathlib import Path

builder = (Path(__file__).parent / "independent_clear_recheck_r3_extra_test.py").read_text()
builder = builder[:builder.index('source=out / "minimal_fixture.m"')]
exec(compile(builder, str(Path(__file__).resolve()), "exec"))

decoder = r'''
 if([mode isEqual:@"decode"]){
  const char *raw=getenv("DH_R4_SEQUENCE_ROWS");
  NSArray *rows=[NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:raw length:strlen(raw)] options:0 error:NULL];
  NSMutableArray *results=[NSMutableArray new];
  for(id row in rows){uint64_t value=0;BOOL accepted=dh_journal_sequence(row,&value);DHLogEntry *e=dh_entry_from_journal(row);
   id n=[row isKindOfClass:NSDictionary.class]?row[@"s"]:nil;
   [results addObject:@{@"name":row[@"a"],@"sequenceAccepted":@(accepted),@"replayAccepted":@(e!=nil),
    @"sequence":@(value),@"numberDescription":[n description]?:@"nil",@"numberClass":n?NSStringFromClass([n class]):@"nil",
    @"objCType":[n isKindOfClass:NSNumber.class]?@([n objCType]):@"not-number"}];}
  NSData *d=[NSJSONSerialization dataWithJSONObject:results options:NSJSONWritingSortedKeys error:NULL];
  if(!d)return 66;fwrite(d.bytes,1,d.length,stdout);putchar(10);return 0;
 }
'''
shared_sequence_helper = "static BOOL dh_journal_sequence(" in (root / "src/core/log_store.m").read_text()
if not shared_sequence_helper:
    # The prior revision has no shared helper. Do not invent one or emulate the
    # new validator: call its actual old entry decoder; scanner/replay still get
    # separately executed by the owned file cases below.
    decoder = decoder.replace('uint64_t value=0;BOOL accepted=dh_journal_sequence(row,&value);DHLogEntry *e=dh_entry_from_journal(row);',
        'DHLogEntry *e=dh_entry_from_journal(row);uint64_t value=e?e.seq:0;BOOL accepted=e!=nil;')
minimal = minimal.replace(' struct rusage beforeUsage,afterUsage;', decoder + '\n struct rusage beforeUsage,afterUsage;')
minimal = minimal.replace(' r[@"IDs"]=ids(s);', r'''
 if([mode isEqual:@"append-three"]){NSMutableArray *allocated=[NSMutableArray new];
  for(int i=0;i<3;i++){DHLogEntry *e=[DHLogEntry new];e.category=DHCategoryNetwork;
   e.algorithm=[NSString stringWithFormat:@"exhaustion-%d",i];e.operation=@"owned-r4";e.timestamp=@"owned-r4";e.callStack=@"";
   [s append:e];[s flush];[allocated addObject:@(e.seq)];}
  r[@"allocated"]=allocated;
 }
 r[@"IDs"]=ids(s);''')
source = out / "r4_minimal_fixture.m"
binary = out / "r4_minimal_fixture"
source.write_text(minimal)
rows, checks = [], []


def command(label, argv, env=None):
    c = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=120, env=env)
    rows.append(dict(label=label, command=argv, exit=c.returncode, stdout=c.stdout, stderr=c.stderr))
    (out / "COMMANDS.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    print("COMMAND " + label + ": exit=" + str(c.returncode), flush=True)
    return c


def check(name, value, domain="additional-boundary"):
    checks.append(dict(name=name, passed=bool(value), domain=domain))
    (out / "CHECKS.json").write_text(json.dumps(checks, ensure_ascii=False, indent=2))
    print(("PASS " if value else "FAIL ") + name, flush=True)


c = command("compile-r4-minimal", ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra",
    "-Wno-incompatible-pointer-types", "-Wno-deprecated-declarations", "-DDH_DEVICE_SESSIONS=0",
    "-I" + str(root / "src/core"), "-I" + str(root / "src/server"), "-framework", "Foundation",
    str(source), str(root / "src/core/dh_health.c"), "-o", str(binary)])
if c.returncode:
    print(c.stderr)
    raise SystemExit(c.returncode)


def state(name):
    d = out / "state" / name
    d.mkdir(parents=True)
    (d / "decrypt_helper.log").write_bytes(b"owned-original-log\n")
    (d / ".dh_clear_marks.plist").write_bytes(plistlib.dumps({}))
    return d


def row(seq, name="owned"):
    return ('{"s":' + str(seq) + ',"c":0,"m":1,"a":' + json.dumps(name) + ',"o":"owned-r4"}\n').encode()


def hashes(d):
    return {f.name:dict(sha256=hashlib.sha256(f.read_bytes()).hexdigest(), bytes=f.stat().st_size) for f in d.iterdir() if f.is_file()}


def run(name, d, mode="inspect", extra=None):
    c = command(name, [str(binary), str(d), mode], dict(os.environ, DH_LOG_DIR=str(d), **(extra or {})))
    if c.returncode:
        check(name + " process completes", False, "infrastructure")
        return {}
    r = json.loads(c.stdout)
    (out / (name + ".json")).write_text(json.dumps(r, ensure_ascii=False, indent=2))
    return r


valid = [("one", "1"), ("ordinary", "70000"), ("above-double-exact-range", "9007199254740993"), ("above-signed-range", "9223372036854775813")]
invalid = [("zero", "0"), ("negative-one", "-1"), ("negative-ordinary", "-70000"),
    ("true", "true"), ("false", "false"), ("fraction", "42.25"), ("small-fraction", "1e-3"),
    ("wrap-sentinel", "18446744073709551615"), ("uint64-overflow", "18446744073709551616"),
    ("large-overflow", "1e30"), ("string", '"70000"'), ("null", "null"), ("object", "{}")]
observed_numeric_forms = [("integral-double", "42.0"), ("integral-exponent", "7e4"), ("sub-double-precision-fraction", "1.0000000000000001")]
tokens = valid + invalid + observed_numeric_forms
wire = "[" + ",".join('{"s":' + token + ',"a":' + json.dumps(name) + '}' for name, token in tokens) + "]"
decode = run("direct-sequence-and-entry-decode", state("decode"), "decode", {"DH_R4_SEQUENCE_ROWS":wire})
for r in decode:
    name = r["name"]
    if name in dict(valid):
        check(name + " exact positive integer accepted by both production decoders", r["sequenceAccepted"] and r["replayAccepted"] and r["sequence"] == int(dict(valid)[name]), "numeric-validation")
    elif name in dict(invalid):
        check(name + " invalid sequence consistently rejected by both production decoders", not r["sequenceAccepted"] and not r["replayAccepted"], "numeric-validation")

for name, token in valid + invalid:
    for location in ["inside-tail", "outside-tail"]:
        d = state("number-" + name + "-" + location)
        data = row(token, name) + (b"{broken}\n" * 70000 if location == "outside-tail" else b"") + row(42, "safe-anchor")
        (d / "decrypt_helper.journal").write_bytes(data)
        before = hashes(d)
        r = run("number-" + name + "-" + location, d)
        expected = max(42, int(token)) if name in dict(valid) else 42
        expected_ids = sorted({42, int(token)}) if name in dict(valid) and location == "inside-tail" else [42]
        check(name + " " + location + " high-water/replay are consistent", r["initialCounter"] == expected and r["initialIDs"] == expected_ids, "numeric-validation")
        check(name + " " + location + " decoding preserves all bytes", before == hashes(d), "disk-preservation")
        r = run("number-" + name + "-" + location + "-append", d, "append")
        check(name + " " + location + " actual append stays beyond valid floor", r["appendSeq"] == expected + 1, "numeric-validation")

# Inspect and append old partial EOF without altering any original prefix byte;
# all old text/rotated/mark files are controlled fixture objects.
d = state("torn-eof-preserved")
for i in range(1,4): (d / ("decrypt_helper.log." + str(i))).write_bytes(b"owned-rotated-log-" + str(i).encode())
for i in range(1,3): (d / ("decrypt_helper.journal." + str(i))).write_bytes(row(i + 5, "old-segment"))
old = row(41, "anchor") + b'{"s":90000,"a":"torn'
(d / "decrypt_helper.journal").write_bytes(old)
before = hashes(d)
run("torn-eof-read", d)
check("torn EOF read preserves every current/rotated/mark byte", before == hashes(d), "disk-preservation")
r = run("torn-eof-append", d, "append")
new = (d / "decrypt_helper.journal").read_bytes()
other_before = {k:v for k,v in before.items() if k not in {"decrypt_helper.journal", "decrypt_helper.log"}}
check("torn EOF original byte prefix is preserved exactly", new.startswith(old), "disk-preservation")
check("torn EOF append leaves rotated files/marks unchanged and extends active text", {k:v for k,v in hashes(d).items() if k not in {"decrypt_helper.journal", "decrypt_helper.log"}} == other_before and (d / "decrypt_helper.log").read_bytes().startswith(b"owned-original-log\n"), "disk-preservation")
rr = run("torn-eof-restart", d)
check("torn EOF later append recovers after a real restart", r["appendSeq"] == 42 and rr["initialIDs"] == [6,7,41,42] and rr["initialCounter"] == 42)
run("torn-eof-second-append", d, "append")
rr = run("torn-eof-second-restart", d)
check("multiple append sessions preserve original half-line and recover latest seq43", (d / "decrypt_helper.journal").read_bytes().startswith(old) and rr["initialIDs"] == [6,7,41,42,43] and rr["initialCounter"] == 43)

# A crash can remove only the final delimiter of an otherwise valid JSON body.
# If the new separator commits that old body, its identity must not collide with
# the first new append that was assigned while the old body was still ignored.
d = state("complete-json-without-eof-delimiter")
old = row(41, "anchor") + row(42, "old-complete-body-no-newline").rstrip(b"\n")
(d / "decrypt_helper.journal").write_bytes(old)
r = run("complete-json-without-eof-delimiter-append", d, "append")
new = (d / "decrypt_helper.journal").read_bytes()
parsed = []
for line in new.splitlines():
    try:
        item = json.loads(line)
        if isinstance(item, dict): parsed.append(item)
    except (ValueError, TypeError): pass
(out / "complete-json-without-eof-delimiter-archive.json").write_text(json.dumps(parsed, indent=2))
rr = run("complete-json-without-eof-delimiter-restart", d)
check("delimiter-less complete body preserves original bytes and new append recovers", new.startswith(old) and r["appendSeq"] in rr["initialIDs"], "disk-preservation")
identities = {}
for item in parsed: identities.setdefault(item["s"], set()).add(item.get("a"))
check("EOF separator does not commit a different old event with the newly allocated ID", all(len(names) <= 1 for names in identities.values()), "counterexample-complete-body-delimiter")

# A valid accepted positive value at the allocation boundary must never cause
# append to emit a forbidden sentinel or wrap to0 on the next request.
d = state("accepted-positive-near-uint64-limit")
(d / "decrypt_helper.journal").write_bytes(row(18446744073709551614, "accepted-largest-before-sentinel"))
r = run("accepted-positive-near-uint64-limit", d, "append-three")
rr = run("accepted-positive-near-uint64-limit-restart", d)
check("accepted near-limit positive sequence cannot emit sentinel/zero or wrap", all(0 < v < 18446744073709551615 for v in r["allocated"]) and r["allocated"] == sorted(r["allocated"]), "counterexample-sequence-exhaustion")
check("accepted near-limit new records are not rejected by the next production replay", set(r["allocated"]).issubset(set(rr["initialIDs"])), "counterexample-sequence-exhaustion")

cost_observations = []
for size in [1024*1024, 7*1024*1024]:
    d = state("cost-valid-unused-field-" + str(size))
    with (d / "decrypt_helper.journal").open("wb") as f:
        f.write(b'{"s":70000,"unused":"');f.write(b"x"*size);f.write(b'"}\n');f.write(row(42, "tail-anchor"))
    before = hashes(d)
    measurements = [run("cost-valid-unused-field-" + str(size) + "-" + str(i), d) for i in range(3)]
    check("valid long row " + str(size) + " still separates full-scan floor from replay", all(x["initialCounter"] == 70000 and x["initialIDs"] == [42] for x in measurements), "scan-boundary")
    check("valid long row " + str(size) + " never rewrites retained data", before == hashes(d), "disk-preservation")
    cost_observations.append(dict(unusedFieldBytes=size, retainedJournalBytes=(d / "decrypt_helper.journal").stat().st_size, rows=measurements))

summary = dict(passed=sum(x["passed"] for x in checks), failed=sum(not x["passed"] for x in checks),
    checks=checks, numericWireForms=observed_numeric_forms, platform=sys.platform, uid=os.geteuid(),
    validLongRowCostObservations=cost_observations, sharedSequenceHelperPresent=shared_sequence_helper,
    scope="non-root Mac actual sequence validation, replay, full scanner, I/O and append; old R2/R3 assertions unchanged")
(out / "SUMMARY.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2))
print(json.dumps({k:v for k,v in summary.items() if k not in ["checks", "validLongRowCostObservations"]}), flush=True)
raise SystemExit(1 if summary["failed"] else 0)
