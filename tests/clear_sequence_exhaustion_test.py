"""Supplement: accepted/persisted IDs and observable finite-capacity refusal.

The frozen R4 probe records e.seq even when an event was rejected; its two raw
allocation-list assertions remain unchanged and FAIL for default-zero objects.
This stricter supplement inspects actual snapshot, journal, restart and health,
not those unaccepted input objects. No old assertion/report is rewritten.
"""
from pathlib import Path

builder = (Path(__file__).parent / 'independent_clear_recheck_r4_extra_test.py').read_text()
prefix = builder[:builder.index('c = command("compile-r4-minimal"')]
helpers = builder[builder.index('def state(name):'):builder.index('valid = [("one",')]
exec(compile(prefix + '\n' + helpers, str(Path(__file__).resolve()), 'exec'))
minimal = minimal.replace(' r[@"IDs"]=ids(s);', r'''
 if([mode isEqual:@"late-response-missing"] || [mode isEqual:@"late-response-existing"]){
  DHLogEntry *old=[mode isEqual:@"late-response-existing"]?s.snapshot.lastObject:[DHLogEntry new];
  DHLogEntry *fresh=[DHLogEntry new];fresh.category=DHCategoryNetwork;fresh.algorithm=old.algorithm?:@"owned-missing";
  fresh.operation=@"response";fresh.timestamp=@"owned-r5";fresh.callStack=@"";
  [s replaceNetworkEntry:old with:fresh];[s flush];r[@"responseInputSeq"]=@(fresh.seq);
 }
 r[@"IDs"]=ids(s);''')
source = out / 'r5_fixture.m'
binary = out / 'r5_fixture'
source.write_text(minimal)
c = command('compile-r5-real-store', ['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra',
    '-Wno-incompatible-pointer-types','-Wno-deprecated-declarations','-DDH_DEVICE_SESSIONS=0',
    '-I'+str(root/'src/core'),'-I'+str(root/'src/server'),'-framework','Foundation',
    str(source),str(root/'src/core/dh_health.c'),'-o',str(binary)])
if c.returncode:
    print(c.stderr)
    raise SystemExit(c.returncode)

MAX_VALID = 18446744073709551614
d = state('normal')
r = run('normal-three',d,'append-three')
check('ordinary accepted IDs remain1,2,3',r['IDs']==[1,2,3] and r['counter']==3)
check('ordinary pipeline reports no exhaustion',r['pipeline'].get('sequenceExhausted') is False and r['pipeline'].get('sequenceError') is None and r['pipeline'].get('sequenceExhaustedDrops')==0)

d = state('complete-json-no-delimiter')
old = row(41,'anchor')+row(42,'complete-old-body').rstrip(b'\n')
(d/'decrypt_helper.journal').write_bytes(old)
before = hashes(d)
r = run('complete-eof-read',d)
check('complete EOF body reserves42 without entering event replay',r['initialCounter']==42 and r['initialIDs']==[41])
check('read-only scan preserves all EOF bytes',before==hashes(d))
r = run('complete-eof-append',d,'append')
rr = run('complete-eof-restart',d)
check('first new event allocates43, never old42',r['appendSeq']==43 and r['counter']==43)
check('old body and new event recover as distinct IDs41,42,43',rr['initialIDs']==[41,42,43] and rr['initialCounter']==43)
check('append keeps original byte prefix', (d/'decrypt_helper.journal').read_bytes().startswith(old))

d = state('full-capacity')
(d/'decrypt_helper.journal').write_bytes(row(MAX_VALID,'owned-capacity-floor'))
before = hashes(d)
r = run('exhausted-three-inputs',d,'append-three')
rr = run('exhausted-real-restart',d)
check('accepted largest valid floor is retained without reset',r['initialCounter']==MAX_VALID and r['counter']==MAX_VALID and r['IDs']==[MAX_VALID])
check('no rejected input object becomes a stored zero/sentinel/wrapped event',r['IDs']==rr['initialIDs']==[MAX_VALID] and 0 not in r['IDs'] and 18446744073709551615 not in r['IDs'])
check('three rejected inputs are explicitly counted',r['pipeline'].get('sequenceExhaustedDrops')==3 and r['pipeline']['dropped']==3 and r['pipeline']['droppedByCategory'].get('net')==3)
check('exhaustion exposes typed error, not a success/reset',r['pipeline'].get('sequenceExhausted') is True and r['pipeline'].get('sequenceError')=='sequence_exhausted')
check('exhausted rejection drains pending queue',r['pipeline']['pending']==0)
check('rejected inputs write no text/journal/mark bytes',before==hashes(d))
check('real restart retains exhausted floor and typed capacity status',rr['counter']==MAX_VALID and rr['pipeline'].get('sequenceExhausted') is True and rr['pipeline'].get('sequenceError')=='sequence_exhausted')

d = state('one-slot-left')
(d/'decrypt_helper.journal').write_bytes(row(MAX_VALID-1,'owned-penultimate'))
r = run('one-accepted-two-rejected',d,'append-three')
rr = run('one-slot-real-restart',d)
check('one remaining ID accepted exactly once',r['IDs']==[MAX_VALID-1,MAX_VALID] and r['counter']==MAX_VALID)
check('only two exhausted inputs counted',r['pipeline'].get('sequenceExhaustedDrops')==2 and r['pipeline']['dropped']==2)
check('every accepted actual event survives replay',rr['initialIDs']==r['IDs'] and rr['counter']==MAX_VALID)

d = state('late-response-missing')
(d/'decrypt_helper.journal').write_bytes(row(MAX_VALID,'owned-floor'))
before=hashes(d)
r=run('late-response-requires-new-id',d,'late-response-missing')
check('evicted-request fallback cannot wrap allocation',r['counter']==MAX_VALID and r['IDs']==[MAX_VALID] and r['pipeline'].get('sequenceExhaustedDrops')==1)
check('rejected late response changes no persistent bytes',before==hashes(d) and r['pipeline']['pending']==0)

d = state('late-response-existing')
line=json.loads(row(MAX_VALID,'owned-network').decode());line['c']=6
(d/'decrypt_helper.journal').write_bytes((json.dumps(line)+'\n').encode())
r=run('late-response-updates-existing-identity',d,'late-response-existing')
rr=run('late-response-existing-restart',d)
check('response may still update an existing network identity at capacity',r['responseInputSeq']==MAX_VALID and r['IDs']==[MAX_VALID] and r['counter']==MAX_VALID)
check('existing identity update does not consume/drop a new ID',r['pipeline'].get('sequenceExhaustedDrops')==0 and r['pipeline']['dropped']==0 and rr['initialIDs']==[MAX_VALID])

summary={'passed':sum(x['passed'] for x in checks),'failed':sum(not x['passed'] for x in checks),
    'platform':sys.platform,'uid':os.geteuid(),'maxValidSequence':MAX_VALID,
    'scope':'non-root Mac actual production store/append/replacement/replay/health and owned disk; no phone/IPC/Keychain',
    'oldR4AllocationAssertionsUnmodified':True,'checks':checks}
(out/'SUMMARY.json').write_text(json.dumps(summary,indent=2))
print(json.dumps({k:v for k,v in summary.items() if k!='checks'}),flush=True)
raise SystemExit(1 if summary['failed'] else 0)
