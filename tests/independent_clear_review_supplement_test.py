"""Supplementary boundary probes; preserve the original independent failure run."""
from pathlib import Path

original = (Path(__file__).parent / "independent_clear_review_test.py").read_text()
needle = '    } else if([mode isEqual:@"append"]) {'
natural = r'''
    } else if([mode isEqual:@"natural-same-ms"]) {
        BOOL found=NO;
        for(int attempt=1;attempt<=256;attempt++) {
            invoke(@{@"category":@"hmac"});
            (void)s.snapshot; // queue fence only; do not replace the production clock
            NSDictionary *marks=[s valueForKey:@"_clearMarks"];
            uint64_t mark=[marks[@(DHCategoryHMAC)] unsignedLongLongValue];
            DHLogEntry *e=entry(@"natural-after-clear",DHCategoryHMAC,0);
            [s append:e]; (void)s.snapshot;
            if(e.timestampMs==mark) {
                found=YES; r[@"attempt"]=@(attempt); r[@"clearMark"]=@(mark);
                r[@"actualProductionTimestampMs"]=@(e.timestampMs); break;
            }
        }
        [s flush]; r[@"naturalSameMs"]=@(found); r[@"afterAppend"]=entries(s);
'''
original = original.replace(needle, natural + needle)
begin = original.index('for label, a in [("default", {})')
end = original.index('hashes = {}', begin)
tests = r'''
for label, a in [("rotated-default", {}), ("rotated-all", {"category": "all"})]:
    d=out / "state" / label
    d.mkdir(parents=True)
    for segment in range(4):
        suffix="" if segment==0 else "."+str(segment)
        (d/("decrypt_helper.log"+suffix)).write_text("owned-history-segment-"+str(segment)+"\n")
    for segment in range(3):
        suffix="" if segment==0 else "."+str(segment)
        event={"s":100*(segment+1),"c":8,"t":"owned-history","m":1,"a":"archived-"+str(segment),"o":"fixture"}
        (d/("decrypt_helper.journal"+suffix)).write_text(json.dumps(event)+"\n")
    r,_=run(label,"matrix",a,state=d)
    check(label+": current and all rotated log/journal files are byte-identical",r.get("filesBefore")==r.get("filesAfter") and len(history(r.get("filesAfter",{})))==7)
    check(label+": all twelve live/restored entries removed, sequence retained",len(r.get("before",[]))==12 and r.get("after")==[] and r.get("afterCounter")==309)
    reload,_=run(label+"-restart","inspect",state=d)
    check(label+": all rotated history remains recoverable",len(reload.get("entries",[]))==12 and reload.get("counter")==309)

r,d=run("natural-same-ms","natural-same-ms")
check("natural boundary: reproduced equal millisecond using production gettimeofday",r.get("naturalSameMs") and r.get("clearMark")==r.get("actualProductionTimestampMs"),"boundary-exercised")
r2,_=run("natural-same-ms-restart","inspect",state=d)
check("natural boundary: new event remains visible after restart",r.get("naturalSameMs") and len(r.get("afterAppend",[]))==1 and len(r2.get("entries",[]))==1,"additional-counterexample")

'''
original = original[:begin] + tests + original[end:]
exec(compile(original, str(Path(__file__).resolve()), "exec"))
