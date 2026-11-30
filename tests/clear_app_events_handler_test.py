"""Real HTTP parser -> device request -> clear_app_events -> real SQLite store.

Extends (does not replace or edit) the existing production service fixture.
Only two fresh test-owned bundle IDs in a new temp database are cleared.
No phone, Agent mutation, installed App, TCP listener, or existing history.
"""
from pathlib import Path
import argparse
import contextlib
import hashlib
import json
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--artifacts", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
out = (args.artifacts or Path(tempfile.mkdtemp(prefix="idh-clear-app-handler-"))).resolve()
out.mkdir(parents=True, exist_ok=True)
if sys.platform != "darwin":
    print("SKIP: real device handler requires macOS Foundation; not PASS")
    raise SystemExit(0)

source = (root / "tests/device_service_test.py").read_text()
marker = " CHECK(controlCalls==0);"
assert source.count(marker) == 1
source = source.replace('#import "ROOT/daemon/idh_device_api.h"', '#import "ROOT/daemon/idh_device_api.h"\n#import "ROOT/daemon/idh_session_store.h"')
injection = r'''
 IDHSessionStore *ownedStore=[service valueForKey:@"store"];CHECK(ownedStore);
 NSString *alpha=@"owned.phase30.clear.alpha",*beta=@"owned.phase30.clear.beta";
 CHECK([ownedStore appSummaryForBundle:alpha][@"count"] && [[ownedStore appSummaryForBundle:alpha][@"count"] intValue]==0);
 CHECK([[ownedStore appSummaryForBundle:beta][@"count"] intValue]==0);
 CHECK(([ownedStore appendEvents:@[@{@"category":@0,@"timeMs":@100,@"seq":@1,@"fixture":@"ALPHA-1"},@{@"category":@8,@"timeMs":@101,@"seq":@2,@"fixture":@"ALPHA-2"}] forBundle:alpha maxPerApp:100]));
 CHECK(([ownedStore appendEvents:@[@{@"category":@6,@"timeMs":@102,@"seq":@3,@"fixture":@"BETA-SENTINEL"}] forBundle:beta maxPerApp:100]));
 NSDictionary *alphaBefore=http(service,queue,@"POST",@"/api/device",request(@"read_app_events",@{@"bundle_id":alpha,@"limit":@10}));
 NSDictionary *betaBefore=http(service,queue,@"POST",@"/api/device",request(@"read_app_events",@{@"bundle_id":beta,@"limit":@10}));
 CHECK([alphaBefore[@"body"][@"data"][@"events"] count]==2 && [betaBefore[@"body"][@"data"][@"events"] count]==1);
 NSMutableArray *invalidClearCalls=[NSMutableArray new];
 for(NSDictionary *input in @[@{},@{@"bundleId":NSNull.null},@{@"bundleId":@7},@{@"bundleId":@""},@{@"bundleId":alpha,@"__unknown":@YES}]){
  NSDictionary *r=http(service,queue,@"POST",@"/api/device",request(@"clear_app_events",input));
  [invalidClearCalls addObject:@{@"arguments":input,@"response":r}];
  CHECK([r[@"body"][@"error"][@"code"] isEqual:@"invalid_arguments"]);
  CHECK([[ownedStore appSummaryForBundle:alpha][@"count"] intValue]==2 && [[ownedStore appSummaryForBundle:beta][@"count"] intValue]==1);
 }
 NSDictionary *cleared=http(service,queue,@"POST",@"/api/device",request(@"clear_app_events",@{@"bundleId":alpha}));
 NSDictionary *alphaAfter=http(service,queue,@"POST",@"/api/device",request(@"read_app_events",@{@"bundle_id":alpha,@"limit":@10}));
 NSDictionary *betaAfter=http(service,queue,@"POST",@"/api/device",request(@"read_app_events",@{@"bundle_id":beta,@"limit":@10}));
 CHECK([cleared[@"body"][@"ok"] boolValue] && [cleared[@"body"][@"data"][@"deleted"] intValue]==2);
 CHECK([alphaAfter[@"body"][@"data"][@"events"] count]==0 && [betaAfter isEqual:betaBefore]);
 NSDictionary *again=[service localDeviceRequest:request(@"clear_app_events",@{@"bundleId":alpha}) executable:manager queue:queue];
 CHECK([again[@"ok"] boolValue] && [again[@"data"][@"deleted"] intValue]==0);
 NSDictionary *report=@{@"operation":@"clear_app_events",@"alphaBefore":alphaBefore,@"betaBefore":betaBefore,@"invalidCalls":invalidClearCalls,@"clearRequest":request(@"clear_app_events",@{@"bundleId":alpha}),@"clearResponse":cleared,@"alphaAfter":alphaAfter,@"betaAfter":betaAfter,@"localRepeat":again,@"alphaCleared":@YES,@"betaByteEquivalentJSONPreserved":@YES,@"invalidRejectedWithoutDeletion":@YES,@"physicalExecution":@"NOT_RUN",@"scope":@"actual production HTTP/socketpair/domain service/SQLite; only fresh temporary store and OS app-control fixture seams"};
 NSData *reportBytes=[NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingSortedKeys error:NULL];fwrite(reportBytes.bytes,1,reportBytes.length,stdout);putchar(10);
'''
source = source.replace(marker, marker + injection)
temp_marker = 'with tempfile.TemporaryDirectory(prefix="idh-device-suite-") as temp:'
assert source.count(temp_marker) == 1
build = out / "build"
build.mkdir()
source = source.replace(temp_marker, "with contextlib.nullcontext(" + repr(str(build)) + ") as temp:")
rows = []
original_run = subprocess.run


def recording_run(command, *positional, **keywords):
    must_check = keywords.pop("check", False)
    p = original_run(command, *positional, **keywords, capture_output=True, text=True)
    row = {"command": command, "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    rows.append(row)
    (out / "COMMANDS.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    print(json.dumps({"command": command, "exit": p.returncode, "stdoutStored": str(out / "COMMANDS.json")}, ensure_ascii=False))
    if p.returncode:
        print(p.stdout)
        print(p.stderr, file=sys.stderr)
    elif p.stdout:
        for line in p.stdout.splitlines():
            try:
                report = json.loads(line)
                if report.get("operation") == "clear_app_events":
                    (out / "RESULT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
                    print(json.dumps({"operation": "clear_app_events", "pass": True, "invalidCalls": len(report["invalidCalls"]), "alphaCleared": report["alphaCleared"], "betaPreserved": report["betaByteEquivalentJSONPreserved"], "physicalExecution": "NOT_RUN"}))
            except json.JSONDecodeError:
                print(line)
    if must_check:
        p.check_returncode()
    return p


subprocess.run = recording_run
try:
    exec(compile(source, str(root / "tests/device_service_test.py"), "exec"), {"__file__": str(root / "tests/device_service_test.py"), "__name__": "__main__", "contextlib": contextlib})
finally:
    subprocess.run = original_run
    (out / "HASHES.json").write_text(json.dumps({str(p.relative_to(out)): {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "bytes": p.stat().st_size} for p in out.rglob("*") if p.is_file() and p.name != "HASHES.json"}, indent=2))
