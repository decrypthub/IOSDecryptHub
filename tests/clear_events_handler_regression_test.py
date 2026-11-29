"""Real public execute -> clear_events -> real DHLogStore, in new test-only I/O.

No phone, HTTP listener, existing Documents directory, Keychain, or product
source is modified. The unrelated capture/unwind/discovery seams match the
existing log_persistence fixture. Assertion is the advertised disk-preservation
contract, not the observed implementation. A failure is intentionally retained.
"""
from pathlib import Path
from capability_source import read_capability_source
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--artifacts", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
artifacts = (args.artifacts or Path(tempfile.mkdtemp(prefix="idh-clear-handler-"))).resolve()
artifacts.mkdir(parents=True, exist_ok=True)
if sys.platform != "darwin":
    print("SKIP: real Objective-C handler requires macOS Foundation; not PASS")
    raise SystemExit(0)


def function(text, signature):
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 0
    quoted = escaped = False
    for index in range(brace, len(text)):
        char = text[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise AssertionError(signature)


core = read_capability_source(root)
prefix = (root / "tests/log_persistence_fixture.m").read_text().split("static void appendEntry(")[0]
prefix = prefix.replace('#import "../src/core/log_store.m"', '#import "' + str(root / "src/core/log_store.m") + '"')
fixture = prefix + '\n#import "' + str(root / "src/core/dh_capability_dispatch.h") + '"\n'
fixture += '#import "' + str(root / "src/core/dh_capability_validation.h") + '"\n'
fixture += function(core, "static NSDictionary *tool_ok(") + "\n"
fixture += function(core, "static NSDictionary *tool_err(") + "\n"
fixture += "NSInteger dh_log_category_count(void){return 9;}\n"
fixture += function(core, "static NSInteger category_from_string(") + "\n"
fixture += function(core, "static NSDictionary *tool_clear_events(") + "\n"
fixture += function(core, "NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)") + "\n"
fixture += r'''
static unsigned executions;
static NSDictionary *dispatch_tool_guarded(NSString *name, NSDictionary *arguments){
 executions++;
 if([name isEqualToString:@"clear_events"]) return tool_clear_events(arguments);
 return IDHCapabilityError(@"fixture_unselected_operation",nil);
}
@implementation DHCapabilityDispatcher
'''
fixture += function(core, "+ (NSArray<NSDictionary *> *)operations") + "\n"
fixture += function(core, "+ (NSDictionary *)execute:") + "\n@end\n"
fixture += r'''
static NSMutableArray *calls;
static NSDictionary *invoke(NSDictionary *arguments){
 NSDictionary *result=[DHCapabilityDispatcher execute:@"clear_events" arguments:arguments];
 [calls addObject:@{@"operation":@"clear_events",@"arguments":arguments,@"result":result}];return result;
}
static DHLogEntry *entry(NSString *label,DHCategory category){
 DHLogEntry *e=[DHLogEntry new];e.category=category;e.algorithm=label;e.operation=@"fixture";
 e.timestamp=@"fixture";e.callStack=@"";e.input=[label dataUsingEncoding:NSUTF8StringEncoding];return e;
}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=2)return 64;NSString *base=@(argv[1]);fixtureDocuments=[base stringByAppendingPathComponent:@"Documents"];
 fixtureSupport=[base stringByAppendingPathComponent:@"Application Support"];fixtureBundle=@"owned.phase30.handler";
 [[NSFileManager defaultManager] createDirectoryAtPath:fixtureDocuments withIntermediateDirectories:YES attributes:nil error:NULL];
 [[NSFileManager defaultManager] createDirectoryAtPath:fixtureSupport withIntermediateDirectories:YES attributes:nil error:NULL];
 setenv("DH_LOG_DIR",fixtureDocuments.fileSystemRepresentation,1);
 Method bundle=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(bundle,(IMP)fixtureBundleIdentifier);
 calls=[NSMutableArray new];DHLogStore *s=DHLogStore.shared;
 [s append:entry(@"OWNED-A",DHCategoryDigest)];[s append:entry(@"OWNED-B",DHCategoryOther)];[s flush];
 NSString *log=s.logFilePath,*journal=s.journalFilePath;NSData *logBefore=[NSData dataWithContentsOfFile:log],*journalBefore=[NSData dataWithContentsOfFile:journal];
 [logBefore writeToFile:[base stringByAppendingPathComponent:@"log.before"] atomically:YES];
 [journalBefore writeToFile:[base stringByAppendingPathComponent:@"journal.before"] atomically:YES];
 NSUInteger before=s.snapshot.count;
 NSDictionary *bad=invoke(@{@"category":@4});BOOL badRejected=[bad[@"error"][@"code"] isEqual:@"invalid_arguments"] && executions==0 && s.snapshot.count==before;
 NSDictionary *category=invoke(@{@"category":@"other"});NSUInteger categoryCount=s.snapshot.count;
 BOOL categoryPreserved=[category[@"ok"] boolValue] && categoryCount==1 && [[NSData dataWithContentsOfFile:log] isEqual:logBefore] && [[NSData dataWithContentsOfFile:journal] isEqual:journalBefore];
 NSDictionary *all=invoke(@{@"category":@"all"});NSUInteger after=s.snapshot.count;
 NSData *logAfter=[NSData dataWithContentsOfFile:log],*journalAfter=[NSData dataWithContentsOfFile:journal];
 if(logAfter)[logAfter writeToFile:[base stringByAppendingPathComponent:@"log.after"] atomically:YES];
 if(journalAfter)[journalAfter writeToFile:[base stringByAppendingPathComponent:@"journal.after"] atomically:YES];
 BOOL diskUnchanged=[logAfter isEqual:logBefore] && [journalAfter isEqual:journalBefore];
 NSDictionary *out=@{@"calls":calls,@"beforeCount":@(before),@"categoryCount":@(categoryCount),@"afterCount":@(after),
  @"invalidRejectedBeforeHandler":@(badRejected),@"categoryOnlyPreservesDisk":@(categoryPreserved),
  @"allSuccessful":@([all[@"ok"] boolValue]),@"contractDiskUnchanged":@(diskUnchanged),
  @"logExistsAfter":@(logAfter!=nil),@"journalExistsAfter":@(journalAfter!=nil),
  @"logPath":log,@"journalPath":journal,@"stateDirectory":base,@"executions":@(executions),@"seqAfter":@([s totalCount])};
 NSData *data=[NSJSONSerialization dataWithJSONObject:out options:NSJSONWritingSortedKeys error:NULL];fwrite(data.bytes,1,data.length,stdout);putchar(10);
 return badRejected && categoryPreserved && [all[@"ok"] boolValue] && after==0 && diskUnchanged?0:1;
}}
'''
source = artifacts / "fixture.m"
binary = artifacts / "fixture"
source.write_text(fixture)
command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra",
           "-Wno-incompatible-pointer-types", "-DDH_DEVICE_SESSIONS=0",
           "-I" + str(root / "src/core"), "-I" + str(root / "src/server"),
           "-framework", "Foundation", str(source), str(root / "src/core/dh_health.c"), "-o", str(binary)]
rows = []
for label, cmd in [("compile", command), ("run", [str(binary), str(artifacts / "state")])]:
    completed = subprocess.run(cmd, text=True, capture_output=True, timeout=60, env={**os.environ, "DH_LOG_DIR": str(artifacts / "state/Documents")})
    row = {"label": label, "command": cmd, "exit": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr}
    rows.append(row)
    print(json.dumps(row, ensure_ascii=False))
    (artifacts / "COMMANDS.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    if completed.returncode:
        break
files = {}
for file in (artifacts / "state").glob("*before"):
    files[file.name] = {"sha256": hashlib.sha256(file.read_bytes()).hexdigest(), "bytes": file.stat().st_size}
for file in (artifacts / "state").glob("*after"):
    files[file.name] = {"sha256": hashlib.sha256(file.read_bytes()).hexdigest(), "bytes": file.stat().st_size}
(artifacts / "SNAPSHOT_HASHES.json").write_text(json.dumps(files, indent=2))
raise SystemExit(rows[-1]["exit"])
