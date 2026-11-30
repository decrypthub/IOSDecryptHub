"""Execute actual DHLogStore replacement; never a text-only success assertion."""
from pathlib import Path
import argparse, json, os, subprocess, sys, tempfile

p = argparse.ArgumentParser()
p.add_argument('--artifacts', type=Path)
args = p.parse_args()
if sys.platform != 'darwin':
    print('SKIP: actual Foundation logger test requires macOS; not PASS')
    raise SystemExit(0)
root = Path(__file__).resolve().parent.parent
out = (args.artifacts or Path(tempfile.mkdtemp(prefix='idh-network-payload-'))).resolve()
out.mkdir(parents=True, exist_ok=True)
prefix = (root / 'tests/log_persistence_fixture.m').read_text().split('static void appendEntry(')[0]
prefix = prefix.replace('#import "../src/core/log_store.m"', '#import "' + str(root / 'src/core/log_store.m') + '"')
main = r'''
int main(int argc,const char **argv){@autoreleasepool{
 if(argc!=2)return 64;
 fixtureDocuments=[@(argv[1]) stringByAppendingPathComponent:@"Documents"];
 fixtureSupport=[@(argv[1]) stringByAppendingPathComponent:@"Support"];
 fixtureBundle=@"org.decrypthub.owned.network-payload";
 Method method=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));
 method_setImplementation(method,(IMP)fixtureBundleIdentifier);
 DHLogStore *s=[DHLogStore new];[s flush];
 DHLogEntry *old=[DHLogEntry new];old.category=DHCategoryNetwork;old.algorithm=@"HTTP";old.operation=@"request";
 old.eventContext=@{@"request":@"owned-source-fence"};old.eventPayload=@{@"stream":@{@"state":@"pending",@"bytes":@0}};
 [s append:old];[s flush];
 DHLogEntry *done=[DHLogEntry new];done.category=DHCategoryNetwork;done.algorithm=@"HTTP";done.operation=@"response";
 done.eventContext=@{@"request":@"must-not-replace-original-source"};done.eventPayload=@{@"stream":@{@"state":@"completed",@"bytes":@38}};
 [s replaceNetworkEntry:old with:done];[s flush];
 BOOL completed=[done.eventPayload[@"stream"][@"state"] isEqual:@"completed"];
 BOOL source=[done.eventContext isEqual:old.eventContext];
 BOOL immutable=[old.eventPayload[@"stream"][@"state"] isEqual:@"pending"];
 DHLogEntry *without=[DHLogEntry new];without.category=DHCategoryNetwork;without.algorithm=@"HTTP";without.operation=@"update";
 [s replaceNetworkEntry:done with:without];[s flush];
 BOOL inherited=[without.eventPayload isEqual:done.eventPayload];
 DHLogEntry *empty=[DHLogEntry new];empty.category=DHCategoryNetwork;empty.algorithm=@"HTTP";empty.operation=@"update";empty.eventPayload=@{};
 [s replaceNetworkEntry:without with:empty];[s flush];
 BOOL explicitEmpty=empty.eventPayload!=nil && empty.eventPayload.count==0;
 NSDictionary *r=@{@"checks":@5,@"completedPayloadPreserved":@(completed),@"requestSourceContextPreserved":@(source),
                  @"oldObjectImmutable":@(immutable),@"nilPayloadInherits":@(inherited),@"explicitEmptyPayloadPreserved":@(explicitEmpty)};
 NSData *d=[NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingSortedKeys error:NULL];fwrite(d.bytes,1,d.length,stdout);putchar(10);
 return completed&&source&&immutable&&inherited&&explicitEmpty?0:1;
}}
'''
source, binary = out / 'fixture.m', out / 'fixture'
source.write_text(prefix + main)
commands = [
    ['xcrun', 'clang', '-fobjc-arc', '-fblocks', '-Wall', '-Wextra', '-Wno-incompatible-pointer-types',
     '-DDH_DEVICE_SESSIONS=0', '-I' + str(root / 'src/core'), '-I' + str(root / 'src/server'),
     '-framework', 'Foundation', str(source), str(root / 'src/core/dh_health.c'), '-o', str(binary)],
    [str(binary), str(out / 'owned-state')],
]
rows = []
for command in commands:
    result = subprocess.run(command, capture_output=True, text=True, timeout=60,
                            env={**os.environ, 'DH_LOG_DIR': str(out / 'owned-state/Documents')})
    row = {'command': command, 'input': None, 'stdout': result.stdout, 'stderr': result.stderr, 'exitStatus': result.returncode}
    rows.append(row)
    (out / 'COMMANDS.json').write_text(json.dumps(rows, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(row, ensure_ascii=False), flush=True)
    if result.returncode:
        break
raise SystemExit(rows[-1]['exitStatus'])
