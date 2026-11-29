"""Execute production state, policy, bridge, sanitizer and generated JS.

Foundation + a fake incoming WKScriptMessage test the native callback; Node VM
tests the exact generated script. Neither substitutes for physical WebContent QA.
"""
from pathlib import Path
import re
import shutil
import subprocess
import sys

if sys.platform != 'darwin':
    print('SKIP: WebKit bridge fixture requires macOS Foundation')
    raise SystemExit(0)
root = Path(__file__).resolve().parent.parent
text = (root / 'src/hooks/behavior/hook_webkit.m').read_text(encoding='utf-8')
start = text.index('static _Atomic int g_dh_wk_probe_enabled')
end = text.index(';', text.index('static NSRecursiveLock *g_dh_wk_probe_lock', start)) + 1
globals_source = text[start:end]
start = text.index('static void dh_wk_probe_ensure_lock(void)')
state_source = text[start:text.index('static NSString *dh_wk_url_of', start)]
start = text.index('static BOOL dh_wk_probe_host_matches')
bridge_source = text[start:text.index('static _Thread_local int g_dh_wk_probe_installing', start)]
start = text.index('static NSString *dh_wk_probe_js(void)')
script_source = text[start:text.index('static void dh_wk_probe_install_configuration', start)]
name_source = re.search(r'static NSString \*const kDHWKProbeName = @"[^"]+";', text).group()
prefix = '''#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdio.h>
static NSMutableArray *logged;
static void dh_wk_log_algo(__unused NSString *a, __unused NSString *o, __unused NSString *d, id body) { [logged addObject:body]; }
'''
main = r'''
static NSDictionary *config(BOOL on, NSArray *allow, NSArray *deny) {
 return @{@"enabled":@(on),@"redact":@YES,@"allow":allow,@"deny":deny};
}
static void send(NSString *url) {
 NSDictionary *payload=@{@"url":url,@"kind":@"fetch.request",@"headers":@{@"Authorization":@"OWN_FIXTURE"}};
 [[DHWKProbeBridge shared] userContentController:nil didReceiveScriptMessage:@{@"name":kDHWKProbeName,@"body":payload}];
}
int main(int argc, const char **argv) { @autoreleasepool {
 if(argc!=2)return 2;logged=[NSMutableArray new];dh_webkit_probe_reset();
 send(@"http://allowed.fixture/echo");BOOL defaultOff=logged.count==0;
 [logged removeAllObjects];dh_webkit_probe_set_config(config(YES,@[],@[]));send(@"http://allowed.fixture/echo");
 BOOL on=logged.count==1;BOOL redacted=[logged.lastObject[@"headers"][@"Authorization"] isEqual:@"<redacted>"];
 dh_webkit_probe_set_config(config(NO,@[],@[]));NSUInteger before=logged.count;send(@"http://allowed.fixture/echo");BOOL stopped=logged.count==before;
 dh_webkit_probe_set_config(config(YES,@[@"allowed.fixture"],@[@"private.allowed.fixture"]));
 before=logged.count;send(@"http://private.allowed.fixture/echo");send(@"http://outside.fixture/echo");BOOL filtered=logged.count==before;
 send(@"http://allowed.fixture/echo");BOOL allowed=logged.count==before+1;
 dh_webkit_probe_set_config(config(YES,@[@"outside.fixture"],@[]));before=logged.count;send(@"http://outside.fixture/echo");BOOL updated=logged.count==before+1;
 dh_webkit_probe_reset();before=logged.count;send(@"http://outside.fixture/echo");BOOL reset=logged.count==before;
 // Generate under a deliberately obsolete policy; the receiving native bridge
 // is authoritative when this already-installed script reports later.
 dh_webkit_probe_set_config(config(YES,@[@"blocked.fixture"],@[]));
 if(![dh_wk_probe_js() writeToFile:@(argv[1]) atomically:YES encoding:NSUTF8StringEncoding error:NULL])return 3;
 NSDictionary *facts=@{@"defaultOffDrops":@(defaultOff),@"enabledReports":@(on),@"redaction":@(redacted),@"stopDropsExistingMessages":@(stopped),@"allowDeny":@(filtered&&allowed),@"updatedPolicy":@(updated),@"resetDrops":@(reset)};
 NSData *data=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];fwrite(data.bytes,1,data.length,stdout);putchar(10);
 return defaultOff&&on&&redacted&&stopped&&filtered&&allowed&&updated&&reset?0:1;
}}
'''
build = root / 'build'
build.mkdir(exist_ok=True)
source = build / 'webkit_probe_bridge_test.m'
source.write_text(prefix + name_source + globals_source + state_source + bridge_source + script_source + main, encoding='utf-8')
binary = build / 'webkit_probe_bridge_test'
subprocess.run(['xcrun', 'clang', '-fobjc-arc', '-fblocks', '-Wall', '-Wextra',
                '-Wno-incompatible-pointer-types', '-framework', 'Foundation', str(source), '-o', str(binary)], check=True)
native = subprocess.run([str(binary), str(build / 'webkit_probe_generated.js')])
node = shutil.which('node')
if node:
    javascript = subprocess.run([node, str(root / 'tests/webkit_probe_js_test.mjs'), str(build / 'webkit_probe_generated.js')])
    raise SystemExit(1 if native.returncode or javascript.returncode else 0)
print('SKIP: production-generated JS VM case requires Node.js; native bridge case ran above')
raise SystemExit(native.returncode)
