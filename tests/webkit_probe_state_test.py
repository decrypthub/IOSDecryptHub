"""Compile the exact production task-state functions without mocking Foundation or WebKit hooks.
This checks task state/validation/reset only, NOT WebView injection or network capture.
"""
from pathlib import Path
import subprocess,sys
if sys.platform!='darwin':print('SKIP: Foundation fixture requires macOS');raise SystemExit(0)
root=Path(__file__).resolve().parent.parent;text=(root/'src/hooks/behavior/hook_webkit.m').read_text()
assert '.dh_webkit_probe.conf' not in text and 'getenv(' not in text
start=text.index('static _Atomic int g_dh_wk_probe_enabled');end=text.index('static NSRecursiveLock *g_dh_wk_probe_lock',start);end=text.index(';',end)+1
globals=text[start:end];start=text.index('static void dh_wk_probe_ensure_lock(void)');end=text.index('static NSString *dh_wk_url_of',start);production=text[start:end]
main=r"""
static NSMutableDictionary *clone(id v){NSData *d=[NSJSONSerialization dataWithJSONObject:v options:0 error:NULL];return [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:NULL];}
int main(void){@autoreleasepool {
 dh_webkit_probe_reset();NSDictionary *initial=dh_webkit_probe_snapshot();assert(![initial[@"enabled"] boolValue] && [initial[@"redact"] boolValue] && [initial[@"taskScope"] isEqual:@"process"] && [initial[@"persisted"] isEqual:@NO]);
 NSDictionary *good=@{@"enabled":@YES,@"redact":@YES,@"allow":@[@"example.com"],@"deny":@[@"private.example.com"]};assert(dh_webkit_probe_set_config(good));NSDictionary *saved=dh_webkit_probe_snapshot();
 for(NSUInteger i=0;i<6;i++) {
  NSMutableDictionary *bad=clone(good);
  if(i==0)bad[@"enabled"]=@1;
  if(i==1)[bad removeObjectForKey:@"redact"];
  if(i==2)bad[@"allow"]=@[@"A.com",@"a.com"];
  if(i==3)bad[@"deny"]=@[@"https://example.com"];
  if(i==4)bad[@"allow"]=@[[@"x" stringByPaddingToLength:254 withString:@"x" startingAtIndex:0]];
  if(i==5) {NSMutableArray *a=[NSMutableArray new];for(NSUInteger j=0;j<17;j++)[a addObject:[NSString stringWithFormat:@"host%lu.test",(unsigned long)j]];bad[@"allow"]=a;}
  assert(!dh_webkit_probe_set_config(bad));assert([dh_webkit_probe_snapshot() isEqual:saved]);
 }
 NSMutableArray *max=[NSMutableArray new];for(NSUInteger i=0;i<16;i++)[max addObject:[[NSString stringWithFormat:@"host%lu.",(unsigned long)i] stringByPaddingToLength:253 withString:@"a" startingAtIndex:0]];
 assert(dh_webkit_probe_set_config(@{@"enabled":@YES,@"redact":@NO,@"allow":max,@"deny":max}));
 assert(dh_webkit_probe_enabled());dh_webkit_probe_reset();assert([dh_webkit_probe_snapshot() isEqual:initial]);
 puts("PASS WebKit process task: default off/redacted, strict bool/full fields/domain bounds, invalid unchanged, max16x253 accepted, reset clears all; no preference/environment authority");
}return 0;}
"""
source='#import <Foundation/Foundation.h>\n#import <CoreFoundation/CoreFoundation.h>\n#import <dispatch/dispatch.h>\n#include <stdatomic.h>\n#include <assert.h>\n#include <stdio.h>\n'+globals+'\n'+production+'\n'+main
build=root/'build';build.mkdir(exist_ok=True);p=build/'webkit_probe_state_test.m';p.write_text(source);subprocess.run(['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror','-framework','Foundation',str(p),'-o',str(build/'webkit_probe_state_test')],check=True);subprocess.run([str(build/'webkit_probe_state_test')],check=True)
