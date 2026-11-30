"""Execute the real capability direct/heavy dispatcher with a controlled tool body.

The outer caller reproduces the Agent transport's TLS suppression. The stub
records the guard at the actual execution site, including a real GCD queue.
Physical owned diagnostics are separately exercised through idhjd.
"""
from pathlib import Path
from capability_source import read_capability_source
import subprocess
import sys

if sys.platform != 'darwin':
    print('SKIP: capability execution scope fixture requires macOS Foundation')
    raise SystemExit(0)
root=Path(__file__).resolve().parent.parent
text=read_capability_source(root)
start=text.index('static BOOL tool_is_heavy')
production=text[start:text.index('// Public domain boundary',start)]
agent=(root/'src/core/dh_session_agent.m').read_text(encoding='utf-8')
tick=agent[agent.index('static void tick(void) {'):agent.index('BOOL dh_session_agent_start(void)')]
maintenance=r'''
static BOOL maintenanceQuiet=YES,maintenanceMode=YES,maintenanceThrows=NO;
static BOOL announcePresence(void){if(maintenanceThrows)[NSException raise:@"OWN_MAINTENANCE" format:@"controlled"];return YES;}
static BOOL IDHSessionModeEnabled(void){maintenanceQuiet &= dh_in_hook==1;return maintenanceMode;}
static void setRecordingEnabled(__unused BOOL enabled){maintenanceQuiet &= dh_in_hook==1;}
static dispatch_source_t syncWake;
'''+tick
prefix=r'''
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdio.h>
static _Thread_local int dh_in_hook;
#define DH_DIAG_SYS 1
static void dh_diag_append(__unused int kind,__unused const char *level,__unused const char *message){}
static NSDictionary *dispatch_tool_guarded(NSString *,NSDictionary *);
static NSDictionary *dispatch_tool(__unused NSString *name,NSDictionary *args){
 if([args[@"throw"] boolValue])[NSException raise:@"OWN_SCOPE_FIXTURE" format:@"controlled"];
 int current=dh_in_hook;
 if([args[@"nested"] boolValue]){
  NSDictionary *nested=dispatch_tool_guarded(@"get_webkit_probe",@{});
  return @{@"guard":@(current),@"nestedGuard":nested[@"guard"],@"afterNested":@(dh_in_hook)};
 }
 return @{@"guard":@(current)};
}
'''
prefix = '#import "' + str(root/'src/core/dh_capability_validation.h') + '"\n' + prefix
main=r'''
int main(void){@autoreleasepool{
 BOOL target=YES,quiet=YES,restored=YES,nested=YES,exceptions=YES;
 NSArray *executing=@[@"objc_call",@"trace_function",@"prepare_control_trace",
  @"run_hook_selftest",@"run_live_selftest",@"run_control_selftest",
  @"run_flow_selftest",@"run_swift_selftest",@"run_operation_selftest",
  @"run_dispatch_entry_selftest",@"run_unwind_selftest"];
 for(NSNumber *flag in @[@0,@1,@7]){
  for(NSString *name in executing){dh_in_hook=flag.intValue;NSDictionary *r=dispatch_tool_guarded(name,@{});target&=[r[@"guard"] intValue]==0;restored&=dh_in_hook==flag.intValue;}
  for(NSString *name in @[@"get_diag",@"get_webkit_probe",@"set_webkit_probe",@"get_capabilities"]){dh_in_hook=flag.intValue;NSDictionary *r=dispatch_tool_guarded(name,@{});quiet&=[r[@"guard"] intValue]==1;restored&=dh_in_hook==flag.intValue;}
  dh_in_hook=flag.intValue;NSDictionary *r=dispatch_tool_guarded(@"objc_call",@{@"nested":@YES});
  nested&=[r[@"guard"] intValue]==0 && [r[@"nestedGuard"] intValue]==1 && [r[@"afterNested"] intValue]==0;restored&=dh_in_hook==flag.intValue;
  for(NSString *name in @[@"objc_call",@"run_flow_selftest"]){
   dh_in_hook=flag.intValue;NSDictionary *failure=dispatch_tool_guarded(name,@{@"throw":@YES});
   exceptions &= ![failure[@"ok"] boolValue] && [failure[@"error"][@"code"] isEqual:@"operation_exception"] && dh_in_hook==flag.intValue;
  }
  @try{dispatch_tool(@"objc_call",@{@"throw":@YES});exceptions=NO;}@catch(NSException *e){exceptions&=[e.name isEqual:@"OWN_SCOPE_FIXTURE"] && dh_in_hook==flag.intValue;}
 }
 __block _Atomic int failures=0;
 dispatch_apply(200,dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^(size_t i){
  @autoreleasepool{
   dh_in_hook=7;NSString *name=i%2?@"objc_call":@"run_flow_selftest";NSDictionary *r=dispatch_tool_guarded(name,@{});
   if([r[@"guard"] intValue]!=0 || dh_in_hook!=7)atomic_fetch_add(&failures,1);
   NSDictionary *read=dispatch_tool_guarded(@"get_webkit_probe",@{});
   if([read[@"guard"] intValue]!=1 || dh_in_hook!=7)atomic_fetch_add(&failures,1);
  }
 });
 BOOL concurrent=atomic_load(&failures)==0;
 BOOL maintenanceRestored=YES;
 for(NSNumber *flag in @[@0,@1,@7]){
  for(NSNumber *mode in @[@YES,@NO]){dh_in_hook=flag.intValue;maintenanceMode=mode.boolValue;tick();maintenanceRestored &= dh_in_hook==flag.intValue;}
  dh_in_hook=flag.intValue;maintenanceThrows=YES;@try{tick();maintenanceRestored=NO;}@catch(NSException *e){maintenanceRestored &= [e.name isEqual:@"OWN_MAINTENANCE"] && dh_in_hook==flag.intValue;}maintenanceThrows=NO;
 }
 NSDictionary *facts=@{@"targetExecutesOutsideTransportGuard":@(target),
  @"readAndSettingsStayQuiet":@(quiet),@"exactPriorTLSRestored":@(restored),
  @"nestedScopeRestored":@(nested),@"exceptionScopeRestored":@(exceptions),
  @"concurrent200Scopes":@(concurrent),@"maintenanceQuietAndRestored":@((BOOL)(maintenanceQuiet&&maintenanceRestored))};
 NSData *data=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];fwrite(data.bytes,1,data.length,stdout);putchar(10);
 return target&&quiet&&restored&&nested&&exceptions&&concurrent&&maintenanceQuiet&&maintenanceRestored?0:1;
}}
'''
build=root/'build';build.mkdir(exist_ok=True)
p=build/'capability_execution_scope_test.m';p.write_text(prefix+production+maintenance+main,encoding='utf-8')
binary=build/'capability_execution_scope_test'
subprocess.run(['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror',
                '-framework','Foundation',str(p),'-o',str(binary)],check=True)
raise SystemExit(subprocess.run([str(binary)]).returncode)
