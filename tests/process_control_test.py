"""Execute the production app-control function with controlled process/syscall seams.

No application or real PID is signalled. Ownership matching and failure decisions
are production code; sysctl, executable-path lookup, signals and launch are fixtures.
"""
from pathlib import Path
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: process control fixture requires macOS Foundation")
    raise SystemExit(0)

root = Path(__file__).resolve().parent.parent
text = (root / "daemon/idh_device_apps.m").read_text()
start = text.index("NSDictionary *idh_app_control(")
production = text[start:text.index("NSDictionary *idh_app_relaunch(", start)]
fixture = r'''
#import <Foundation/Foundation.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#ifndef CTL_KERN
#define CTL_KERN 1
#define KERN_PROC 2
#define KERN_PROC_ALL 3
#endif
struct kinfo_proc { struct { pid_t p_pid; } kp_proc; };
static BOOL alive,failSignal,keepAlive,changePath,launchOK;
static unsigned signals,otherSignals,pathReads,launches;
static NSDictionary *idh_app_map(void){return @{@"owned.demo":@{@"execName":@"Shared",@"appPath":@"/owned/First.app",@"kind":@"standard"}};}
static BOOL idh_valid_bundle(id value){return [value isKindOfClass:NSString.class] && [value length] && ![value hasPrefix:@"com.apple."];}
static NSString *IDHSessionExecutablePath(pid_t pid){
 if(pid==2002)return @"/other/Second.app/Shared";
 if(pid!=1001 || !alive)return nil;
 pathReads++;if(changePath && pathReads>1)return @"/other/Second.app/Shared";
 return @"/owned/First.app/Shared";
}
static int fixture_sysctl(__unused int *mib,__unused unsigned count,void *out,size_t *len,__unused void *newp,__unused size_t newlen){
 if(!out){*len=2*sizeof(struct kinfo_proc);return 0;}
 struct kinfo_proc items[]={{{1001}},{{2002}}};memcpy(out,items,sizeof(items));*len=sizeof(items);return 0;
}
static int fixture_kill(pid_t pid,int signal){
 if(pid==2002){otherSignals++;return 0;}
 if(pid!=1001 || !alive){errno=ESRCH;return -1;}
 if(signal==0)return 0;
 signals++;if(failSignal){errno=EPERM;return -1;}
 if(!keepAlive)alive=NO;return 0;
}
static int fixture_sleep(__unused useconds_t usec){return 0;}
static pid_t fixture_pid(void){return 77;}
static BOOL idh_uiopen(__unused NSString *bundle,__unused NSString *name){launches++;return launchOK;}
static BOOL idh_spawn_mobile(__unused NSString *path,__unused NSString *name,__unused NSString *bundleId){return NO;}
#define sysctl fixture_sysctl
#define kill fixture_kill
#define usleep fixture_sleep
#define getpid fixture_pid
PRODUCTION
#undef sysctl
#undef kill
#undef usleep
#undef getpid
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
static void reset(void){alive=YES;failSignal=keepAlive=changePath=NO;launchOK=YES;signals=otherSignals=pathReads=launches=0;}
int main(void){@autoreleasepool{
 reset();NSDictionary *r=idh_app_control(@"owned.demo",NO,@[@1001]);CHECK([r[@"ok"] boolValue] && [r[@"stopped"] boolValue] && ![r[@"relaunched"] boolValue] && signals==1 && otherSignals==0 && launches==0);CHECK([r[@"killedPids"] isEqual:@[@1001]]);
 reset();r=idh_app_control(@"owned.demo",NO,@[@2002]);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"stale_generation"] && signals==0 && otherSignals==0);
 reset();changePath=YES;r=idh_app_control(@"owned.demo",NO,@[@1001]);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"process_stop_failed"] && signals==0 && otherSignals==0);
 reset();failSignal=YES;r=idh_app_control(@"owned.demo",NO,@[@1001]);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"process_stop_failed"] && otherSignals==0);
 reset();keepAlive=YES;r=idh_app_control(@"owned.demo",NO,@[@1001]);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"process_still_running"] && otherSignals==0);
 reset();r=idh_app_control(@"owned.demo",YES,@[@1001]);CHECK([r[@"ok"] boolValue] && [r[@"relaunched"] boolValue] && launches==1 && otherSignals==0);
 reset();launchOK=NO;r=idh_app_control(@"owned.demo",YES,@[@1001]);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"relaunch_failed"] && [r[@"stopped"] boolValue]);
 reset();alive=NO;r=idh_app_control(@"owned.demo",NO,@[]);CHECK([r[@"ok"] boolValue] && [r[@"stopped"] boolValue] && signals==0);
 reset();r=idh_app_control(@"com.iosdecrypthub.manager",NO,nil);CHECK(![r[@"ok"] boolValue] && signals==0);r=idh_app_control(@"com.apple.springboard",NO,nil);CHECK(![r[@"ok"] boolValue] && signals==0);
 reset();r=idh_app_control(@"unknown.demo",NO,nil);CHECK(![r[@"ok"] boolValue] && [r[@"error"] isEqual:@"unknown_bundle_id"] && signals==0);
 puts("PASS production process control: exact app executable, same-name other app untouched, expected PID set, ownership recheck, failed signal/still-running/relaunch errors, explicit no-restart stop");
}return 0;}
'''
with tempfile.TemporaryDirectory(prefix="idh-process-control-") as temp:
    temp = Path(temp)
    (temp / "fixture.m").write_text(fixture.replace("PRODUCTION", production))
    subprocess.run(["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-framework", "Foundation", str(temp / "fixture.m"), "-o", str(temp / "test")], check=True)
    subprocess.run([str(temp / "test")], check=True, timeout=10)

# Keep the real service -> process-control empty-Agent/OS distinction in this
# existing gate, rather than leaving its integration regression test orphaned.
subprocess.run([sys.executable, "-B", str(root / "tests/offline_app_recovery_test.py")], check=True, timeout=25)
