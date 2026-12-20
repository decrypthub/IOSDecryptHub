"""Real domain service + production app control, with controlled OS leaf calls.

Agent registration and OS process inventory are separate. No real process is
signalled: the existing process-control syscall fixture is reused verbatim,
apart from its test App path/global liveness provider being shared with service.
"""
from pathlib import Path
import argparse
import ast
import json
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: offline App recovery fixture requires macOS Foundation")
    raise SystemExit(0)
parser = argparse.ArgumentParser()
parser.add_argument("--expect-baseline", action="store_true")
options = parser.parse_args()
root = Path(__file__).resolve().parent.parent
source = (root / "daemon/idh_device_apps.m").read_text()
start = source.index("NSDictionary *idh_app_control(")
control = source[start:source.index("NSDictionary *idh_app_relaunch(", start)]
tree = ast.parse((root / "tests/process_control_test.py").read_text())
shared = next(node.value.value for node in tree.body if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "fixture" for t in node.targets))
prefix = shared[:shared.index("#define sysctl")]
prefix = prefix.replace("static BOOL alive,", "static NSString *firstApp;\nstatic BOOL alive,")
prefix = prefix.replace('@"appPath":@"/owned/First.app"', '@"appPath":firstApp')
prefix = prefix.replace("static NSString *IDHSessionExecutablePath", "NSString *IDHSessionExecutablePath")
prefix = prefix.replace('return @"/owned/First.app/Shared";', 'return [firstApp stringByAppendingPathComponent:@"Shared"];')
prefix = prefix.replace("static int fixture_kill", "int IDHFixtureKill")
fixture = prefix + r'''
#import "ROOT/daemon/idh_session_service.h"
#import "ROOT/daemon/idh_device_api.h"
#import "ROOT/src/session/idh_session_ipc.h"
NSString *const IDHSessionStateDirectory=@"STATE";
NSString *const IDHSessionModeDisabledPath=@"STATE/disabled";
NSString *const IDHSessionRemotePath=@"STATE/remote";
NSString *const IDHSessionSocketPath=@"STATE/socket";
BOOL IDHSessionModeEnabled(void){return YES;}
NSArray *idh_scope_read(void){return @[@"owned.demo"];}
NSDictionary *idh_scope_filter_reconcile(void){return @{@"ok":@YES,@"hostProjectionSeam":@YES};}
NSDictionary *idh_scope_apply(__unused NSArray *add,__unused NSArray *remove){return @{@"ok":@YES};}
NSDictionary *idh_apps_list(void){return @{@"ok":@YES,@"apps":@[]};}
#define sysctl fixture_sysctl
#define kill IDHFixtureKill
#define usleep fixture_sleep
#define getpid fixture_pid
CONTROL
#undef sysctl
#undef kill
#undef usleep
#undef getpid
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
static void reset(void){alive=YES;failSignal=keepAlive=changePath=NO;launchOK=YES;signals=otherSignals=pathReads=launches=0;}
static NSString *scopeFile,*appExecutable;
static dispatch_queue_t stateQueue;
static IDHSessionService *fresh(void){return [[IDHSessionService alloc] initWithManagerExecutable:@"/controlled/Manager" scopePreferences:scopeFile];}
static NSDictionary *call(IDHSessionService *service,NSString *operation,NSArray *generations){
 return [service localDeviceRequest:@{@"protocol":IDH_DEVICE_PROTOCOL,@"requestId":NSUUID.UUID.UUIDString,@"operation":operation,@"arguments":@{@"bundleId":@"owned.demo",@"processGenerations":generations}} executable:@"/controlled/Manager" queue:stateQueue];
}
static NSDictionary *registerAgent(IDHSessionService *service,NSString *generation){
 __block NSDictionary *reply;dispatch_sync(stateQueue,^{reply=[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"agent_presence",@"processGeneration":generation,@"agentBuild":@DH_VERSION_STR} executable:appExecutable pid:1001 audit:NSData.data];});return reply;
}
static void fact(NSString *event,NSDictionary *result){NSData *data=[NSJSONSerialization dataWithJSONObject:@{@"event":event,@"response":result,@"signals":@(signals),@"otherAppSignals":@(otherSignals),@"launches":@(launches)} options:NSJSONWritingSortedKeys error:NULL];fwrite(data.bytes,1,data.length,stdout);putchar(10);fflush(stdout);}
int main(void){@autoreleasepool{
 NSString *state=IDHSessionStateDirectory;[[NSFileManager defaultManager] createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:NULL];
 firstApp=[state stringByAppendingPathComponent:@"First.app"];[[NSFileManager defaultManager] createDirectoryAtPath:firstApp withIntermediateDirectories:YES attributes:nil error:NULL];
 [@{@"CFBundleExecutable":@"Shared",@"CFBundleIdentifier":@"owned.demo"} writeToFile:[firstApp stringByAppendingPathComponent:@"Info.plist"] atomically:YES];appExecutable=[firstApp stringByAppendingPathComponent:@"Shared"];
 scopeFile=[state stringByAppendingPathComponent:@"scope.plist"];[@{@"enabledBundles":@[@"owned.demo"]} writeToFile:scopeFile atomically:YES];stateQueue=dispatch_queue_create("owned.offline.recovery.state",DISPATCH_QUEUE_SERIAL);
 reset();IDHSessionService *service=fresh();CHECK(service);NSDictionary *stopped=call(service,@"stop_app",@[]);fact(@"OS_running_without_Agent_explicit_empty_stop",stopped);
 if(EXPECT_BASELINE){CHECK([stopped[@"error"][@"code"] isEqual:@"stale_generation"] && signals==0 && launches==0);puts("REPRODUCED actual service: empty Agent set became expected OS PID set[], leaving owned running App permanently stale");return 0;}
 CHECK([stopped[@"ok"] boolValue] && [stopped[@"data"][@"stopped"] boolValue] && ![stopped[@"data"][@"generationFenced"] boolValue] && [stopped[@"data"][@"observedProcesses"] count]==0 && signals==1 && otherSignals==0 && launches==0);
 reset();service=fresh();NSDictionary *relaunched=call(service,@"relaunch_app",@[]);CHECK([relaunched[@"ok"] boolValue] && [relaunched[@"data"][@"relaunched"] boolValue] && signals==1 && launches==1 && otherSignals==0);fact(@"OS_running_without_Agent_explicit_empty_relaunch",relaunched);
 reset();alive=NO;service=fresh();stopped=call(service,@"stop_app",@[]);CHECK([stopped[@"ok"] boolValue] && signals==0 && launches==0 && otherSignals==0);fact(@"No_OS_process_stop_idempotent",stopped);
 reset();alive=NO;service=fresh();relaunched=call(service,@"relaunch_app",@[]);CHECK([relaunched[@"ok"] boolValue] && [relaunched[@"data"][@"relaunched"] boolValue] && signals==0 && launches==1 && otherSignals==0);fact(@"No_OS_process_relaunch_launches",relaunched);
 NSString *generation=NSUUID.UUID.UUIDString.lowercaseString;
 reset();service=fresh();CHECK([registerAgent(service,generation)[@"ok"] boolValue]);stopped=call(service,@"stop_app",@[generation]);CHECK([stopped[@"ok"] boolValue] && [stopped[@"data"][@"generationFenced"] boolValue] && signals==1 && otherSignals==0);fact(@"Live_Agent_correct_generation_keeps_PID_fence",stopped);
 reset();service=fresh();CHECK([registerAgent(service,generation)[@"ok"] boolValue]);NSDictionary *wrong=call(service,@"relaunch_app",@[NSUUID.UUID.UUIDString.lowercaseString]);CHECK([wrong[@"error"][@"code"] isEqual:@"stale_generation"] && signals==0 && launches==0);fact(@"Wrong_nonempty_generation_refused",wrong);
 wrong=call(service,@"relaunch_app",@[]);CHECK([wrong[@"error"][@"code"] isEqual:@"stale_generation"] && signals==0 && launches==0);fact(@"Empty_requested_but_new_Agent_present_refused",wrong);
 reset();changePath=YES;service=fresh();stopped=call(service,@"stop_app",@[]);CHECK([stopped[@"error"][@"code"] isEqual:@"process_stop_failed"] && signals==0 && otherSignals==0 && launches==0);fact(@"Offline_recovery_PID_ownership_change_still_refused",stopped);
 reset();service=fresh();CHECK([registerAgent(service,generation)[@"ok"] boolValue]);changePath=YES;stopped=call(service,@"stop_app",@[generation]);CHECK([stopped[@"error"][@"code"] isEqual:@"process_stop_failed"] && signals==0 && otherSignals==0);fact(@"Live_fence_PID_ownership_change_still_refused",stopped);
 // Real elapsed TTL: OS inventory stays running while presence expires.
 reset();service=fresh();CHECK([registerAgent(service,generation)[@"ok"] boolValue]);NSTimeInterval start=NSProcessInfo.processInfo.systemUptime;usleep(5200000);
 __block NSDictionary *snapshot;dispatch_sync(stateQueue,^{snapshot=[service appSettingsForBundle:@"owned.demo"];});CHECK([snapshot[@"processGenerations"] count]==0 && [snapshot[@"status"] isEqual:@"offline"] && alive && NSProcessInfo.processInfo.systemUptime-start>=5);
 relaunched=call(service,@"relaunch_app",@[]);CHECK([relaunched[@"ok"] boolValue] && [relaunched[@"data"][@"relaunched"] boolValue] && [relaunched[@"data"][@"observedProcesses"] count]==0 && signals==1 && launches==1 && otherSignals==0);fact(@"Actual_5s_presence_expiry_does_not_block_App_recovery",relaunched);
 puts("PASS actual service+production app control: offline emptyAgent!=emptyOS, stop/relaunch recovery, noOS idempotence/launch,live exact generation/PID fence,wrong or newly registered generations refused,otherApp/PID ownership unchanged,real5sTTL recovery");
}return 0;}
'''
with tempfile.TemporaryDirectory(prefix="idh-offline-recovery-") as work:
    work = Path(work)
    fixture = fixture.replace("ROOT", str(root)).replace("STATE", str(work / "state")).replace("CONTROL", control).replace("EXPECT_BASELINE", "1" if options.expect_baseline else "0")
    (work / "fixture.m").write_text(fixture)
    # Service's only controlled OS leaf here is process liveness. Routing,
    # generation-set validation, empty/nonempty decision and control code run.
    service = (root / "daemon/idh_session_service.m").read_text()
    service = "#include <sys/types.h>\nextern int IDHFixtureKill(pid_t,int);\n" + service.replace("kill(", "IDHFixtureKill(")
    (work / "service.m").write_text(service)
    sources = [work / "fixture.m", work / "service.m"] + [root / p for p in ["daemon/idh_device_api.m", "daemon/idh_session_store.m", "daemon/idh_app_settings.m", "src/core/dh_app_settings_schema.m", "src/core/dh_capture_schema.m"]]
    command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", '-DDH_VERSION_STR="2.0.0"', '-DIDH_MIN_SUPPORTED_IOS="15.0"', "-DIDH_ALIVE_GRACE_SECONDS=5", "-I"+str(root / "daemon"), "-framework", "Foundation", "-framework", "CoreFoundation", "-framework", "Security", "-lsqlite3"] + [str(p) for p in sources] + ["-o", str(work / "test")]
    subprocess.run(command, check=True)
    raise SystemExit(subprocess.run([str(work / "test")], timeout=15).returncode)
