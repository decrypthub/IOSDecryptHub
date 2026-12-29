"""Real Mach/fileport frames + daemon routing + Agent queues + legal long wait + local SDK.

Only temp paths, macOS service-discovery name/euid roles and empty capture/diagnostic data are
fixture seams. TTL, elapsed waits, IPC deadlines, framing, daemon forwarding,
Agent timer/queues/TLS and wait_events/get_diag handlers are production code.
Use --sdk-root to test the separately owned production Manager client verbatim.
"""
from pathlib import Path
from capability_source import read_capability_source
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: Agent heartbeat/Unix SDK fixture requires macOS Foundation")
    raise SystemExit(0)
parser = argparse.ArgumentParser()
parser.add_argument("--sdk-root", type=Path)
parser.add_argument("--baseline-agent", type=Path)
parser.add_argument("--saturation", action="store_true")
options = parser.parse_args()
root = Path(__file__).resolve().parent.parent
sdk = options.sdk_root or root
if not (sdk / "app/DHDeviceClient.m").is_file():
    print("SKIP: production local SDK absent; supply --sdk-root (no fake SDK substitution)")
    raise SystemExit(0)


def function(text, needle):
    start = text.index(needle)
    brace = text.index("{", start)
    depth, quoted, escaped = 0, False, False
    for i in range(brace, len(text)):
        char = text[i]
        if quoted:
            if escaped: escaped = False
            elif char == "\\": escaped = True
            elif char == '"': quoted = False
            continue
        if char == '"': quoted = True; continue
        if char == "{": depth += 1
        elif char == "}":
            depth -= 1
            if not depth: return text[start:i + 1]
    raise AssertionError(needle)


core = read_capability_source(root)
daemon = (root / "daemon/idhjd.m").read_text()
agent = (options.baseline_agent or root / "src/core/dh_session_agent.m").read_text()
fixture = r'''
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <assert.h>
#import "ROOT/daemon/idh_session_service.h"
#import "ROOT/daemon/idh_device_api.h"
#import "ROOT/src/core/dh_capability_dispatch.h"
#import "ROOT/src/core/dh_capability_validation.h"
#import "ROOT/src/core/dh_capture_schema.h"
#import "ROOT/src/core/dh_app_settings_schema.h"
#import "ROOT/src/core/log_store.h"
#import "ROOT/src/core/dh_health.h"
#import "ROOT/src/session/idh_session_ipc.h"
#include "ROOT/src/session/idh_mach_transport.h"
#import "app/DHDeviceClient.h"
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
__thread int dh_in_hook;
static NSString *scopeFile,*generation;
static NSDictionary *runtimeSettings;
static _Atomic int waitsExecuted,diagsExecuted,scopeFailures;
static _Atomic bool captureReady,throwDiag;
static _Atomic bool holdDiag;
static _Atomic int diagHeldCount;
static dispatch_semaphore_t diagRelease;
static NSLock *receiptLock;
static NSMutableArray *receipts;
static NSTimeInterval began;
static void fact(NSString *name,id data){
 NSData *json=[NSJSONSerialization dataWithJSONObject:@{@"event":name,@"atMs":@((NSProcessInfo.processInfo.systemUptime-began)*1000),@"data":data?:@{}} options:NSJSONWritingSortedKeys error:NULL];
 fwrite(json.bytes,1,json.length,stdout);putchar(10);fflush(stdout);
}
BOOL IDHFixtureMode(void){return YES;}
NSArray *idh_scope_read(void){return @[@"owned.demo"];}
NSDictionary *idh_scope_filter_reconcile(void){return @{@"ok":@YES,@"hostProjectionSeam":@YES};}
NSDictionary *idh_scope_apply(__unused NSArray *a,__unused NSArray *b){return @{@"ok":@YES};}
NSDictionary *idh_apps_list(void){return @{@"ok":@YES,@"apps":@[]};}
NSData *idh_app_icon(__unused NSString *b){return nil;}
NSDictionary *idh_app_control(__unused NSString *b,__unused BOOL r,__unused NSArray *p){return @{@"ok":@YES};}
NSDictionary *idh_app_relaunch(__unused NSString *b){return @{@"ok":@YES};}
NSString *DHProcessGeneration(void){return generation;}
NSDictionary *DHAppSettingsRuntimeSnapshot(void){return runtimeSettings;}
NSDictionary *DHAppSettingsApplyRuntime(NSDictionary *s){runtimeSettings=s;return @{@"ok":@YES,@"settings":s};}
NSDictionary *DHCaptureRuntimeBindings(void){return @{};}
void dh_capture_set_ready(int v){atomic_store(&captureReady,v!=0);}
int dh_capture_ready(void){return atomic_load(&captureReady);}
unsigned long dh_capture_original_overflow(void){return 0;}
void dh_install_spoof_objc_hooks(void){}
void dh_diag_append(__unused int b,__unused const char *l,__unused const char *m){}
dh_transport_snapshot dh_health_transport_get(void){return (dh_transport_snapshot){0,"not-listening"};}
void dh_net_mark_internal_fd(__unused int fd){}
const char *dh_diag_dump(__unused int b){
 if(atomic_load(&throwDiag) || (MULTIPROCESS && b==DH_DIAG_FILE))[NSException raise:@"OWN_RPC_THROW" format:@"controlled diagnostic failure"];
 if(atomic_load(&holdDiag)){atomic_fetch_add(&diagHeldCount,1);dispatch_semaphore_wait(diagRelease,DISPATCH_TIME_FOREVER);}
 return "controlled diagnostic";
}
char *dh_diag_dump_copy(int b){
 const char *s=dh_diag_dump(b);
 return strdup(s ?: "");
}
const char *dh_health_hook_unhooked(void){return "";}
NSInteger dh_log_category_count(void){return 9;}
const char *dh_log_category_name(__unused NSInteger c){return "other";}
NSString *DHHexFromData(__unused NSData *d){return @"";}
NSDictionary *dh_log_entry_summary(__unused DHLogEntry *e){return @{};}
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared{static DHLogStore *s;static dispatch_once_t o;dispatch_once(&o,^{s=[self new];});return s;}
- (BOOL)isPausedForCategory:(__unused DHCategory)c{return NO;}
- (uint64_t)droppedEventCount{return 0;}
- (NSDictionary *)pipelineStats{return @{@"controlledEmptyStore":@YES};}
- (NSArray *)snapshotMatching:(__unused NSString *)q category:(__unused NSInteger)c minInputSize:(__unused NSUInteger)a maxInputSize:(__unused NSUInteger)b{return @[];}
@end
static NSDictionary *tool_ok(NSDictionary *d){return IDHCapabilitySuccess(d);}
static BOOL event_passes_extra(__unused DHLogEntry *e,__unused NSString *a,__unused NSString *b,__unused NSNumber *c,__unused NSNumber *d,__unused uint64_t x,__unused uint64_t y,__unused NSString *s){return YES;}
CATEGORY
WAIT_EVENTS
GET_DIAG
static NSDictionary *dispatch_tool(NSString *name,NSDictionary *a){
 if(dh_in_hook!=1)atomic_fetch_add(&scopeFailures,1);
 if([name isEqual:@"wait_events"]){atomic_fetch_add(&waitsExecuted,1);return tool_wait_events(a);}
 if([name isEqual:@"get_diag"]){atomic_fetch_add(&diagsExecuted,1);return tool_get_diag(a);}
 return IDHCapabilityError(@"fixture_unimplemented",nil);
}
GUARDED
METADATA
@implementation DHCapabilityDispatcher
OPERATIONS
EXECUTE
@end
AGENT

// The actual daemon handler/8-worker serving code runs below. Only kernel
// credential values are controlled: the single-process case plays both roles;
// saturation uses8 actual child PIDs/proc paths, with macOS UID502 mapped to
// iOS mobile501 and a fixture audit token carrying the real kernel peer PID.
// This is not an iOS authentication/security verification.
#ifndef LOCAL_PEERTOKEN
#define LOCAL_PEERTOKEN 0x7f00
#endif
static int fixturePeer(int fd,uid_t *u,gid_t *g){if(MULTIPROCESS){int result=getpeereid(fd,u,g);if(!result)*u=501;return result;}*u=501;*g=getgid();return 0;}
static int fixtureOption(int fd,int level,int option,void *out,socklen_t *size){
 if(level!=SOL_LOCAL)return -1;
 if(MULTIPROCESS && option==LOCAL_PEERPID)return getsockopt(fd,level,option,out,size);
 if(MULTIPROCESS && option==LOCAL_PEERTOKEN){pid_t peer=0;socklen_t n=sizeof(peer);if(getsockopt(fd,SOL_LOCAL,LOCAL_PEERPID,&peer,&n))return -1;memset(out,0,8*sizeof(uint32_t));((uint32_t *)out)[5]=(uint32_t)peer;*size=8*sizeof(uint32_t);return 0;}
 if(option==LOCAL_PEERPID){*(pid_t *)out=getpid();*size=sizeof(pid_t);return 0;}
 if(option==LOCAL_PEERTOKEN){memset(out,0,8*sizeof(uint32_t));((uint32_t *)out)[5]=(uint32_t)getpid();*size=8*sizeof(uint32_t);return 0;}
 return -1;
}
static NSDictionary *fixtureRead(int fd){
 NSDictionary *message=IDHSessionReadFrame(fd);
 if([message[@"action"] isEqual:@"agent_result"]){[receiptLock lock];[receipts addObject:message];[receiptLock unlock];}
 return message;
}
#define getpeereid fixturePeer
#define getsockopt fixtureOption
#define IDHSessionReadFrame fixtureRead
HANDLE_VERIFIED
HANDLE_LOCAL
#undef IDHSessionReadFrame
#undef getsockopt
#undef getpeereid
UNIX_LISTENER
SERVE
SERVE_MACH
MACH_HOST
static NSDictionary *health(IDHSessionService *s,dispatch_queue_t q){__block NSDictionary *v;dispatch_sync(q,^{v=[s health];});return v;}
static NSDictionary *bound(NSDictionary *extra){NSMutableDictionary *a=[@{@"bundleId":@"owned.demo",@"processGeneration":generation} mutableCopy];[a addEntriesFromDictionary:extra];return a;}
static NSDictionary *receipt(NSString *callID){[receiptLock lock];NSDictionary *result;for(NSDictionary *r in receipts)if([r[@"id"] isEqual:callID])result=r;[receiptLock unlock];return result;}
int one_agent_main(void){@autoreleasepool{
 began=NSProcessInfo.processInfo.systemUptime;receiptLock=[NSLock new];receipts=[NSMutableArray new];generation=NSUUID.UUID.UUIDString.lowercaseString;runtimeSettings=DHAppSettingsDefault();
 NSString *state=IDHSessionStateDirectory;[[NSFileManager defaultManager] createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:NULL];scopeFile=[state stringByAppendingPathComponent:@"scope.plist"];[@{@"enabledBundles":@[@"owned.demo"]} writeToFile:scopeFile atomically:YES];
 NSString *executable=IDHSessionExecutablePath(getpid());CHECK(executable);
 IDHSessionService *service=[[IDHSessionService alloc] initWithManagerExecutable:executable scopePreferences:scopeFile];CHECK(service);dispatch_queue_t queue=dispatch_queue_create("owned.real.state",DISPATCH_QUEUE_SERIAL);
 int listener=unixListener();CHECK(listener>=0);dispatch_source_t server=serve(listener,^(int fd){handleLocal(fd,service,queue);});CHECK(server);CHECK(fixtureStartMach(service,queue));
 CHECK(dh_session_agent_start());
 for(unsigned i=0;i<100 && ![health(service,queue)[@"apps"] count];i++)usleep(20000);
 CHECK([health(service,queue)[@"apps"] count]==1);
 fact(@"ready",health(service,queue));
 CHECK(!IDHSessionRequestWithTimeout(@{@"action":@"agent_presence"},2001));CHECK([IDHSessionRequestFailureInfo()[@"stage"] isEqual:@"budget"]);
 CHECK(!IDHSessionRequestWithTimeout(@{@"action":@"device_request"},IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS+1));
 __block NSDictionary *waitResult;dispatch_semaphore_t waitDone=dispatch_semaphore_create(0);NSTimeInterval waitStart=NSProcessInfo.processInfo.systemUptime;
 dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{waitResult=DHDeviceRequest(@"wait_events",bound(@{@"timeout_ms":@12000}));dispatch_semaphore_signal(waitDone);}});
 for(unsigned i=0;i<150 && !atomic_load(&waitsExecuted);i++)usleep(20000);CHECK(atomic_load(&waitsExecuted)==1);
 if(BASELINE){
  CHECK(!receipt(@"no-baseline-receipt"));
  usleep(5600000);NSDictionary *absent=health(service,queue);CHECK([absent[@"apps"] count]==0);fact(@"baseline_presence_expired",absent);
  CHECK(dispatch_semaphore_wait(waitDone,dispatch_time(DISPATCH_TIME_NOW,16*NSEC_PER_SEC))==0);CHECK([waitResult[@"error"][@"code"] isEqual:@"agent_timeout"]);fact(@"baseline_wait_result",waitResult);
  dispatch_source_cancel(syncTimer);dispatch_source_cancel(syncWake);dispatch_source_cancel(server);return 0;
 }
 NSDictionary *busy=DHDeviceRequest(@"wait_events",bound(@{@"timeout_ms":@5000}));CHECK([busy[@"error"][@"code"] isEqual:@"busy"]);fact(@"daemon_wait_lane_busy",busy);
 #if !BASELINE
 NSString *busyID=NSUUID.UUID.UUIDString.lowercaseString;
 CHECK(!enqueueCall(@{@"id":busyID,@"name":@"wait_events",@"arguments":@{},@"processGeneration":generation}));
 CHECK([receipt(busyID)[@"result"][@"error"][@"code"] isEqual:@"busy"]);
 #endif
 while(NSProcessInfo.processInfo.systemUptime-waitStart<6.2){CHECK([health(service,queue)[@"apps"] count]==1);usleep(100000);}
 fact(@"after_ttl_still_online",health(service,queue));
 NSTimeInterval fastStart=NSProcessInfo.processInfo.systemUptime;NSDictionary *fast=DHDeviceRequest(@"get_diag",bound(@{@"board":@"general"}));NSTimeInterval fastMs=(NSProcessInfo.processInfo.systemUptime-fastStart)*1000;
 CHECK([fast[@"ok"] boolValue] && [fast[@"data"][@"diag"] isEqual:@"controlled diagnostic"] && fastMs<1800);CHECK(dispatch_semaphore_wait(waitDone,DISPATCH_TIME_NOW)!=0);fact(@"fast_read_during_wait",@{@"elapsedMs":@(fastMs),@"response":fast});
 NSDictionary *forged=IDHSessionRequest(@{@"action":@"agent_result",@"processGeneration":NSUUID.UUID.UUIDString.lowercaseString,@"id":NSUUID.UUID.UUIDString.lowercaseString,@"result":IDHCapabilitySuccess(@{@"forged":@YES})});CHECK([forged[@"error"] isEqual:@"stale_generation"]);
 CHECK(dispatch_semaphore_wait(waitDone,dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC))==0);NSTimeInterval elapsed=NSProcessInfo.processInfo.systemUptime-waitStart;
 CHECK([waitResult[@"ok"] boolValue] && [waitResult[@"data"][@"timeout"] boolValue] && [waitResult[@"data"][@"waited_ms"] doubleValue]>=11900 && elapsed<15);
 CHECK(![waitResult[@"requestId"] isEqual:fast[@"requestId"]] && [health(service,queue)[@"apps"] count]==1);fact(@"legal_12000ms_result",@{@"elapsedMs":@(elapsed*1000),@"response":waitResult});
 [receiptLock lock];NSDictionary *waitReceipt,*fastReceipt;for(NSDictionary *r in receipts){if([r[@"result"][@"data"][@"timeout"] boolValue])waitReceipt=r;if([r[@"result"][@"data"][@"board"] isEqual:@"general"])fastReceipt=r;}[receiptLock unlock];
 CHECK(waitReceipt && fastReceipt && ![waitReceipt[@"id"] isEqual:fastReceipt[@"id"]] && [waitReceipt[@"processGeneration"] isEqual:generation] && [fastReceipt[@"processGeneration"] isEqual:generation]);fact(@"paired_agent_receipts",@{@"waitCallId":waitReceipt[@"id"],@"fastCallId":fastReceipt[@"id"],@"processGeneration":generation});
 NSDictionary *invalid=DHDeviceRequest(@"get_diag",bound(@{@"board":NSNull.null}));CHECK([invalid[@"error"][@"code"] isEqual:@"invalid_arguments"]);fact(@"invalid_process_arguments_over_Mach",invalid);
 diagRelease=dispatch_semaphore_create(0);atomic_store(&diagHeldCount,0);atomic_store(&holdDiag,true);
 NSMutableArray *held=[NSMutableArray arrayWithArray:@[NSNull.null,NSNull.null,NSNull.null,NSNull.null]];
 dispatch_group_t heldGroup=dispatch_group_create();
 for(unsigned i=0;i<4;i++)dispatch_group_async(heldGroup,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{NSDictionary *r=DHDeviceRequest(@"get_diag",bound(@{}));[receiptLock lock];held[i]=r;[receiptLock unlock];}});
 for(unsigned i=0;i<300 && atomic_load(&diagHeldCount)<4;i++)usleep(10000);CHECK(atomic_load(&diagHeldCount)==4);
 NSDictionary *fastReadBusy=DHDeviceRequest(@"get_diag",bound(@{}));CHECK([fastReadBusy[@"error"][@"code"] isEqual:@"busy"] && [fastReadBusy[@"error"][@"details"][@"lane"] isEqual:@"fast_read"] && [fastReadBusy[@"error"][@"details"][@"maxInFlight"] isEqual:@4]);
 #if !BASELINE
 NSString *fastReadBusyID=NSUUID.UUID.UUIDString.lowercaseString;CHECK(!enqueueCall(@{@"id":fastReadBusyID,@"name":@"get_diag",@"arguments":@{},@"processGeneration":generation}));CHECK([receipt(fastReadBusyID)[@"result"][@"error"][@"code"] isEqual:@"busy"] && [receipt(fastReadBusyID)[@"result"][@"error"][@"details"][@"lane"] isEqual:@"fast_read"]);
 #endif
 atomic_store(&holdDiag,false);for(unsigned i=0;i<4;i++)dispatch_semaphore_signal(diagRelease);CHECK(dispatch_group_wait(heldGroup,dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC))==0);
 for(NSDictionary *h in held)CHECK([h[@"ok"] boolValue]);fact(@"fast_read_lane_saturation_bounded",fastReadBusy);
 atomic_store(&throwDiag,true);NSDictionary *raised=DHDeviceRequest(@"get_diag",bound(@{@"board":@"file"}));atomic_store(&throwDiag,false);CHECK([raised[@"error"][@"code"] isEqual:@"operation_exception"]);fact(@"rpc_exception",raised);
 CHECK([DHDeviceRequest(@"get_diag",bound(@{@"board":@"sys"}))[@"ok"] boolValue]);CHECK(!atomic_load(&scopeFailures));
 #if !BASELINE
 NSString *staleID=NSUUID.UUID.UUIDString.lowercaseString;unsigned diagBefore=atomic_load(&diagsExecuted);
 for(unsigned i=0;i<100 && (atomic_load(&capabilityInFlight) || atomic_load(&fastReadInFlight));i++)usleep(10000);
 CHECK(enqueueCall(@{@"id":staleID,@"name":@"get_diag",@"arguments":@{},@"processGeneration":NSUUID.UUID.UUIDString.lowercaseString}));
 for(unsigned i=0;i<100 && !receipt(staleID);i++)usleep(10000);
 CHECK([receipt(staleID)[@"result"][@"error"][@"code"] isEqual:@"stale_generation"] && diagBefore==(unsigned)atomic_load(&diagsExecuted));
 #endif
 NSTimeInterval defaultStart=NSProcessInfo.processInfo.systemUptime;NSDictionary *defaultWait=DHDeviceRequest(@"wait_events",bound(@{}));NSTimeInterval defaultMs=(NSProcessInfo.processInfo.systemUptime-defaultStart)*1000;
 CHECK([defaultWait[@"ok"] boolValue] && [defaultWait[@"data"][@"waited_ms"] doubleValue]>=4900 && defaultMs<8000);fact(@"default_5000ms_result",@{@"elapsedMs":@(defaultMs),@"response":defaultWait});
 dispatch_source_cancel(syncTimer);dispatch_source_cancel(syncWake);
 NSString *replacement=NSUUID.UUID.UUIDString.lowercaseString;NSDictionary *next=IDHSessionRequest(@{@"action":@"agent_presence",@"processGeneration":replacement,@"agentBuild":@DH_VERSION_STR});CHECK([next[@"ok"] boolValue]);
 NSDictionary *old=IDHSessionRequest(@{@"action":@"agent_result",@"processGeneration":generation,@"id":NSUUID.UUID.UUIDString.lowercaseString,@"result":IDHCapabilitySuccess(@{})});CHECK([old[@"error"] isEqual:@"stale_generation"]);fact(@"replaced_generation_rejected",old);
 usleep(5300000);CHECK([health(service,queue)[@"apps"] count]==0);fact(@"unchanged_5s_ttl_expires_without_heartbeats",health(service,queue));
 // An actual endpoint disappearance must be typed as transport failure, not a
 // claimed successful request or a fabricated device-protocol error.
 dispatch_source_cancel(server);fixtureStopMach();usleep(100000);NSDictionary *lost=DHDeviceRequest(@"get_session_settings",@{});CHECK([lost[@"error"][@"code"] isEqual:@"device_transport_failed"] && [lost[@"error"][@"details"][@"stage"] isEqual:@"mach_open"]);fact(@"sdk_transport_failure",lost);
 puts("PASS actual Mach/fileport SDK path (declared service-name/euid host seams): 12s/default5s waits, independent heartbeat+fast-read, bounded busy, exact ID/generation, RPC exception/TLS recovery, unchanged5s expiry and typed transport failure");
}return 0;}
'''

for key, value in {
    "CATEGORY": "\n".join([
        function(core, "static NSInteger category_from_value("),
        function(core, "static NSInteger category_from_string("),
        function(core, "static BOOL event_passes_context("),
    ]),
    "WAIT_EVENTS": function(core, "static NSDictionary *tool_wait_events("),
    "GET_DIAG": function(core, "static NSDictionary *tool_get_diag("),
    "GUARDED": core[core.index("static BOOL tool_is_heavy"):core.index("// Public domain boundary")],
    "METADATA": function(core, "NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)"),
    "OPERATIONS": function(core, "+ (NSArray<NSDictionary *> *)operations"),
    "EXECUTE": function(core, "+ (NSDictionary *)execute:"),
    "AGENT": agent,
    "HANDLE_VERIFIED": function(daemon, "static void handleVerifiedLocal("),
    "HANDLE_LOCAL": function(daemon, "static void handleLocal("),
    "SERVE_MACH": function(daemon, "static void serveMach("),
    "MACH_HOST": (root / "tests/mach_host_identity_fixture.inc.m").read_text(),
    "UNIX_LISTENER": function(daemon, "static int unixListener(void)"),
    "SERVE": function(daemon, "static dispatch_source_t serve("),
}.items():
    fixture = fixture.replace(key, value)
fixture = fixture.replace("ROOT", str(root)).replace("BASELINE", "1" if options.baseline_agent else "0")
fixture = fixture.replace("MULTIPROCESS", "1" if options.saturation else "0")
fixture += (root / "tests/agent_saturation_fixture.inc.m").read_text().replace("ROOT", str(root)) if options.saturation else "\nint main(void){return one_agent_main();}\n"
with tempfile.TemporaryDirectory(prefix="idh-agent-timing-") as work:
    work = Path(work)
    (work / "app").mkdir()
    (work / "src/session").mkdir(parents=True)
    for name in ["DHDeviceClient.h", "DHDeviceClient.m"]:
        content = (sdk / "app" / name).read_bytes()
        (work / "app" / name).write_bytes(content)
        print(f"SDK_SOURCE {name} SHA256 {hashlib.sha256(content).hexdigest()}", flush=True)
    (work / "src/session/idh_session_ipc.h").write_bytes((root / "src/session/idh_session_ipc.h").read_bytes())
    (work / "src/session/idh_mach_transport.h").write_bytes((root / "src/session/idh_mach_transport.h").read_bytes())
    ipc = (root / "src/session/idh_session_ipc.m").read_text()
    ipc = ipc.replace('#include "../hooks/behavior/hook_network.h"', '#include "'+str(root / 'src/hooks/behavior/hook_network.h')+'"')
    for old, new in [("/private/var/run/idhjd-v1.sock", work / "socket"), ("/private/var/db/idhjd-v1", work / "state"), ("/private/var/db/idhjd-v1/disabled", work / "state/disabled"), ("/private/var/db/idhjd-v1/listen-remote", work / "state/listen-remote")]:
        ipc = ipc.replace('@"'+old+'"', '@'+json.dumps(str(new)))
    ipc = ipc.replace(function(ipc, "BOOL IDHSessionModeEnabled(void)"), "extern BOOL IDHFixtureMode(void);\nBOOL IDHSessionModeEnabled(void){return IDHFixtureMode();}")
    # No client auth rewrite: ordinary-App calls the real Mach transport.
    # Explicit host name/euid API seams live in mach_host_identity_fixture.inc.m.
    (work / "src/session/idh_session_ipc.m").write_text(ipc)
    (work / "fixture.m").write_text(fixture)
    app = work / "Owned.app"
    app.mkdir()
    (app / "Info.plist").write_text('<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>Owned</string><key>CFBundleIdentifier</key><string>owned.demo</string></dict></plist>')
    sources = [work / "fixture.m", work / "app/DHDeviceClient.m", work / "src/session/idh_session_ipc.m"] + [root / p for p in ["daemon/idh_session_service.m", "daemon/idh_session_http.m", "daemon/idh_device_api.m", "daemon/idh_session_store.m", "daemon/idh_app_settings.m", "src/core/dh_app_settings_schema.m", "src/core/dh_capture_schema.m"]]
    command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-Wno-incomplete-implementation", "-Wno-deprecated-declarations", "-DDH_DEVICE_SESSIONS=1", '-DDH_VERSION_STR="2.0.0"', '-DIDH_MIN_SUPPORTED_IOS="15.0"', "-DIDH_ALIVE_GRACE_SECONDS=5", "-I"+str(root / "src/core"), "-I"+str(root / "src/server"), "-I"+str(root / "src/session"), "-framework", "Foundation", "-framework", "CoreFoundation", "-framework", "Security", "-lsqlite3"] + [str(p) for p in sources] + ["-o", str(app / "Owned")]
    subprocess.run(command, check=True)
    raise SystemExit(subprocess.run([str(app / "Owned")] + (["--saturation"] if options.saturation else []), timeout=65).returncode)
