"""Run real device service/HTTP/app-settings/storage against controlled OS identity seams.

No phone, CLI, UI or MCP server is involved. The Agent reply pump and OS app
control are fixtures; production domain routing, result validation, SQLite,
settings CAS, HTTP parser and frame byte transfer are executed unchanged.
"""
from pathlib import Path
from capability_source import read_capability_source
import json, subprocess, sys, tempfile
if sys.platform != "darwin":
    print("SKIP: device service contract requires macOS Foundation")
    raise SystemExit(0)
root=Path(__file__).resolve().parent.parent

def function(text, needle):
    start=text.index(needle); brace=text.index("{",start); depth=0; quote=False; escape=False
    for i in range(brace,len(text)):
        c=text[i]
        if quote:
            if escape: escape=False
            elif c=="\\": escape=True
            elif c=='"': quote=False
            continue
        if c=='"': quote=True; continue
        if c=="{": depth+=1
        elif c=="}":
            depth-=1
            if not depth: return text[start:i+1]
    raise AssertionError(needle)

core=read_capability_source(root)
metadata=function(core,"NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)")
public=function(core,"+ (NSArray<NSDictionary *> *)operations").replace("+ (NSArray<NSDictionary *> *)operations","static NSArray *public_operations(void)",1)
fixture=r'''#import <Foundation/Foundation.h>
#import <stdatomic.h>
#import <sys/socket.h>
#import <unistd.h>
#import "ROOT/daemon/idh_session_service.h"
#import "ROOT/daemon/idh_session_http.h"
#import "ROOT/daemon/idh_device_api.h"
#import "ROOT/src/session/idh_session_ipc.h"
#import "ROOT/src/core/dh_app_settings_schema.h"
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
static BOOL fixtureMode=YES;
static NSString *scopeFile,*agentExecutable;
static unsigned controlCalls;
static _Atomic int stopPump=0,badReply=0;
BOOL IDHFixtureMode(void){return fixtureMode;}
NSArray *idh_scope_read(void){return [NSDictionary dictionaryWithContentsOfFile:scopeFile][@"enabledBundles"]?:@[];}
NSDictionary *idh_scope_filter_reconcile(void){return @{@"ok":@YES,@"hostProjectionSeam":@YES};}
NSDictionary *idh_scope_apply(NSArray *add,NSArray *remove){NSMutableArray *scope=[idh_scope_read() mutableCopy];[scope removeObjectsInArray:remove];for(id x in add)if(![scope containsObject:x])[scope addObject:x];BOOL ok=[@{@"enabledBundles":scope} writeToFile:scopeFile atomically:YES];return @{@"ok":@(ok),@"scope":scope};}
NSDictionary *idh_apps_list(void){return @{@"ok":@YES,@"apps":@[]};}
NSData *idh_app_icon(__unused NSString *bundle){return nil;}
NSDictionary *idh_app_relaunch(__unused NSString *bundle){return @{@"ok":@YES,@"relaunched":@YES};}
NSDictionary *idh_app_control(NSString *bundle,BOOL relaunch,NSArray *expected){controlCalls++;return @{@"ok":@YES,@"bundleId":bundle,@"stopped":@YES,@"relaunched":@(relaunch),@"expectedPids":expected?:@[]};}
static NSDictionary *request(NSString *op,NSDictionary *args){return @{@"protocol":IDH_DEVICE_PROTOCOL,@"requestId":@"fixture-请求",@"operation":op,@"arguments":args};}
static NSDictionary *http(IDHSessionService *service,dispatch_queue_t queue,NSString *method,NSString *path,id body){
 int fds[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,fds))return nil;IDHSessionConfigureSocket(fds[0]);IDHSessionConfigureSocket(fds[1]);
 int server=fds[0];dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{IDHSessionHandleHTTP(server,service,queue);shutdown(server,SHUT_RDWR);close(server);});
 NSData *json=body?[NSJSONSerialization dataWithJSONObject:body options:0 error:NULL]:[NSData data];
 NSString *head=[NSString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: localhost\r\nContent-Length: %lu\r\n\r\n",method,path,(unsigned long)json.length];
 NSMutableData *wire=[[head dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];[wire appendData:json];IDHSessionWriteBytes(fds[1],wire.bytes,wire.length);shutdown(fds[1],SHUT_WR);
 NSMutableData *received=[NSMutableData new];char bytes[4096];ssize_t count;while((count=recv(fds[1],bytes,sizeof(bytes),0))>0)[received appendBytes:bytes length:(NSUInteger)count];close(fds[1]);
 NSData *separator=[@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];NSRange split=[received rangeOfData:separator options:0 range:NSMakeRange(0,received.length)];if(split.location==NSNotFound)return nil;
 NSString *headers=[[NSString alloc] initWithData:[received subdataWithRange:NSMakeRange(0,split.location)] encoding:NSUTF8StringEncoding];NSArray *status=[headers componentsSeparatedByString:@" "];
 NSData *payload=[received subdataWithRange:NSMakeRange(NSMaxRange(split),received.length-NSMaxRange(split))];id value=payload.length?[NSJSONSerialization JSONObjectWithData:payload options:0 error:NULL]:NSNull.null;
 return @{@"status":@([status[1] intValue]),@"body":value?:NSNull.null};
}
METADATA
PUBLIC
int main(void){@autoreleasepool{
 NSString *base=@"STATE";[[NSFileManager defaultManager] createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:NULL];scopeFile=[base stringByAppendingPathComponent:@"scope.plist"];
 [@{@"enabledBundles":@[@"owned.demo"]} writeToFile:scopeFile atomically:YES];NSString *manager=@"/controlled/Manager";
 IDHSessionService *service=[[IDHSessionService alloc] initWithManagerExecutable:manager scopePreferences:scopeFile];CHECK(service);service.apiStatus=@"listening";
 dispatch_queue_t queue=dispatch_queue_create("owned.fixture.state",DISPATCH_QUEUE_SERIAL);
 NSDictionary *local=[service localDeviceRequest:request(@"get_session_settings",@{}) executable:manager queue:queue];CHECK([local[@"ok"] boolValue]);
 NSDictionary *remote=http(service,queue,@"POST",@"/api/device",request(@"get_session_settings",@{}));CHECK([remote[@"status"] intValue]==200 && [remote[@"body"] isEqual:local]);
 NSDictionary *denied=[service localDeviceRequest:request(@"get_session_settings",@{}) executable:@"/other/App" queue:queue];CHECK([denied[@"error"][@"code"] isEqual:@"manager_required"]);
 for(NSString *retired in @[@"/api/device-profile",@"/api/sessions",@"/api/session-settings",@"/api/injection-scope",@"/api/apps",@"/api/apps/owned.demo/settings",@"/api/apps/owned.demo/events",@"/api/apps/relaunch",@"/api/apps/clear"]){
  CHECK([http(service,queue,@"GET",retired,nil)[@"status"] intValue]==404);
  CHECK([http(service,queue,@"POST",retired,@{@"bundleId":@"owned.demo",@"add":@[@"owned.demo"]})[@"status"] intValue]==404);
 }
 CHECK(controlCalls==0);
 CHECK([http(service,queue,@"GET",@"/api/mcp",nil)[@"status"] intValue]==404);CHECK([http(service,queue,@"GET",@"/",nil)[@"status"] intValue]==404);
 CHECK([http(service,queue,@"POST",@"/api/device",@{@"jsonrpc":@"2.0",@"id":@1,@"method":@"tools/list"})[@"status"] intValue]==400);
 for(NSDictionary *op in IDHDeviceOperations()){
  NSDictionary *bad=http(service,queue,@"POST",@"/api/device",request(op[@"name"],@{@"__unknown":@1}));
  CHECK([bad[@"status"] intValue]==200 && [bad[@"body"][@"error"][@"code"] isEqual:@"invalid_arguments"]);
 }
 CHECK(controlCalls==0);
 NSDictionary *settings=local[@"data"];NSDictionary *write=request(@"set_session_settings",@{@"revision":settings[@"revision"],@"deviceSession":@{@"maxRecords":@1999}});
 CHECK([[service localDeviceRequest:write executable:manager queue:queue][@"ok"] boolValue]);remote=http(service,queue,@"POST",@"/api/device",request(@"get_session_settings",@{}));CHECK([remote[@"body"][@"data"][@"deviceSession"][@"maxRecords"] isEqual:@1999]);
 CHECK([http(service,queue,@"POST",@"/api/device",write)[@"body"][@"error"][@"code"] isEqual:@"revision_conflict"]);
 NSDictionary *app=[service localDeviceRequest:request(@"get_app_settings",@{@"bundleId":@"owned.demo"}) executable:manager queue:queue][@"data"];CHECK(app[@"settings"]);
 NSMutableDictionary *draft=[NSJSONSerialization JSONObjectWithData:[NSJSONSerialization dataWithJSONObject:app[@"settings"] options:0 error:NULL] options:NSJSONReadingMutableContainers error:NULL];draft[@"logging"][@"maxEntries"]=@1999;
 NSDictionary *appWrite=request(@"set_app_settings",@{@"bundleId":@"owned.demo",@"revision":app[@"revision"],@"settings":draft,@"processGenerations":@[]});CHECK([[service localDeviceRequest:appWrite executable:manager queue:queue][@"ok"] boolValue]);
 NSDictionary *conflict=http(service,queue,@"POST",@"/api/device",appWrite)[@"body"];CHECK([conflict[@"error"][@"code"] isEqual:@"revision_conflict"] && conflict[@"error"][@"details"][@"settings"] && conflict[@"error"][@"details"][@"catalogue"]);
 NSDictionary *offline=http(service,queue,@"POST",@"/api/device",request(@"capabilities.list",@{}))[@"body"];CHECK([offline[@"data"][@"operations"] count]==19 && ![offline[@"data"][@"source"][@"processAvailable"] boolValue]);
 NSString *appDir=[base stringByAppendingPathComponent:@"Owned.app"];[[NSFileManager defaultManager] createDirectoryAtPath:appDir withIntermediateDirectories:YES attributes:nil error:NULL];[@{@"CFBundleExecutable":@"Owned",@"CFBundleIdentifier":@"owned.demo"} writeToFile:[appDir stringByAppendingPathComponent:@"Info.plist"] atomically:YES];agentExecutable=[appDir stringByAppendingPathComponent:@"Owned"];
 NSString *generation=NSUUID.UUID.UUIDString.lowercaseString;NSDictionary *presence=@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"agent_presence",@"processGeneration":generation,@"agentBuild":@"2.0.0"};
 __block NSDictionary *announced;dispatch_sync(queue,^{announced=[service handleLocalMessage:presence executable:agentExecutable pid:getpid() audit:[NSData data]];});CHECK([announced[@"ok"] boolValue]);
 dispatch_semaphore_t pumped=dispatch_semaphore_create(0);dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{@autoreleasepool{
  while(!atomic_load(&stopPump)){__block NSDictionary *reply;dispatch_sync(queue,^{reply=[service handleLocalMessage:presence executable:agentExecutable pid:getpid() audit:[NSData data]];});NSDictionary *call=reply[@"call"];if(call){NSDictionary *result=atomic_exchange(&badReply,0)?@{@"content":@[],@"structuredContent":@{},@"isError":@NO}:[call[@"name"] isEqual:@"capabilities.list"]?IDHCapabilitySuccess(@{@"operations":public_operations()}):IDHCapabilitySuccess(@{@"fixture":@"executed"});dispatch_sync(queue,^{[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"agent_result",@"processGeneration":generation,@"id":call[@"id"],@"result":result} executable:agentExecutable pid:getpid() audit:[NSData data]];});}usleep(1000);}
  dispatch_semaphore_signal(pumped);
 }});
 NSDictionary *bound=@{@"bundleId":@"owned.demo",@"processGeneration":generation};NSDictionary *catalog=http(service,queue,@"POST",@"/api/device",request(@"capabilities.list",bound))[@"body"];CHECK([catalog[@"ok"] boolValue] && [catalog[@"data"][@"operations"] count]==101 && [catalog[@"data"][@"source"][@"processGeneration"] isEqual:generation]);
 NSDictionary *stale=http(service,queue,@"POST",@"/api/device",request(@"capabilities.list",@{@"bundleId":@"owned.demo",@"processGeneration":NSUUID.UUID.UUIDString.lowercaseString}))[@"body"];CHECK([stale[@"error"][@"code"] isEqual:@"stale_generation"]);
 atomic_store(&badReply,1);NSDictionary *invalid=http(service,queue,@"POST",@"/api/device",request(@"get_stats",bound))[@"body"];CHECK([invalid[@"error"][@"code"] isEqual:@"protocol_mismatch"]);
 NSDictionary *stopStale=http(service,queue,@"POST",@"/api/device",request(@"stop_app",@{@"bundleId":@"owned.demo",@"processGenerations":@[]}))[@"body"];CHECK([stopStale[@"error"][@"code"] isEqual:@"stale_generation"] && controlCalls==0);
 NSDictionary *stop=[service localDeviceRequest:request(@"stop_app",@{@"bundleId":@"owned.demo",@"processGenerations":@[generation]}) executable:manager queue:queue];CHECK([stop[@"ok"] boolValue] && controlCalls==1 && [stop[@"data"][@"expectedPids"] isEqual:@[@(getpid())]]);
 fixtureMode=NO;[@{@"enabledBundles":@[]} writeToFile:scopeFile atomically:YES];__block NSDictionary *registrations;dispatch_sync(queue,^{registrations=[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"registrations"} executable:manager pid:getpid() audit:[NSData data]];});CHECK(registrations[@"agents"][@"owned.demo"] && ![registrations[@"modeEnabled"] boolValue]);
 __block NSDictionary *disabledReply;dispatch_sync(queue,^{disabledReply=[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"set_mode",@"enabled":@NO} executable:manager pid:getpid() audit:[NSData data]];});CHECK([disabledReply[@"ok"] boolValue] && [[NSFileManager defaultManager] fileExistsAtPath:IDHSessionModeDisabledPath]);
 __block NSDictionary *enabledReply;dispatch_sync(queue,^{enabledReply=[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"set_mode",@"enabled":@YES} executable:manager pid:getpid() audit:[NSData data]];});CHECK([enabledReply[@"ok"] boolValue] && ![[NSFileManager defaultManager] fileExistsAtPath:IDHSessionModeDisabledPath]);
 atomic_store(&stopPump,1);CHECK(dispatch_semaphore_wait(pumped,dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC))==0);
 puts("PASS real service+HTTP: local/remote same domain path, persisted CAS, full conflict details, strict request/no MCP, actual13+82 catalogue, stale/result rejection, control-set fence, resident presence separate from policy");
}return 0;}
'''
with tempfile.TemporaryDirectory(prefix="idh-device-suite-") as temp:
    temp=Path(temp);state=temp/"state"
    fixture=fixture.replace("ROOT",str(root)).replace("STATE",str(state)).replace("METADATA",metadata).replace("PUBLIC",public)
    # Source byte transport/frame implementation remains actual production code;
    # fixture paths and mode permission probe are the explicitly controlled seams.
    ipc=(root/"src/session/idh_session_ipc.m").read_text()
    ipc=ipc.replace('@"/private/var/run/idhjd-v1.sock"','@'+json.dumps(str(temp/'socket')))
    ipc=ipc.replace('@"/private/var/db/idhjd-v1"','@'+json.dumps(str(state))).replace('@"/private/var/db/idhjd-v1/disabled"','@'+json.dumps(str(state/'disabled'))).replace('@"/private/var/db/idhjd-v1/listen-remote"','@'+json.dumps(str(state/'listen-remote')))
    mode=function(ipc,"BOOL IDHSessionModeEnabled(void)")
    ipc=ipc.replace(mode,'extern BOOL IDHFixtureMode(void);\nBOOL IDHSessionModeEnabled(void){return IDHFixtureMode();}')
    (temp/'fixture.m').write_text(fixture);(temp/'ipc.m').write_text(ipc)
    cmd=["xcrun","clang","-fobjc-arc","-fblocks","-Wall","-Wextra","-Werror",'-DDH_VERSION_STR="2.0.0"','-DIDH_MIN_SUPPORTED_IOS="15.0"',"-I"+str(root/'src/session'),"-framework","Foundation","-framework","CoreFoundation","-framework","Security","-lsqlite3",str(temp/'fixture.m'),str(temp/'ipc.m'),str(root/'src/session/idh_mach_transport.c')]+[str(root/p) for p in ["daemon/idh_session_service.m","daemon/idh_session_http.m","daemon/idh_device_api.m","daemon/idh_session_store.m","daemon/idh_app_settings.m","src/core/dh_app_settings_schema.m","src/core/dh_capture_schema.m"]]+["-o",str(temp/'test')]
    subprocess.run(cmd,check=True)
    subprocess.run([str(temp/'test')],check=True,timeout=30)
