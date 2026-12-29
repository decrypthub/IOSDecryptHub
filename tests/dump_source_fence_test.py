"""Exercise real Agent HTTP Dump dispatch and actual TCP daemon proxy receipts.

The Dump manager returns controlled files/status (no real iOS unpack). The
request parser, generation guard, JSON/file senders, TCP connect/header gate,
and complete daemon HTTP/domain/presence code are production implementations.
"""
from pathlib import Path
import json
import argparse
import re
import subprocess
import sys
import tempfile

if sys.platform != "darwin":
    print("SKIP: Dump TCP source fence fixture requires macOS Foundation")
    raise SystemExit(0)
root = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument("--resources", action="store_true")
resources = parser.parse_args().resources
source = (root / "src/server/http_server.m").read_text()


def function(text, needle):
    start = text.index(needle)
    brace = text.index("{", start)
    depth, quoted, escaped = 0, False, False
    for i in range(brace, len(text)):
        c = text[i]
        if quoted:
            if escaped: escaped = False
            elif c == "\\": escaped = True
            elif c == '"': quoted = False
            continue
        if c == '"': quoted = True; continue
        if c == "{": depth += 1
        elif c == "}":
            depth -= 1
            if not depth: return text[start:i + 1]
    raise AssertionError(needle)


connection = function(source, "static void handle_connection(")
dump_functions = ["handle_dump_images", "handle_dump_start", "handle_dump_status", "send_file_as_download", "handle_dump_download", "handle_dump_image_download"]
if resources:
    dump_functions += ["handle_files_list", "handle_files_preview", "handle_files_download", "sym_name_collect_cb", "handle_symbols_images", "handle_symbols"]
stubs = []
for name in sorted(set(re.findall(r"\b(handle_\w+)\(fd", connection)) - set(dump_functions) - {"handle_mcp", "handle_index", "handle_wechat_png"}):
    signature = function(source, "static void " + name + "(").split("{", 1)[0]
    stubs.append(signature + '{send_text(fd,501,@"unrelated fixture route");}')

fixture = r'''
#import <Foundation/Foundation.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#import "ROOT/daemon/idh_session_service.h"
#import "ROOT/daemon/idh_session_http.h"
#import "ROOT/src/core/dh_health.h"
#import "ROOT/src/core/dh_app_settings_schema.h"
#import "ROOT/src/core/dump_manager.h"
#import "ROOT/src/core/dh_files.h"
#import "ROOT/src/core/dh_symtab.h"
#import "ROOT/src/session/idh_session_ipc.h"
#import "ROOT/src/session/idh_process_resource_fence.h"
#define DH_HTTP_MAX_HEADER (64*1024)
#define DH_HTTP_MAX_BODY (2*1024*1024)
#define RESOURCE_TESTS RESOURCE_MODE
#define CHECK(v) do{if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
static NSString *generationA,*generationB,*artifact,*executable;
static _Thread_local const char *receiverGeneration;
static _Atomic unsigned dumpStarts,rawMode,scopeFailures;
static dispatch_queue_t stateQueue;
static IDHSessionService *service;
BOOL IDHFixtureMode(void){return YES;}
NSArray *idh_scope_read(void){return @[@"owned.demo"];}
NSDictionary *idh_scope_filter_reconcile(void){return @{@"ok":@YES,@"hostProjectionSeam":@YES};}
NSDictionary *idh_scope_apply(__unused NSArray *a,__unused NSArray *b){return @{@"ok":@YES};}
NSDictionary *idh_apps_list(void){return @{@"ok":@YES,@"apps":@[]};}
NSData *idh_app_icon(__unused NSString *b){return nil;}
NSDictionary *idh_app_control(__unused NSString *b,__unused BOOL r,__unused NSArray *p){return @{@"ok":@YES};}
NSDictionary *idh_app_relaunch(__unused NSString *b){return @{@"ok":@YES};}
NSString *DHProcessGeneration(void){return receiverGeneration?@(receiverGeneration):generationA;}
void dh_net_mark_internal_fd(__unused int fd){}
void dh_diag_append(__unused int b,__unused const char *l,__unused const char *m){}
@implementation DHDumpManager
+ (instancetype)shared{static DHDumpManager *m;static dispatch_once_t once;dispatch_once(&once,^{m=[self new];});return m;}
- (NSDictionary *)listImagesDict{return @{@"images":@[@{@"name":@"Owned"}]};}
- (BOOL)startDump:(NSString *)mode{if(![@[@"bin",@"ipa"] containsObject:mode])return NO;atomic_fetch_add(&dumpStarts,1);return YES;}
- (NSDictionary *)statusDict{return @{@"state":@"done",@"progress":@100};}
- (NSString *)artifactPathForKind:(__unused NSString *)kind{return artifact;}
- (NSString *)decryptImageNamed:(NSString *)name error:(NSError **)error{
 if(![name isEqual:@"Owned"]){if(error)*error=[NSError errorWithDomain:@"owned.fixture" code:1 userInfo:@{NSLocalizedDescriptionKey:@"missing image"}];return nil;}
 NSString *copy=[artifact stringByAppendingString:@".image"];[[NSFileManager defaultManager] copyItemAtPath:artifact toPath:copy error:NULL];return copy;
}
@end
RESOURCE_HELPERS
IO
QUERY
HEADERS
SENDERS
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-parameter"
STUBS
#pragma clang diagnostic pop
DUMP_HANDLERS
CONNECTION
static int listenTCP(uint16_t *port){
 int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return -1;int yes=1;setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&yes,sizeof(yes));
 struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};socklen_t n=sizeof(addr);
 if(bind(fd,(void *)&addr,sizeof(addr)) || listen(fd,8) || getsockname(fd,(void *)&addr,&n)){close(fd);return -1;}*port=ntohs(addr.sin_port);return fd;
}
static void rawResponse(int fd){
 char request[4096];(void)recv(fd,request,sizeof(request),0);unsigned mode=atomic_load(&rawMode);
 NSString *g=(mode==2 || mode==10)?generationB:generationA;NSString *p=[NSString stringWithFormat:@"%d",mode==3?getpid()+1:getpid()];
 NSMutableString *headers=[NSMutableString new];
 if(mode!=1 && mode!=7)[headers appendFormat:@"X-IDH-Process-Generation: %@\r\n",g];
 if(mode!=1 && mode!=8)[headers appendFormat:@"X-IDH-Process-Pid: %@\r\n",p];
 if(mode==4)[headers appendFormat:@"x-idh-process-generation: %@\r\n",g];
 if(mode==5)[headers appendFormat:@"x-idh-process-pid: %@\r\n",p];
 if(mode==9)[headers appendString:@" folded: invalid\r\n"];
 NSData *body=[(mode==10?@"{\"error\":\"FILE_FROM_B_ERROR\"}":mode==6?@"{\"ok\":false,\"error\":\"owned_not_ready\"}":@"UNTRUSTED_BINARY_MUST_NOT_ESCAPE") dataUsingEncoding:NSUTF8StringEncoding];
 NSString *head=[NSString stringWithFormat:@"HTTP/1.1 %d %@\r\n%@Content-Type: application/octet-stream\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",(mode==6 || mode==10)?404:200,(mode==6 || mode==10)?@"Not Found":@"OK",headers,(unsigned long)body.length];
 NSData *bytes=[head dataUsingEncoding:NSUTF8StringEncoding];IDHSessionWriteBytes(fd,bytes.bytes,bytes.length);IDHSessionWriteBytes(fd,body.bytes,body.length);close(fd);
}
static void runListener(int fd,unsigned kind){
 dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{for(;;){int client=accept(fd,NULL,NULL);if(client<0)break;IDHSessionConfigureSocket(client);dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{@autoreleasepool{
  if(kind==0){IDHSessionHandleHTTP(client,service,stateQueue);close(client);}
  else if(kind==3)rawResponse(client);
  else {
#if RESOURCE_TESTS
   observeResourceRequest(client);
#endif
   receiverGeneration=(kind==1?generationA:generationB).UTF8String;handle_connection(client);if(processResourceResponse)atomic_fetch_add(&scopeFailures,1);receiverGeneration=NULL;}
 }});}});
}
static NSDictionary *request(uint16_t port,NSString *method,NSString *path){
 int fd=socket(AF_INET,SOCK_STREAM,0);IDHSessionConfigureSocket(fd);struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};if(connect(fd,(void *)&addr,sizeof(addr))){close(fd);return nil;}
 NSString *text=[NSString stringWithFormat:@"%@ %@ HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",method,path];NSData *wire=[text dataUsingEncoding:NSUTF8StringEncoding];IDHSessionWriteBytes(fd,wire.bytes,wire.length);
 NSMutableData *received=[NSMutableData new];char bytes[8192];ssize_t n;while((n=recv(fd,bytes,sizeof(bytes),0))>0)[received appendBytes:bytes length:(NSUInteger)n];close(fd);
 NSRange split=[received rangeOfData:[@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding] options:0 range:NSMakeRange(0,received.length)];if(split.location==NSNotFound)return nil;
 NSString *head=[[NSString alloc] initWithData:[received subdataWithRange:NSMakeRange(0,split.location)] encoding:NSISOLatin1StringEncoding];NSArray *lines=[head componentsSeparatedByString:@"\r\n"];NSMutableDictionary *headers=[NSMutableDictionary new];
 for(NSUInteger i=1;i<lines.count;i++){NSRange colon=[lines[i] rangeOfString:@":"];if(colon.location!=NSNotFound)headers[[lines[i] substringToIndex:colon.location].lowercaseString]=[[lines[i] substringFromIndex:NSMaxRange(colon)] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];}
 NSData *body=[received subdataWithRange:NSMakeRange(NSMaxRange(split),received.length-NSMaxRange(split))];id value=body.length?[NSJSONSerialization JSONObjectWithData:body options:0 error:NULL]:nil;
 return @{@"status":@([[lines[0] componentsSeparatedByString:@" "][1] integerValue]),@"headers":headers,@"body":body,@"json":value?:NSNull.null};
}
static BOOL receiptOK(NSDictionary *r,NSString *g){return [r[@"headers"][@"x-idh-process-generation"] isEqual:g] && [r[@"headers"][@"x-idh-process-pid"] intValue]==getpid();}
static void fact(NSString *event,NSDictionary *r){NSData *json=[NSJSONSerialization dataWithJSONObject:@{@"event":event,@"status":r[@"status"],@"headers":r[@"headers"],@"json":r[@"json"],@"bodyBytes":@([r[@"body"] length])} options:NSJSONWritingSortedKeys error:NULL];fwrite(json.bytes,1,json.length,stdout);putchar(10);fflush(stdout);}
static void advertise(uint16_t port){dispatch_sync(stateQueue,^{[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"agent_presence",@"processGeneration":generationA,@"agentBuild":@DH_VERSION_STR,@"httpPort":@(port)} executable:executable pid:getpid() audit:NSData.data];});}
int main(void){@autoreleasepool{
 generationA=NSUUID.UUID.UUIDString.lowercaseString;generationB=NSUUID.UUID.UUIDString.lowercaseString;
 NSString *state=IDHSessionStateDirectory;[[NSFileManager defaultManager] createDirectoryAtPath:state withIntermediateDirectories:YES attributes:nil error:NULL];NSString *scope=[state stringByAppendingPathComponent:@"scope.plist"];[@{@"enabledBundles":@[@"owned.demo"]} writeToFile:scope atomically:YES];
 NSString *app=[state stringByAppendingPathComponent:@"Owned.app"];[[NSFileManager defaultManager] createDirectoryAtPath:app withIntermediateDirectories:YES attributes:nil error:NULL];[@{@"CFBundleExecutable":@"Owned",@"CFBundleIdentifier":@"owned.demo"} writeToFile:[app stringByAppendingPathComponent:@"Info.plist"] atomically:YES];executable=[app stringByAppendingPathComponent:@"Owned"];
 artifact=[state stringByAppendingPathComponent:@"owned.bin"];NSMutableData *payload=[NSMutableData dataWithLength:3*65536+13];memset(payload.mutableBytes,0x45,payload.length);CHECK([payload writeToFile:artifact atomically:YES]);
RESOURCE_SETUP
 service=[[IDHSessionService alloc] initWithManagerExecutable:@"/controlled/Manager" scopePreferences:scope];CHECK(service);stateQueue=dispatch_queue_create("owned.dump.state",DISPATCH_QUEUE_SERIAL);
 uint16_t proxyPort,portA,portB,rawPort;int proxy=listenTCP(&proxyPort),a=listenTCP(&portA),b=listenTCP(&portB),raw=listenTCP(&rawPort);CHECK(proxy>=0 && a>=0 && b>=0 && raw>=0);runListener(proxy,0);runListener(a,1);runListener(b,2);runListener(raw,3);advertise(portA);
RESOURCE_CHECKS
 NSString *base=@"/api/apps/owned.demo/tools/dump";NSString *selector=[@"?processGeneration=" stringByAppendingString:generationA];
 for(NSString *suffix in @[@"/status",@"/images",@"/download?kind=bin",@"/image?name=Owned"]){NSString *join=[suffix containsString:@"?"]?@"&":@"?";NSString *path=[NSString stringWithFormat:@"%@%@%@processGeneration=%@",base,suffix,join,generationA];NSDictionary *r=request(proxyPort,@"GET",path);CHECK([r[@"status"] intValue]==200 && receiptOK(r,generationA));if([suffix hasPrefix:@"/download"] || [suffix hasPrefix:@"/image?"])CHECK([r[@"body"] isEqual:payload]);fact(suffix,r);}
 NSDictionary *start=request(proxyPort,@"POST",[base stringByAppendingString:selector]);CHECK([start[@"status"] intValue]==200 && [start[@"json"][@"started"] boolValue] && receiptOK(start,generationA));CHECK(atomic_load(&dumpStarts)==1);
 NSDictionary *directMissing=request(portA,@"POST",@"/api/dump");CHECK([directMissing[@"status"] intValue]==400 && receiptOK(directMissing,generationA) && atomic_load(&dumpStarts)==1);
 NSDictionary *directStale=request(portB,@"POST",[@"/api/dump" stringByAppendingString:selector]);CHECK([directStale[@"status"] intValue]==409 && [directStale[@"json"][@"error"] isEqual:@"stale_generation"] && receiptOK(directStale,generationB) && atomic_load(&dumpStarts)==1);fact(@"actual_receiver_B_rejects_A_before_mutation",directStale);
 for(NSString *query in @[@"",@"?processGeneration=bad",[@"?processGeneration=" stringByAppendingString:generationA.uppercaseString], [NSString stringWithFormat:@"?processGeneration=%@&processGeneration=%@",generationA,generationA]]){
  NSDictionary *r=request(proxyPort,@"GET",[[base stringByAppendingString:@"/status"] stringByAppendingString:query]);BOOL uppercase=[query containsString:generationA.uppercaseString];CHECK([r[@"status"] intValue]==(uppercase?200:400));
 }
 NSDictionary *stale=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@/status?processGeneration=%@",base,generationB]);CHECK([stale[@"status"] intValue]==409);
 // Directory preflight still says A, but the port now belongs to receiving
 // Agent B. B itself rejects A before startDump and returns its actual B receipt.
 advertise(portB);NSDictionary *reused=request(proxyPort,@"POST",[base stringByAppendingString:selector]);CHECK([reused[@"status"] intValue]==409 && [reused[@"json"][@"error"] isEqual:@"process_source_mismatch"] && atomic_load(&dumpStarts)==1);fact(@"proxy_does_not_forge_expected_A_receipt",reused);
 advertise(rawPort);unsigned rejected=0;
 for(NSNumber *mode in @[@1,@2,@3,@4,@5,@7,@8,@9]){atomic_store(&rawMode,mode.unsignedIntValue);NSDictionary *r=request(proxyPort,@"GET",[[base stringByAppendingString:@"/download"] stringByAppendingString:selector]);CHECK([r[@"status"] intValue]==409 && [r[@"json"][@"error"] isEqual:@"process_source_mismatch"]);NSString *text=[[NSString alloc] initWithData:r[@"body"] encoding:NSUTF8StringEncoding];CHECK(![text containsString:@"UNTRUSTED_BINARY"] && !r[@"headers"][@"x-idh-process-generation"]);rejected++;fact([NSString stringWithFormat:@"unproved_upstream_case_%@",mode],r);}
 atomic_store(&rawMode,6);NSDictionary *semantic=request(proxyPort,@"GET",[[base stringByAppendingString:@"/status"] stringByAppendingString:selector]);CHECK([semantic[@"status"] intValue]==404 && [semantic[@"json"][@"error"] isEqual:@"owned_not_ready"] && receiptOK(semantic,generationA));
 advertise(portA);NSDictionary *imageError=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@/image?name=Missing&processGeneration=%@",base,generationA]);CHECK([imageError[@"status"] intValue]==404 && receiptOK(imageError,generationA));CHECK(!atomic_load(&scopeFailures));
 // Recheck direct Agent receipt scope after Dump requests: no identity header
 // leaks onto unrelated routes. This is not a TrollStore runtime test.
 NSDictionary *unrelated=request(portA,@"GET",@"/not-a-dump");CHECK(!unrelated[@"headers"][@"x-idh-process-generation"]);
 printf("PASS real TCP Dump proxy: JSON/start/status/images + %lu-byte file/image, actual Agent generation gate/receipts, selector required/duplicate/stale, port-reused B mutation blocked, %u missing/wrong/duplicate/folded receipt bodies withheld, matching semantic errors preserved\n",(unsigned long)payload.length,rejected);
 close(proxy);close(a);close(b);close(raw);
}return 0;}
'''

headers = source[source.index("static _Thread_local BOOL processResourceResponse"):source.index("// extraHeaders:")]
fixture = fixture.replace("ROOT", str(root)).replace("\nIO\n", "\n" + function(source, "static BOOL write_all(") + "\n")
fixture = fixture.replace("QUERY", function(source, "static NSString *url_decode(") + "\n" + function(source, "static NSDictionary *parse_query("))
fixture = fixture.replace("HEADERS", headers)
fixture = fixture.replace("SENDERS", "\n".join(function(source, needle) for needle in ["static void send_response_ex(", "static void send_response(", "static void send_json(", "static void send_text("]))
fixture = fixture.replace("STUBS", "\n".join(stubs))
fixture = fixture.replace("DUMP_HANDLERS", "\n".join(function(source, "static void " + name + "(") for name in dump_functions))
fixture = fixture.replace("CONNECTION", connection)
resource_parts = (root / "tests/process_resource_fence_fixture.inc.m").read_text().split("// === RESOURCE_SETUP ===") if resources else ["", ""]
resource_checks = resource_parts[1].split("// === RESOURCE_CHECKS ===") if resources else ["", ""]
fixture = fixture.replace("RESOURCE_HELPERS", resource_parts[0]).replace("RESOURCE_SETUP", resource_checks[0]).replace("RESOURCE_CHECKS", resource_checks[1]).replace("RESOURCE_MODE", "1" if resources else "0")
with tempfile.TemporaryDirectory(prefix="idh-dump-source-") as temp:
    temp = Path(temp)
    ipc = (root / "src/session/idh_session_ipc.m").read_text()
    ipc = ipc.replace('#include "../hooks/behavior/hook_network.h"', '#include "'+str(root / 'src/hooks/behavior/hook_network.h')+'"')
    for old, new in [("/private/var/run/idhjd-v1.sock", temp / "socket"), ("/private/var/db/idhjd-v1", temp / "state"), ("/private/var/db/idhjd-v1/disabled", temp / "state/disabled"), ("/private/var/db/idhjd-v1/listen-remote", temp / "state/listen-remote")]:
        ipc = ipc.replace('@"'+old+'"', '@'+json.dumps(str(new)))
    ipc = ipc.replace(function(ipc, "BOOL IDHSessionModeEnabled(void)"), "extern BOOL IDHFixtureMode(void);\nBOOL IDHSessionModeEnabled(void){return IDHFixtureMode();}")
    (temp / "fixture.m").write_text(fixture)
    (temp / "ipc.m").write_text(ipc)
    sources = [temp / "fixture.m", temp / "ipc.m", root / "src/session/idh_mach_transport.c"] + [root / p for p in ["daemon/idh_session_service.m", "daemon/idh_session_http.m", "daemon/idh_device_api.m", "daemon/idh_session_store.m", "daemon/idh_app_settings.m", "src/core/dh_app_settings_schema.m", "src/core/dh_capture_schema.m"]]
    if resources:
        # Only the App-container root is controlled; actual filesystem path
        # restrictions, text/hex formatting, preview limits and file I/O run.
        files = (root / "src/core/dh_files.m").read_text()
        files = files.replace(function(files, "static NSString *dh_files_container(void)"), "extern NSString *IDHFixtureFilesContainer(void);\nstatic NSString *dh_files_container(void){return IDHFixtureFilesContainer();}")
        files += "\n" + function((root / "src/core/log_store.m").read_text(), "NSString *DHHexFromData(")
        files += "\n" + function((root / "src/core/log_store.m").read_text(), "NSString *DHHexDumpFromData(")
        (temp / "files.m").write_text(files)
        sources.append(temp / "files.m")
    command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Werror", "-Wno-incompatible-pointer-types", "-DDH_DEVICE_SESSIONS=1", '-DDH_VERSION_STR="2.0.0"', '-DIDH_MIN_SUPPORTED_IOS="15.0"', "-I"+str(root / "src/core"), "-I"+str(root / "src/session"), "-framework", "Foundation", "-framework", "CoreFoundation", "-framework", "Security", "-lsqlite3"] + [str(p) for p in sources] + ["-o", str(temp / "test")]
    subprocess.run(command, check=True)
    raise SystemExit(subprocess.run([str(temp / "test")], timeout=25).returncode)
