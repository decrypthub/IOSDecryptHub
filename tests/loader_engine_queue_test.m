// Actual Loader TU; only bundle/RPC/dladdr/dlopen/log sinks are host seams.
// Authorized RPC must remain background; engine loading must execute main queue.
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <os/log.h>
#include <dlfcn.h>
#include <stdatomic.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
static _Atomic unsigned requests,loads;static _Atomic bool wrongThread,wrongPath;
@interface QueueBundle:NSObject
+ (instancetype)mainBundle; - (NSString *)bundleIdentifier;
@end
@implementation QueueBundle
+ (instancetype)mainBundle{return [self new];}
- (NSString *)bundleIdentifier{return @"org.decrypthub.host.queue";}
@end
static int hostDladdr(const void *address,Dl_info *info){(void)address;memset(info,0,sizeof(*info));info->dli_fname="/owned/bootstrap/usr/lib/TweakInject/IOSDecryptHubLoader.dylib";return 1;}
static void *hostDlopen(const char *path,int flags){if(!NSThread.isMainThread)atomic_store(&wrongThread,true);if(strcmp(path,"/owned/bootstrap/usr/lib/IOSDecryptHub/decrypt_helper.dylib")||flags!=RTLD_NOW)atomic_store(&wrongPath,true);atomic_fetch_add(&loads,1);return (void*)1;}
#undef os_log_with_type
static void hostEntryLog(const char *format,pid_t pid,const char *version){(void)format;(void)pid;(void)version;}
#define os_log_with_type(log,type,format,...) hostEntryLog(format,__VA_ARGS__)
#define NSBundle QueueBundle
#define IDHSessionRequestWithTimeout hostBootstrap
#define dladdr hostDladdr
#define dlopen hostDlopen
#ifndef IDH_LOADER_SOURCE
#define IDH_LOADER_SOURCE "../src/loader.m"
#endif
#include IDH_LOADER_SOURCE
#undef dlopen
#undef dladdr
#undef IDHSessionRequestWithTimeout
#undef NSBundle
#undef os_log_with_type
NSDictionary *hostBootstrap(NSDictionary *request,unsigned ms){assert(!NSThread.isMainThread&&ms==20&&[request[@"action"] isEqual:@"loader_bootstrap"]);atomic_fetch_add(&requests,1);return @{@"ok":@YES,@"scopeEnabled":@(getenv("IDH_LOADER_TEST_DENIED")==NULL)};}
int main(int argc,const char *argv[]){@autoreleasepool{(void)argc;(void)argv;BOOL denied=getenv("IDH_LOADER_TEST_DENIED")!=NULL;NSTimeInterval end=NSProcessInfo.processInfo.systemUptime+2;while(!atomic_load(&loads)&&NSProcessInfo.processInfo.systemUptime<end){[NSRunLoop.currentRunLoop runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.005]];}BOOL ok=atomic_load(&loads)==(denied?0U:1U)&&atomic_load(&requests)==1&&!atomic_load(&wrongThread)&&!atomic_load(&wrongPath);printf("%s scope_denied_means_no_Agent_or_authorized_engine_main_queue requests=%u loads=%u wrongThread=%d wrongPath=%d host_seams=bundle,RPC,dladdr,dlopen,log\n",ok?"PASS":"FAIL",atomic_load(&requests),atomic_load(&loads),atomic_load(&wrongThread),atomic_load(&wrongPath));return ok?0:1;}}
