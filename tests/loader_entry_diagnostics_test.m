// Host-only constructor observation; policy denial prevents engine loading/retries.
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <os/log.h>
#include <stdatomic.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
static _Atomic unsigned entries,requests,completed;
static pthread_mutex_t requestLock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t requestGate=PTHREAD_COND_INITIALIZER;
static BOOL releaseRequest;
// A command-line host executable has no bundle identifier. This explicit seam
// makes it an eligible owned fixture without changing the production filter.
@interface TestBundle : NSObject
+ (instancetype)mainBundle;
- (NSString *)bundleIdentifier;
@end
@implementation TestBundle
+ (instancetype)mainBundle { return [self new]; }
- (NSString *)bundleIdentifier { return @"org.decrypthub.host-observation-fixture"; }
@end
static __attribute__((unused)) void entryLog(const char *format,pid_t pid,const char *version) {
 assert(strstr(format,"loader_entry") && !strstr(format,"bundle") && !strstr(format,"path"));
 assert(pid==getpid() && !strcmp(version,DH_VERSION_STR));atomic_fetch_add(&entries,1);
}
#undef os_log_with_type
#define os_log_with_type(log,type,format,...) entryLog(format,__VA_ARGS__)
#define IDHSessionRequestWithTimeout testBootstrap
#define NSBundle TestBundle
#ifndef IDH_LOADER_SOURCE
#define IDH_LOADER_SOURCE "../src/loader.m"
#endif
#include IDH_LOADER_SOURCE
#undef NSBundle
#undef IDHSessionRequestWithTimeout
#undef os_log_with_type
NSDictionary *testBootstrap(NSDictionary *request,unsigned timeout) {
 assert([request[@"action"] isEqual:@"loader_bootstrap"] && timeout==20);
 assert(!NSThread.isMainThread);
 atomic_fetch_add(&requests,1);
 pthread_mutex_lock(&requestLock);while(!releaseRequest)pthread_cond_wait(&requestGate,&requestLock);pthread_mutex_unlock(&requestLock);
 atomic_fetch_add(&completed,1);return @{@"ok":@NO,@"scopeEnabled":@NO};
}
int main(void) { @autoreleasepool {
 NSTimeInterval end=NSProcessInfo.processInfo.systemUptime+2;
 while((!atomic_load(&entries)||!atomic_load(&requests)) && NSProcessInfo.processInfo.systemUptime<end)usleep(1000);
 BOOL good=atomic_load(&entries)==1 && atomic_load(&requests)==1 && !atomic_load(&completed);
 pthread_mutex_lock(&requestLock);releaseRequest=YES;pthread_cond_broadcast(&requestGate);pthread_mutex_unlock(&requestLock);
 end=NSProcessInfo.processInfo.systemUptime+2;while(!atomic_load(&completed)&&NSProcessInfo.processInfo.systemUptime<end)usleep(1000);
 usleep(300000);good=good&&atomic_load(&completed)==1&&atomic_load(&requests)==1;
 printf("%s host_loader_entry entries=%u bootstrap_requests=%u denial_no_retry timeout=20ms\n",good?"PASS":"FAIL",atomic_load(&entries),atomic_load(&requests));
 return good?0:1;
} }
