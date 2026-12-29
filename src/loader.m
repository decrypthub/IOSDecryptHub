// Current jailbreak loader: the authenticated root service owns scope/mode.
// Load only the matching engine adjacent to this installed loader; no policy mirrors.
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <syslog.h>
#import <os/log.h>
#include <TargetConditionals.h>
#include <mach-o/dyld.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#import "session/idh_session_ipc.h"
#import "dh_shared.h"
#ifndef DH_VERSION_STR
#error "loader must be built with the matching product version"
#endif

// Zero-syscall process gate using dyld's in-memory executable path.
// WebKit XPC helpers (WebContent/Networking/GPU) link UIKit and run under iOS 15+
// SBPL syscall-unix SIGKILL filters that terminate the process on fileport/socket
// IPC. idhjd only authorizes real .app bundles (bundleForExecutable requires .app),
// so XPC services (.xpc), App Extensions (.appex), and non-.app processes must
// exit immediately before any os_log, GCD work, or Mach IPC.
static BOOL dh_loader_process_allowed(void) {
    char path[4096];
    uint32_t size = (uint32_t)sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) return NO;
    if (strstr(path, ".xpc/") || strstr(path, ".appex/")) return NO;
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    const char *slash = strrchr(path, '/');
    if (!slash || slash - path < 4) return NO;
    if (strncasecmp(slash - 4, ".app", 4) != 0) return NO;
#endif
    return YES;
}

static void dh_loader_attempt(unsigned attempt) {
    @autoreleasepool {
        if (!dh_loader_process_allowed()) return;
        NSString *bundle=NSBundle.mainBundle.bundleIdentifier;
        if(!bundle.length || DHIsProtectedCoreBundle(bundle))return;
        unsigned timeout=attempt==0?20U:(unsigned)MIN(200U,60U+attempt*40U);
        NSDictionary *reply=IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap",@"loaderBuild":@DH_VERSION_STR},timeout);
        if(reply && (![reply[@"ok"] boolValue] || ![reply[@"scopeEnabled"] boolValue]))return;
        if(!reply){
            // 系统进程首轮若因首次消费 Mach 扩展或回环探测略超 20ms，仅补试 1 次（100ms 有界预算），避免影响开机/注销。
            if([bundle hasPrefix:@"com.apple."]){
                if(attempt<1){
                    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.15*NSEC_PER_SEC)),
                        dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dh_loader_attempt(attempt+1);});
                }
                return;
            }
            // Retry only transport unavailability, off the launch thread, bounded to this startup.
            // A root policy denial/version mismatch never becomes a retry-to-enable path.
            if(attempt<12){
                double delay=MIN(5.0,0.25*(1U<<MIN(attempt,5U)));
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(delay*NSEC_PER_SEC)),
                    dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dh_loader_attempt(attempt+1);});
            }
            return;
        }
        Dl_info info={0};
        if(!dladdr((const void *)&dh_loader_attempt,&info) || !info.dli_fname)return;
        NSString *root=@(info.dli_fname);
        for(int i=0;i<4;i++)root=root.stringByDeletingLastPathComponent;
        NSString *engine=[root stringByAppendingPathComponent:@"usr/lib/IOSDecryptHub/decrypt_helper.dylib"];
        // Keep discovery/authorization off the launch thread, but run the Agent's
        // ObjC/UIKit/CFNetwork constructor on the main queue. A background dlopen
        // can hold dyld/ObjC initialization locks while launch waits on that work.
        // Never synchronously wait for main while holding this bootstrap stack.
        dispatch_async(dispatch_get_main_queue(), ^{
            if(!dlopen(engine.fileSystemRepresentation,RTLD_NOW))
                syslog(LOG_ERR,"[IOSDecryptHub] engine load failed for %s: %s",bundle.UTF8String,dlerror()?:"unknown");
        });
    }
}

__attribute__((constructor))
static void dh_loader_init(void) {
    if (!dh_loader_process_allowed()) return;
    // Observable startup only: no bundle/path/payload, no disk or policy changes.
    pid_t pid=getpid();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        os_log_with_type(OS_LOG_DEFAULT,OS_LOG_TYPE_DEFAULT,
            "[IOSDecryptHub] loader_entry pid=%d component=loader componentVersion=%{public}s",
            pid,DH_VERSION_STR);
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dh_loader_attempt(0);});
}
