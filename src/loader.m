// Current jailbreak loader: the authenticated root service owns scope/mode.
// Load only the matching engine adjacent to this installed loader; no policy mirrors.
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <syslog.h>
#import <os/log.h>
#include <unistd.h>
#import "session/idh_session_ipc.h"
#import "dh_shared.h"
#ifndef DH_VERSION_STR
#error "loader must be built with the matching product version"
#endif
static void dh_loader_attempt(unsigned attempt) {
    @autoreleasepool {
        NSString *bundle=NSBundle.mainBundle.bundleIdentifier;
        if(!bundle.length || DHIsProtectedCoreBundle(bundle))return;
        NSDictionary *reply=IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap",@"loaderBuild":@DH_VERSION_STR},20);
        if(reply && (![reply[@"ok"] boolValue] || ![reply[@"scopeEnabled"] boolValue]))return;
        if(!reply){
            // 系统进程启动时若 daemon 未就绪，不进行后台重试，避免影响开机/注销启动路径。
            if([bundle hasPrefix:@"com.apple."])return;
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
    // Observable startup only: no bundle/path/payload, no disk or policy changes.
    pid_t pid=getpid();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        os_log_with_type(OS_LOG_DEFAULT,OS_LOG_TYPE_DEFAULT,
            "[IOSDecryptHub] loader_entry pid=%d component=loader componentVersion=%{public}s",
            pid,DH_VERSION_STR);
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dh_loader_attempt(0);});
}
