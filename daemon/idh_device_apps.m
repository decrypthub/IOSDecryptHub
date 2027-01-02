// idh_device_apps.m — idhjd 的设备应用管理与注入范围实现。
// idhjd 是注入范围唯一写者；Manager/CLI/Loader通过同一领域服务读取和变更。

#import "idh_device_apps.h"
#import "../src/session/idh_session_ipc.h"
#import "../src/dh_shared.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <signal.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>

static NSString *idh_bootstrap_root(void) {
    Dl_info info = {0};
    if (dladdr((const void *)&idh_bootstrap_root, &info) == 0 || !info.dli_fname) return nil;
    // <bootstrap>/usr/lib/IOSDecryptHub/idhjd，向上四级；"/" 是合法 jbroot（RootHide）
    NSString *root = [NSString stringWithUTF8String:info.dli_fname];
    for (int i = 0; i < 4; i++) root = [root stringByDeletingLastPathComponent];
    return root.length ? root : nil;
}



// bundleID -> @{name, execName, appPath, kind}
static NSDictionary *idh_app_map(void) {
    NSMutableDictionary *map = [NSMutableDictionary dictionary];
    @try {
        NSFileManager *fm = [NSFileManager defaultManager];
        NSMutableArray *bases = [NSMutableArray arrayWithObject:
            @[@"/var/containers/Bundle/Application", @"user"]];
        NSString *root = idh_bootstrap_root();
        if (root.length > 1) [bases addObject:@[[root stringByAppendingPathComponent:@"Applications"], @"jb"]];
        [bases addObject:@[@"/Applications", @"system"]];
        for (NSArray *base in bases) {
            NSString *basePath = base[0];
            NSString *kind = base[1];
            for (NSString *container in [fm contentsOfDirectoryAtPath:basePath error:nil]) {
                NSString *containerPath = [basePath stringByAppendingPathComponent:container];
                BOOL wantApp = [container.pathExtension.lowercaseString isEqualToString:@"app"];
                NSArray *entries = wantApp ? @[@""] : [fm contentsOfDirectoryAtPath:containerPath error:nil];
                for (NSString *entry in entries) {
                    if (!wantApp && ![entry.pathExtension.lowercaseString isEqualToString:@"app"]) continue;
                    NSString *appPath = wantApp ? containerPath : [containerPath stringByAppendingPathComponent:entry];
                    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                        [appPath stringByAppendingPathComponent:@"Info.plist"]];
                    NSString *bid = info[@"CFBundleIdentifier"];
                    NSString *exec = info[@"CFBundleExecutable"];
                    if (!bid.length || !exec.length || map[bid]) continue;
                    NSString *name = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"] ?: bid;
                    NSString *version = [info[@"CFBundleShortVersionString"] isKindOfClass:NSString.class]
                        ? info[@"CFBundleShortVersionString"] : @"";
                    NSString *build = [info[@"CFBundleVersion"] isKindOfClass:NSString.class]
                        ? info[@"CFBundleVersion"] : @"";
                    map[bid] = @{@"name": name, @"execName": exec, @"appPath": appPath, @"kind": kind,
                                 @"version": version, @"build": build};
                }
            }
        }
    } @catch (__unused NSException *e) {
    }
    return map;
}

// 当前进程表里的可执行名集合（p_comm 16 字节语义与 updater 一致）
static NSSet *idh_running_names(void) {
    NSMutableSet *names = [NSMutableSet set];
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0 || len == 0) return names;
    struct kinfo_proc *procs = malloc(len);
    if (!procs) return names;
    if (sysctl(mib, 4, procs, &len, NULL, 0) == 0) {
        size_t n = len / sizeof(struct kinfo_proc);
        for (size_t i = 0; i < n; i++) {
            if (procs[i].kp_proc.p_pid <= 1) continue;
            char comm[MAXCOMLEN + 1];
            memcpy(comm, procs[i].kp_proc.p_comm, MAXCOMLEN);
            comm[MAXCOMLEN] = '\0';
            NSString *name = [NSString stringWithUTF8String:comm]
                ?: [[NSString alloc] initWithBytes:comm length:strlen(comm) encoding:NSISOLatin1StringEncoding];
            if (name) [names addObject:name];
        }
    }
    free(procs);
    return names;
}

static BOOL idh_name_running(NSString *execName, NSSet *running) {
    if (execName.length <= MAXCOMLEN - 1) return [running containsObject:execName];
    NSString *prefix = [execName substringToIndex:MAXCOMLEN - 1];
    for (NSString *name in running) if ([name hasPrefix:prefix]) return YES;
    return NO;
}

NSDictionary *idh_apps_list(void) {
    NSDictionary *map = idh_app_map();
    NSSet *running = idh_running_names();
    NSMutableArray *apps = [NSMutableArray arrayWithCapacity:map.count];
    for (NSString *bid in map) {
        NSDictionary *meta = map[bid];
        [apps addObject:@{@"bundleId": bid, @"name": meta[@"name"], @"execName": meta[@"execName"],
                          @"kind": meta[@"kind"],
                          @"version": meta[@"version"] ?: @"",
                          @"build": meta[@"build"] ?: @"",
                          @"running": @(idh_name_running(meta[@"execName"], running))}];
    }
    [apps sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [a[@"name"] compare:b[@"name"] options:NSCaseInsensitiveSearch];
    }];
    return @{@"ok": @YES, @"apps": apps, @"scope": idh_scope_read() ?: @[]};
}

NSString *idh_scope_preferences_path(void) {
#if IDH_ROOT_HIDE
    NSString *root=IDHSessionExecutablePath(getpid());
    if(!root)return nil;
    for(int i=0;i<4;i++)root=root.stringByDeletingLastPathComponent;
    return [root stringByAppendingPathComponent:[DH_LOADER_PREFS substringFromIndex:1]];
#else
    return DH_LOADER_PREFS;
#endif
}

NSArray *idh_scope_read(void) {
    // 当前单真源；缺失/不可读/错误类型不从旧镜像导入历史范围。
    NSDictionary *prefs = [NSDictionary dictionaryWithContentsOfFile:idh_scope_preferences_path()];
    id bundles = prefs[DH_KEY_BUNDLES];
    if (![bundles isKindOfClass:NSArray.class]) return @[];
    NSMutableArray *scope = [NSMutableArray arrayWithCapacity:[bundles count]];
    for (id item in bundles) {
        if ([item isKindOfClass:NSString.class] && [item length] && ![scope containsObject:item])
            [scope addObject:item];
    }
    return scope;
}

static BOOL idh_valid_bundle(NSString *bid) {
    if (![bid isKindOfClass:NSString.class] || bid.length == 0 || bid.length > 255) return NO;
    // 拒绝高危系统核心进程（如 com.apple.springboard 等）与本管理器自身，允许普通系统 App 按需启用。
    if (DHIsProtectedCoreBundle(bid)) return NO;
    NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"] invertedSet];
    return [bid rangeOfCharacterFromSet:bad].location == NSNotFound;
}

NSDictionary *idh_scope_apply(NSArray *add, NSArray *remove) {
    NSMutableArray *scope = [idh_scope_read() mutableCopy];
    for (id item in remove) {
        if ([item isKindOfClass:NSString.class]) [scope removeObject:item];
    }
    for (id item in add) {
        if (!idh_valid_bundle(item)) return @{@"ok": @NO, @"error": @"invalid_bundle_id",
                                              @"bundleId": [item isKindOfClass:NSString.class] ? item : @""};
        if (![scope containsObject:item]) [scope addObject:item];
    }
    // 只由领域服务修改范围；保留用户现存的其它键，不清理历史字段。
    NSString *prefsPath = idh_scope_preferences_path();
    if (!prefsPath.length) return @{@"ok": @NO, @"error": @"prefs_write_failed"};
    NSString *parentDir = [prefsPath stringByDeletingLastPathComponent];
    if (parentDir.length) {
        [[NSFileManager defaultManager] createDirectoryAtPath:parentDir
                                  withIntermediateDirectories:YES
                                                   attributes:nil
                                                        error:nil];
    }
    NSMutableDictionary *prefs = [[NSDictionary dictionaryWithContentsOfFile:prefsPath] mutableCopy]
        ?: [NSMutableDictionary dictionary];
    prefs[DH_KEY_BUNDLES] = scope;
    if (![prefs writeToFile:prefsPath atomically:YES])
        return @{@"ok": @NO, @"error": @"prefs_write_failed"};
    return @{@"ok": @YES, @"scope": scope};
}

static BOOL idh_reap_child(pid_t pid, int attempts) {
    for (int i = 0; i < attempts; i++) {
        int status = 0;
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid || (done < 0 && errno != EINTR)) return YES;
        usleep(50 * 1000);
    }
    return NO;
}

static void idh_finish_child(pid_t pid) {
    if (!idh_reap_child(pid, 20)) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
}

static void idh_close_inherited_fds(void) {
    int maxfd = getdtablesize();
    for (int fd = 3; fd < maxfd; fd++) close(fd);
}

// IDH-07: resolve real sandbox data container for a bundle ID so spawned apps have writable HOME/TMPDIR.
static NSString *idh_data_container_for_bundle(NSString *bundleID) {
    if (!bundleID.length) return nil;
    NSString *base = @"/var/mobile/Containers/Data/Application";
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *uuid in [fm contentsOfDirectoryAtPath:base error:nil]) {
        NSString *dir = [base stringByAppendingPathComponent:uuid];
        NSString *metaPath = [dir stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        NSDictionary *meta = [NSDictionary dictionaryWithContentsOfFile:metaPath];
        if ([meta[@"MCMMetadataIdentifier"] isEqualToString:bundleID]) {
            return dir;
        }
    }
    return nil;
}

static BOOL idh_spawn_mobile(NSString *execPath, NSString *execName, NSString *bundleID) {
    char path[PATH_MAX];
    if (![execPath getFileSystemRepresentation:path maxLength:sizeof(path)]) return NO;
    NSString *bootstrapRoot = idh_bootstrap_root();
    NSString *dataContainer = idh_data_container_for_bundle(bundleID);
#if IDH_ROOT_HIDE
    NSString *defaultHome = (bootstrapRoot.length > 1)
        ? [bootstrapRoot stringByAppendingPathComponent:@"var/mobile"]
        : @"/var/mobile";
    NSString *jbTmp = (bootstrapRoot.length > 1)
        ? [bootstrapRoot stringByAppendingPathComponent:@"tmp"]
        : nil;
    NSString *fallbackTmp = (jbTmp.length && [[NSFileManager defaultManager] fileExistsAtPath:jbTmp])
        ? jbTmp
        : @"/tmp";
#else
    NSString *defaultHome = @"/var/mobile";
    NSString *fallbackTmp = @"/tmp";
#endif
    NSString *homeDir = dataContainer ?: defaultHome;
    NSString *tmpDir = dataContainer
        ? [dataContainer stringByAppendingPathComponent:@"tmp"]
        : fallbackTmp;
    if (dataContainer) {
        [[NSFileManager defaultManager] createDirectoryAtPath:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];
        chown(tmpDir.fileSystemRepresentation, 501, 501);
        chmod(tmpDir.fileSystemRepresentation, 0700);
    }
    NSString *pathValue = (bootstrapRoot.length > 1)
        ? [NSString stringWithFormat:@"%@/usr/bin:%@/bin:/usr/bin:/bin:/usr/sbin:/sbin", bootstrapRoot, bootstrapRoot]
        : @"/usr/bin:/bin:/usr/sbin:/sbin";
    char homeEnv[PATH_MAX + 8], tmpEnv[PATH_MAX + 16], pathEnv[PATH_MAX * 2 + 64];
    snprintf(homeEnv, sizeof(homeEnv), "HOME=%s", homeDir.fileSystemRepresentation);
    snprintf(tmpEnv, sizeof(tmpEnv), "TMPDIR=%s", tmpDir.fileSystemRepresentation);
    snprintf(pathEnv, sizeof(pathEnv), "PATH=%s", pathValue.fileSystemRepresentation);
    // Darwin getgrouplist uses signed int[], while setgroups accepts gid_t[].
    // Do not alias those pointers (different signedness in the iPhoneOS SDK).
    int discoveredGroups[32] = {501};
    int groupCount = 32;
    if (getgrouplist("mobile", 501, discoveredGroups, &groupCount) < 0) {
        groupCount = 1;
        discoveredGroups[0] = 501;
    }
    gid_t groups[32];
    for (int i = 0; i < groupCount; i++) groups[i] = (gid_t)discoveredGroups[i];
    pid_t pid = fork();
    if (pid < 0) return NO;
    if (pid == 0) {
        setsid();
        idh_close_inherited_fds();
        if (setgroups(groupCount, groups) != 0 || setgid(501) != 0 || setuid(501) != 0) _exit(1);
        pid_t app = fork();
        if (app == 0) {
            char *argv[] = {path, NULL};
            char *env[] = {
                homeEnv, tmpEnv, "USER=mobile",
                "LOGNAME=mobile", pathEnv, NULL,
            };
            execve(path, argv, env);
            _exit(127);
        }
        _exit(app < 0 ? 1 : 0);
    }
    idh_finish_child(pid);
    usleep(300 * 1000);
    for (int i = 0; i < 50; i++) {
        if (idh_name_running(execName, idh_running_names())) return YES;
        usleep(100 * 1000);
    }
    return NO;
}

static BOOL idh_uiopen(NSString *bundleID, NSString *execName) {
    const char *candidates[] = {"/var/jb/usr/bin/uiopen", "/usr/local/bin/uiopen", "/usr/bin/uiopen", NULL};
    NSMutableArray *paths = [NSMutableArray array];
    NSString *root = idh_bootstrap_root();
    if (root.length > 1) [paths addObject:[root stringByAppendingPathComponent:@"usr/bin/uiopen"]];
    for (int i = 0; candidates[i]; i++) [paths addObject:[NSString stringWithUTF8String:candidates[i]]];
    char tool[PATH_MAX];
    BOOL foundTool = NO;
    for (NSString *path in paths) {
        if ([path getFileSystemRepresentation:tool maxLength:sizeof(tool)] && access(tool, X_OK) == 0) {
            foundTool = YES;
            break;
        }
    }
    if (!foundTool) return NO;
    char bid[256];
    if (![bundleID getCString:bid maxLength:sizeof(bid) encoding:NSUTF8StringEncoding]) return NO;
    pid_t pid = fork();
    if (pid < 0) return NO;
    if (pid == 0) {
        setsid();
        idh_close_inherited_fds();
        execl(tool, tool, "--bundleid", bid, (char *)NULL);
        _exit(127);
    }
    NSDictionary *meta = idh_app_map()[bundleID];
    NSString *appPath = meta[@"appPath"];
    NSString *wanted = (appPath.length && execName.length)
        ? [[appPath stringByAppendingPathComponent:execName] stringByResolvingSymlinksInPath] : nil;
    usleep(300 * 1000);
    for (int i = 0; i < 50; i++) {
        idh_reap_child(pid, 1);
        pid_t foundPid = 0;
        if (wanted.length) {
            int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
            size_t len = 0;
            if (sysctl(mib, 4, NULL, &len, NULL, 0) == 0 && len > 0) {
                struct kinfo_proc *procs = malloc(len);
                if (procs) {
                    if (sysctl(mib, 4, procs, &len, NULL, 0) == 0) {
                        for (size_t k = 0; k < len / sizeof(struct kinfo_proc); k++) {
                            pid_t cand = procs[k].kp_proc.p_pid;
                            if (cand <= 1 || cand == getpid()) continue;
                            NSString *path = IDHSessionExecutablePath(cand);
                            if (path && [[path stringByResolvingSymlinksInPath] isEqualToString:wanted]) {
                                foundPid = cand;
                                break;
                            }
                        }
                    }
                    free(procs);
                }
            }
        } else if (idh_name_running(execName, idh_running_names())) {
            idh_finish_child(pid);
            return YES;
        }
        if (foundPid > 1) {
            // Short post-launch liveness confirmation: reject instant launch crash as false-green.
            usleep(250 * 1000);
            if (kill(foundPid, 0) == 0) {
                NSString *stillPath = IDHSessionExecutablePath(foundPid);
                if (!wanted.length || (stillPath && [[stillPath stringByResolvingSymlinksInPath] isEqualToString:wanted])) {
                    idh_finish_child(pid);
                    return YES;
                }
            }
        }
        usleep(100 * 1000);
    }
    idh_finish_child(pid);
    return NO;
}

NSDictionary *idh_app_control(NSString *bundleID, BOOL relaunch, NSArray<NSNumber *> *expectedPids) {
    if(!idh_valid_bundle(bundleID) || [bundleID isEqual:@"com.iosdecrypthub.manager"])
        return @{@"ok":@NO,@"error":@"invalid_arguments"};
    NSDictionary *meta=idh_app_map()[bundleID];NSString *execName=meta[@"execName"],*appPath=meta[@"appPath"];
    if(!execName.length || !appPath.length)return @{@"ok":@NO,@"error":@"unknown_bundle_id"};
    NSString *wanted=[[appPath stringByAppendingPathComponent:execName] stringByResolvingSymlinksInPath];
    int mib[4]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};size_t len=0;
    if(sysctl(mib,4,NULL,&len,NULL,0)!=0 || !len)return @{@"ok":@NO,@"error":@"process_inventory_failed"};
    struct kinfo_proc *procs=malloc(len);if(!procs)return @{@"ok":@NO,@"error":@"allocation_failed"};
    if(sysctl(mib,4,procs,&len,NULL,0)!=0){free(procs);return @{@"ok":@NO,@"error":@"process_inventory_failed"};}
    NSMutableArray *matched=[NSMutableArray new];
    for(size_t i=0;i<len/sizeof(struct kinfo_proc);i++){
        pid_t pid=procs[i].kp_proc.p_pid;if(pid<=1 || pid==getpid())continue;
        NSString *path=IDHSessionExecutablePath(pid);
        if(path && [[path stringByResolvingSymlinksInPath] isEqualToString:wanted])[matched addObject:@(pid)];
    }
    free(procs);
    if(expectedPids && ![[NSSet setWithArray:expectedPids] isEqualToSet:[NSSet setWithArray:matched]])
        return @{@"ok":@NO,@"error":@"stale_generation",@"observedPids":matched};
    NSMutableArray *killed=[NSMutableArray new],*failed=[NSMutableArray new];
    for(NSNumber *number in matched){
        pid_t pid=number.intValue;NSString *path=IDHSessionExecutablePath(pid);
        // Recheck exact ownership immediately before the signal; never fall back to comm/name.
        if(!path || ![[path stringByResolvingSymlinksInPath] isEqualToString:wanted]){[failed addObject:number];continue;}
        if(kill(pid,SIGKILL)==0)[killed addObject:number];
        else if(errno!=ESRCH)[failed addObject:number];
    }
    if(failed.count)return @{@"ok":@NO,@"error":@"process_stop_failed",@"bundleId":bundleID,@"killedPids":killed,@"failedPids":failed};
    NSMutableArray *remaining=[NSMutableArray new];
    for(NSNumber *number in matched){
        pid_t pid=number.intValue;
        for(unsigned attempt=0;attempt<20;attempt++){
            if(kill(pid,0)!=0 && errno==ESRCH)break;
            usleep(10000);
        }
        NSString *path=IDHSessionExecutablePath(pid);
        if(path && [[path stringByResolvingSymlinksInPath] isEqualToString:wanted])[remaining addObject:number];
    }
    if(remaining.count)return @{@"ok":@NO,@"error":@"process_still_running",@"bundleId":bundleID,@"remainingPids":remaining,@"killedPids":killed};
    BOOL relaunched=NO;
    NSMutableArray *launchedPids=[NSMutableArray new];
    if(relaunch){
        relaunched=idh_uiopen(bundleID,execName);
        if(!relaunched && [meta[@"kind"] isEqual:@"jb"])
            relaunched=idh_spawn_mobile([appPath stringByAppendingPathComponent:execName],execName,bundleID);
        if(!relaunched)return @{@"ok":@NO,@"error":@"relaunch_failed",@"bundleId":bundleID,@"stopped":@YES,@"killedPids":killed};
        size_t postLen=0;
        if(sysctl(mib,4,NULL,&postLen,NULL,0)==0 && postLen){
            struct kinfo_proc *postProcs=malloc(postLen);
            if(postProcs){
                if(sysctl(mib,4,postProcs,&postLen,NULL,0)==0){
                    for(size_t i=0;i<postLen/sizeof(struct kinfo_proc);i++){
                        pid_t pid=postProcs[i].kp_proc.p_pid;if(pid<=1 || pid==getpid())continue;
                        NSString *path=IDHSessionExecutablePath(pid);
                        if(path && [[path stringByResolvingSymlinksInPath] isEqualToString:wanted])[launchedPids addObject:@(pid)];
                    }
                }
                free(postProcs);
            }
        }
    }
    return @{@"ok":@YES,@"bundleId":bundleID,@"stopped":@YES,@"relaunched":@(relaunched),@"matchedPids":matched,@"killedPids":killed,@"launchedPids":launchedPids,@"generationFenced":expectedPids?@YES:@NO};
}
NSDictionary *idh_app_relaunch(NSString *bundleID) { return idh_app_control(bundleID,YES,nil); }

// UIKit 私有类目走 MobileIcons，任意进程可用；idhjd 不链 UIKit，用时 dlopen + NSInvocation。
static id idh_uikit_icon(Class cls, NSString *bid, int format) {
    SEL sel = @selector(_applicationIconImageForBundleIdentifier:format:scale:);
    NSMethodSignature *sig = [cls methodSignatureForSelector:sel];
    if (!sig) return nil;
    NSInvocation *call = [NSInvocation invocationWithMethodSignature:sig];
    call.selector = sel;
    call.target = cls;
    double scale = 3.0;
    [call setArgument:&bid atIndex:2];
    [call setArgument:&format atIndex:3];
    [call setArgument:&scale atIndex:4];
    [call invoke];
    __unsafe_unretained id icon = nil;
    [call getReturnValue:&icon];
    return icon;
}

NSData *idh_app_icon(NSString *bundleId) {
    if (![bundleId isKindOfClass:NSString.class] || !bundleId.length || bundleId.length > 255) return nil;
    static Class UIImageClass;
    static NSData *(*pngOf)(id) = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        if (!dlopen("/System/Library/Frameworks/UIKit.framework/UIKit", RTLD_LAZY)) return;
        UIImageClass = NSClassFromString(@"UIImage");
        pngOf = (NSData *(*)(id))dlsym(RTLD_DEFAULT, "UIImagePNGRepresentation");
    });
    if (!UIImageClass || !pngOf) return nil;
    for (NSNumber *format in @[@2, @10]) {
        id icon = idh_uikit_icon(UIImageClass, bundleId, format.intValue);
        NSData *png = icon ? pngOf(icon) : nil;
        if (png.length) return png;
    }
    return nil;
}
