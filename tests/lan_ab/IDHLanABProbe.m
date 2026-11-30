#import "IDHLanABProbe.h"
#import <Network/Network.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
_Static_assert(sizeof(vm_address_t)==8, "LAN A/B fixture requires 64-bit own-task addresses");
#import <mach-o/dyld_images.h>
#import <mach-o/loader.h>
#import <sys/sysctl.h>
#import <sys/stat.h>
#import <sys/time.h>
#import <arpa/inet.h>
#import <fcntl.h>
#import <unistd.h>
#import <errno.h>
#import <uuid/uuid.h>
#import <stdlib.h>
#import <stddef.h>
#import <string.h>
#import <time.h>

// A diagnostic of this new Host installation, not an attestation of arbitrary
// injected code and not a reconstruction of the previous Host's missing A run.
static uint64_t ABNow(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}
static NSString *ABUTC(void) {
    NSISO8601DateFormatter *f = [NSISO8601DateFormatter new];
    f.formatOptions = NSISO8601DateFormatWithInternetDateTime | NSISO8601DateFormatWithFractionalSeconds;
    return [f stringFromDate:[NSDate date]];
}
static BOOL ABRead(uint64_t address, void *out, size_t length) {
    if (!address || !length || address > UINT64_MAX - length) return NO;
    vm_size_t n = 0;
    return vm_read_overwrite(mach_task_self(), address, length,
        (vm_address_t)out, &n) == KERN_SUCCESS && n == length;
}
static NSString *ABReadPath(uint64_t address) {
    char path[4096]; size_t used = 0;
    while (used < sizeof(path)) {
        size_t page = 4096 - ((address + used) & 4095);
        size_t n = MIN((size_t)128, MIN(sizeof(path) - used, page));
        if (!ABRead(address + used, path + used, n)) return nil;
        char *end = memchr(path + used, 0, n);
        if (end) return [[NSString alloc] initWithBytes:path length:(size_t)(end - path) encoding:NSUTF8StringEncoding];
        used += n;
    }
    return nil;
}
static NSString *ABImageUUID(uint64_t address) {
    struct mach_header_64 h;
    if (!ABRead(address, &h, sizeof(h)) || h.magic != MH_MAGIC_64 ||
        h.ncmds > 4096 || h.sizeofcmds > 1024 * 1024 || !h.sizeofcmds) return nil;
    NSMutableData *d = [NSMutableData dataWithLength:h.sizeofcmds];
    if (!ABRead(address + sizeof(h), d.mutableBytes, d.length)) return nil;
    const uint8_t *p = d.bytes; size_t offset = 0; NSString *result = nil;
    for (uint32_t i = 0; i < h.ncmds; i++) {
        if (offset > d.length || d.length - offset < sizeof(struct load_command)) return nil;
        const struct load_command *c = (const struct load_command *)(p + offset);
        if (c->cmdsize < sizeof(*c) || c->cmdsize % 8 || c->cmdsize > d.length - offset) return nil;
        if (c->cmd == LC_UUID) {
            if (result || c->cmdsize != sizeof(struct uuid_command)) return nil;
            uuid_string_t text; uuid_unparse_upper(((const struct uuid_command *)c)->uuid, text);
            result = [NSString stringWithUTF8String:text];
        }
        offset += c->cmdsize;
    }
    return offset == d.length ? result : nil;
}
static NSDictionary *ABSnapshot(void) {
    // Use the task's own dyld image-info memory, not _dyld_get_image_name/count,
    // which the product's injection-hiding hooks may filter. Self task only.
    NSString *failure = @"dyld snapshot unavailable";
    for (NSUInteger attempt = 0; attempt < 3; attempt++) {
        struct task_dyld_info info = {0}; mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
        kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&info, &count);
        struct dyld_all_image_infos a = {0}, b = {0};
        size_t minimum = offsetof(struct dyld_all_image_infos, infoArray) + sizeof(a.infoArray);
        size_t readSize = MIN((size_t)info.all_image_info_size, sizeof(a));
        if (kr != KERN_SUCCESS || info.all_image_info_format != TASK_DYLD_ALL_IMAGE_INFO_64 ||
            readSize < minimum || !ABRead(info.all_image_info_addr, &a, readSize) ||
            !a.infoArray || !a.infoArrayCount || a.infoArrayCount > 4096) {
            failure = @"TASK_DYLD_INFO failed, unsupported, or incomplete"; continue;
        }
        NSMutableData *array = [NSMutableData dataWithLength:a.infoArrayCount * sizeof(struct dyld_image_info)];
        if (!ABRead((uint64_t)a.infoArray, array.mutableBytes, array.length)) {
            failure = @"image array read failed"; continue;
        }
        const struct dyld_image_info *images = array.bytes;
        NSMutableArray *items = [NSMutableArray array]; BOOL valid = YES;
        for (uint32_t i = 0; i < a.infoArrayCount; i++) {
            NSString *path = ABReadPath((uint64_t)images[i].imageFilePath);
            NSString *uuid = ABImageUUID((uint64_t)images[i].imageLoadAddress);
            if (!path.length || !uuid.length) { valid = NO; failure = @"image path/header/LC_UUID unreadable"; break; }
            [items addObject:@{@"path":path, @"uuid":uuid,
                @"address":[NSString stringWithFormat:@"0x%llx", (uint64_t)images[i].imageLoadAddress]}];
        }
        NSMutableData *check = [NSMutableData dataWithLength:array.length];
        if (!valid || !ABRead(info.all_image_info_addr, &b, readSize) ||
            a.infoArray != b.infoArray || a.infoArrayCount != b.infoArrayCount ||
            !ABRead((uint64_t)b.infoArray, check.mutableBytes, check.length) || ![check isEqual:array]) {
            if (valid) failure = @"dyld array changed during snapshot"; continue;
        }
        if (a.version >= 15 && readSize >= offsetof(struct dyld_all_image_infos, infoArrayChangeTimestamp) + sizeof(a.infoArrayChangeTimestamp) &&
            a.infoArrayChangeTimestamp != b.infoArrayChangeTimestamp) {
            failure = @"dyld timestamp changed during snapshot"; continue;
        }
        return @{@"complete":@YES, @"method":@"self TASK_DYLD_INFO + vm_read_overwrite + LC_UUID",
                 @"items":items, @"attempt":@(attempt + 1), @"atMonoNs":@(ABNow())};
    }
    return @{@"complete":@NO, @"method":@"self TASK_DYLD_INFO + vm_read_overwrite + LC_UUID",
             @"error":failure, @"items":@[], @"atMonoNs":@(ABNow())};
}
static NSDictionary *ABComponents(NSDictionary *snapshot, NSDictionary *manifest) {
    NSMutableArray *loader = [NSMutableArray array], *agent = [NSMutableArray array];
    for (NSDictionary *item in snapshot[@"items"]) {
        NSString *name = [item[@"path"] lastPathComponent];
        if ([manifest[@"loader"] containsObject:item[@"uuid"]] || [name caseInsensitiveCompare:@"IOSDecryptHubLoader.dylib"] == NSOrderedSame)
            [loader addObject:item];
        if ([manifest[@"agent"] containsObject:item[@"uuid"]] || [name caseInsensitiveCompare:@"decrypt_helper.dylib"] == NSOrderedSame)
            [agent addObject:item];
    }
    return @{@"complete":snapshot[@"complete"], @"loaderHits":loader, @"agentHits":agent};
}
static NSDictionary *ABIdentity(void) {
    struct kinfo_proc kp = {0}; size_t n = sizeof(kp);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    int r = sysctl(mib, 4, &kp, &n, NULL, 0);
    NSString *start = (r == 0 && n == sizeof(kp)) ?
        [NSString stringWithFormat:@"%lld.%06d", (long long)kp.kp_proc.p_starttime.tv_sec, (int)kp.kp_proc.p_starttime.tv_usec] : @"UNAVAILABLE";
    return @{@"bundleID":NSBundle.mainBundle.bundleIdentifier ?: @"", @"executablePath":NSBundle.mainBundle.executablePath ?: @"",
        @"home":NSHomeDirectory(), @"pid":@(getpid()), @"uid":@(getuid()), @"euid":@(geteuid()),
        @"processStart":start, @"diagnosticBuild":@YES};
}
static BOOL ABValidLANURL(NSString *text) {
    if (![text isKindOfClass:NSString.class] || text.length > 512) return NO;
    NSURLComponents *c = [NSURLComponents componentsWithString:text];
    struct in_addr ip;
    if (!c || ![@[@"http", @"https"] containsObject:c.scheme.lowercaseString] || c.user || c.password ||
        c.fragment || !c.host.length || inet_pton(AF_INET, c.host.UTF8String, &ip) != 1 || (c.port && (c.port.integerValue < 1 || c.port.integerValue > 65535))) return NO;
    uint32_t a = ntohl(ip.s_addr);
    return (a >> 24) == 10 || (a >> 20) == 0xac1 || (a >> 16) == 0xc0a8;
}
static BOOL ABInteger(id value, NSInteger expected) {
    return [value isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)value) != CFBooleanGetTypeID() &&
        !CFNumberIsFloatType((__bridge CFNumberRef)value) && [value integerValue] == expected;
}
static NSString *ABConfigError(NSDictionary *c) {
    if (![c isKindOfClass:NSDictionary.class] || !ABInteger(c[@"schema"], 1) ||
        ![@[@"A", @"B"] containsObject:c[@"phase"]]) return @"schema=1 and phase A or B required";
    NSCharacterSet *bad = [[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"] invertedSet];
    if (![c[@"token"] isKindOfClass:NSString.class] || ![c[@"token"] length] || [c[@"token"] length] > 64 || [c[@"token"] rangeOfCharacterFromSet:bad].location != NSNotFound)
        return @"token: 1..64 ASCII letters/digits/_/-";
    if (!ABInteger(c[@"durationSeconds"], 15)) return @"durationSeconds must be 15";
    NSString *sha = c[@"manifestSHA256"];
    if (![sha isKindOfClass:NSString.class] || sha.length != 64 || [sha rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location != NSNotFound)
        return @"manifestSHA256 must identify the externally verified complete installed-component manifest";
    NSDictionary *m = c[@"componentUUIDs"]; if (![m isKindOfClass:NSDictionary.class]) return @"componentUUIDs required";
    for (NSString *role in @[@"loader", @"agent"]) {
        NSArray *ids = m[role];
        if (![ids isKindOfClass:NSArray.class] || ids.count < 1 || ids.count > 16 || [NSSet setWithArray:ids].count != ids.count) return @"nonempty unique loader and agent UUID arrays required (max 16 each)";
        for (id u in ids) if (![u isKindOfClass:NSString.class] || ![[NSUUID alloc] initWithUUIDString:u] || ![u isEqual:[u uppercaseString]]) return @"UUIDs must be canonical uppercase UUID strings";
    }
    if (c[@"lanURL"] && !ABValidLANURL(c[@"lanURL"])) return @"lanURL must be a credential-free literal RFC1918 IPv4 http(s) URL (no redirect following)";
    return nil;
}
static NSString *ABStatus(nw_path_status_t s) {
    switch (s) { case nw_path_status_satisfied:return @"satisfied"; case nw_path_status_unsatisfied:return @"unsatisfied";
        case nw_path_status_satisfiable:return @"requiresConnection"; default:return @"invalid"; }
}
static NSString *ABReason(nw_path_t p) {
    if (@available(iOS 14.2, *)) {
        switch (nw_path_get_unsatisfied_reason(p)) {
            case nw_path_unsatisfied_reason_not_available:return @"notAvailable";
            case nw_path_unsatisfied_reason_cellular_denied:return @"cellularDenied";
            case nw_path_unsatisfied_reason_wifi_denied:return @"wifiDenied";
            case nw_path_unsatisfied_reason_local_network_denied:return @"localNetworkDenied";
            default:return @"unknown";
        }
    }
    return @"API_UNAVAILABLE";
}
@class IDHLanABRun;
static IDHLanABRun *gRun;
@interface IDHLanABRun : NSObject <NSURLSessionDataDelegate>
@property(nonatomic, strong) NSDictionary *config;
@property(nonatomic, strong) NSMutableDictionary *result;
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, strong) nw_path_monitor_t general;
@property(nonatomic, strong) nw_path_monitor_t wifi;
@property(nonatomic, strong) NSMutableDictionary *monitors;
@property(nonatomic, strong) NSMutableArray *snapshots;
@property(nonatomic, strong) NSMutableArray *checks;
@property(nonatomic, strong) NSMutableArray *foregroundEvents;
@property(nonatomic, strong) NSMutableArray *observers;
@property uint64_t started;
@property uint64_t ended;
@property BOOL closing;
@property BOOL finished;
@property BOOL cancellationTimeout;
@property NSUInteger cancellations;
@property(nonatomic, strong) NSURLSession *session;
@property(nonatomic, strong) NSURLSessionDataTask *task;
@property(nonatomic, strong) NSMutableDictionary *requestResult;
@property(copy) void (^completion)(NSDictionary *);
- (void)start;
- (void)afterPassive;
- (void)finish;
@end
@implementation IDHLanABRun
- (void)takeSnapshot:(NSString *)stage {
    NSDictionary *s = ABSnapshot();
    [self.snapshots addObject:@{@"stage":stage, @"snapshot":s}];
    [self.checks addObject:@{@"stage":stage, @"components":ABComponents(s, self.config[@"componentUUIDs"])}];
}
- (BOOL)componentsQualified {
    if (self.checks.count < 2) return NO;
    BOOL off = [self.config[@"phase"] isEqual:@"A"];
    for (NSDictionary *entry in self.checks) {
        NSDictionary *c = entry[@"components"];
        if (![c[@"complete"] boolValue] || ![c[@"loaderHits"] count] || (off ? [c[@"agentHits"] count] != 0 : ![c[@"agentHits"] count])) return NO;
        for (NSDictionary *hit in c[@"loaderHits"]) if (![self.config[@"componentUUIDs"][@"loader"] containsObject:hit[@"uuid"]]) return NO;
        for (NSDictionary *hit in c[@"agentHits"]) if (![self.config[@"componentUUIDs"][@"agent"] containsObject:hit[@"uuid"]]) return NO;
    }
    return YES;
}
- (void)start {
    self.queue = dispatch_queue_create("org.decrypthub.host.lan-ab", DISPATCH_QUEUE_SERIAL);
    self.snapshots = [NSMutableArray array]; self.checks = [NSMutableArray array];
    self.foregroundEvents = [NSMutableArray array]; self.observers = [NSMutableArray array];
    self.result = [@{@"schema":@1, @"kind":@"IDH_LAN_AB_HOST", @"controlModel":@"STATIC_LOADER_DAEMON_SCOPE", @"config":self.config, @"identity":ABIdentity(),
        @"startedUTC":ABUTC(), @"foregroundBefore":@(UIApplication.sharedApplication.applicationState == UIApplicationStateActive),
        @"networkCounterScope":@"This diagnostic only; not an OS-wide/network-stack counter",
        @"explicitURLTasksStarted":@0, @"explicitSocketCallsStarted":@0} mutableCopy];
    __weak typeof(self) weak = self;
    for (NSString *name in @[UIApplicationWillResignActiveNotification, UIApplicationDidEnterBackgroundNotification]) {
        id observer = [NSNotificationCenter.defaultCenter addObserverForName:name object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification *note) {
            IDHLanABRun *s = weak; if (!s) return;
            uint64_t now = ABNow(); dispatch_async(s.queue, ^{ if (!s.finished) [s.foregroundEvents addObject:@{@"notification":note.name, @"monoNs":@(now)}]; });
        }]; [self.observers addObject:observer];
    }
    dispatch_async(self.queue, ^{
        [self takeSnapshot:@"beforePassive"];
        self.monitors = [NSMutableDictionary dictionary];
        self.general = nw_path_monitor_create();
        self.wifi = nw_path_monitor_create_with_type(nw_interface_type_wifi);
        for (NSString *key in @[@"general", @"wifi"]) {
            nw_path_monitor_t monitor = [key isEqual:@"general"] ? self.general : self.wifi;
            NSMutableDictionary *m = [@{@"callbacks":[NSMutableArray array], @"dropped":@0, @"late":@0, @"cancelled":@NO, @"startMonoNs":@(ABNow())} mutableCopy];
            self.monitors[key] = m;
            nw_path_monitor_set_queue(monitor, self.queue);
            nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
                IDHLanABRun *s = weak; if (!s || s.finished) return;
                if (s.closing) { m[@"late"] = @([m[@"late"] unsignedIntegerValue] + 1); return; }
                NSMutableArray *records = m[@"callbacks"];
                if (records.count >= 64) { m[@"dropped"] = @([m[@"dropped"] unsignedIntegerValue] + 1); return; }
                NSMutableArray *interfaces = [NSMutableArray array];
                nw_path_enumerate_interfaces(path, ^bool(nw_interface_t interface) {
                    const char *name = nw_interface_get_name(interface);
                    [interfaces addObject:@{@"name":name ? [NSString stringWithUTF8String:name] : @"", @"type":@(nw_interface_get_type(interface)), @"index":@(nw_interface_get_index(interface))}]; return true;
                });
                [records addObject:@{@"monoNs":@(ABNow()), @"status":ABStatus(nw_path_get_status(path)), @"reason":ABReason(path),
                    @"interfaces":interfaces, @"usesWiFi":@(nw_path_uses_interface_type(path, nw_interface_type_wifi)),
                    @"ipv4":@(nw_path_has_ipv4(path)), @"ipv6":@(nw_path_has_ipv6(path)), @"dns":@(nw_path_has_dns(path)),
                    @"expensive":@(nw_path_is_expensive(path)), @"constrained":@(nw_path_is_constrained(path))}];
            });
            nw_path_monitor_set_cancel_handler(monitor, ^{
                IDHLanABRun *s = weak; if (!s || s.finished) return;
                m[@"cancelled"] = @YES; s.cancellations++;
                if (s.closing && s.cancellations == 2) [s afterPassive];
            });
            nw_path_monitor_start(monitor);
        }
        self.started = ABNow();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 15LL * NSEC_PER_SEC), self.queue, ^{
            if (self.finished) return;
            self.ended = ABNow(); self.closing = YES;
            nw_path_monitor_cancel(self.general); nw_path_monitor_cancel(self.wifi);
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5LL * NSEC_PER_SEC), self.queue, ^{
                if (!self.finished && self.cancellations < 2) { self.cancellationTimeout = YES; [self afterPassive]; }
            });
        });
    });
}
- (BOOL)passiveQualified {
    if (![self componentsQualified] || ![self.result[@"foregroundBefore"] boolValue] || self.foregroundEvents.count || self.cancellationTimeout) return NO;
    for (NSString *key in @[@"general", @"wifi"]) {
        NSDictionary *m = self.monitors[key];
        if (![m[@"callbacks"] count] || [m[@"dropped"] unsignedIntegerValue] || ![m[@"cancelled"] boolValue]) return NO;
    }
    return YES;
}
- (void)afterPassive {
    [self takeSnapshot:@"afterPassive"];
    self.result[@"monitors"] = self.monitors;
    self.result[@"startMonoNs"] = @(self.started); self.result[@"endMonoNs"] = @(self.ended);
    self.result[@"cancellationTimeout"] = @(self.cancellationTimeout);
    NSString *url = self.config[@"lanURL"];
    if (!url || ![self passiveQualified]) {
        self.result[@"request"] = @{@"state":url ? @"SKIPPED_UNQUALIFIED_PASSIVE_RUN" : @"NOT_REQUESTED"};
        [self finish]; return;
    }
    self.requestResult = [@{@"state":@"STARTED", @"url":url, @"method":@"GET", @"startMonoNs":@(ABNow()), @"bytesReceived":@0, @"redirectRejected":@NO, @"bodyLimitExceeded":@NO} mutableCopy];
    NSURLSessionConfiguration *c = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    c.requestCachePolicy = NSURLRequestReloadIgnoringLocalCacheData;
    c.HTTPCookieStorage = nil; c.URLCredentialStorage = nil; c.HTTPShouldSetCookies = NO;
    c.timeoutIntervalForRequest = 8; c.timeoutIntervalForResource = 8; c.waitsForConnectivity = NO;
    NSOperationQueue *delegateQueue = [NSOperationQueue new]; delegateQueue.maxConcurrentOperationCount = 1;
    self.session = [NSURLSession sessionWithConfiguration:c delegate:self delegateQueue:delegateQueue];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    request.HTTPMethod = @"GET";
    self.result[@"explicitURLTasksStarted"] = @1;
    self.task = [self.session dataTaskWithRequest:request]; [self.task resume];
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task willPerformHTTPRedirection:(NSHTTPURLResponse *)response newRequest:(NSURLRequest *)request completionHandler:(void (^)(NSURLRequest *))completionHandler {
    dispatch_async(self.queue, ^{ self.requestResult[@"redirectRejected"] = @YES; }); completionHandler(nil);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)dataTask didReceiveData:(NSData *)data {
    dispatch_sync(self.queue, ^{
        NSUInteger n = [self.requestResult[@"bytesReceived"] unsignedIntegerValue] + data.length;
        self.requestResult[@"bytesReceived"] = @(n);
        if (n > 65536) { self.requestResult[@"bodyLimitExceeded"] = @YES; [dataTask cancel]; }
    });
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    NSHTTPURLResponse *response = [task.response isKindOfClass:NSHTTPURLResponse.class] ? (id)task.response : nil;
    dispatch_async(self.queue, ^{
        self.requestResult[@"state"] = @"COMPLETED"; self.requestResult[@"endMonoNs"] = @(ABNow());
        self.requestResult[@"httpStatus"] = response ? @(response.statusCode) : NSNull.null;
        self.requestResult[@"errorDomain"] = error.domain ?: @""; self.requestResult[@"errorCode"] = @(error.code);
        self.requestResult[@"errorDescription"] = error.localizedDescription ?: @"";
        NSError *underlying = error.userInfo[NSUnderlyingErrorKey];
        self.requestResult[@"underlyingError"] = underlying ? @{@"domain":underlying.domain, @"code":@(underlying.code)} : NSNull.null;
        self.result[@"request"] = self.requestResult; [self takeSnapshot:@"afterRequest"];
        [self.session finishTasksAndInvalidate]; self.session = nil; self.task = nil;
        [self finish];
    });
}
- (void)finish {
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL foreground = UIApplication.sharedApplication.applicationState == UIApplicationStateActive;
        for (id observer in self.observers) [NSNotificationCenter.defaultCenter removeObserver:observer];
        dispatch_async(self.queue, ^{
            if (self.finished) return; self.finished = YES;
            self.result[@"finishedUTC"] = ABUTC(); self.result[@"foregroundAfter"] = @(foreground);
            self.result[@"foregroundEvents"] = self.foregroundEvents;
            self.result[@"snapshots"] = self.snapshots; self.result[@"componentChecks"] = self.checks;
            self.result[@"identityAfter"] = ABIdentity();
            BOOL complete = [self passiveQualified] && foreground;
            for (NSString *key in @[@"general", @"wifi"]) {
                NSDictionary *m = self.monitors[key];
                if (![m[@"callbacks"] count] || [m[@"dropped"] unsignedIntegerValue] || ![m[@"cancelled"] boolValue]) complete = NO;
            }
            self.result[@"qualified"] = @(complete);
            self.result[@"qualificationScope"] = @"Bounded self-image snapshots against operator-supplied installed UUID manifest; external cold-start/Loader-exclusion/install identity evidence still mandatory. Two monitors are not independent replications.";
            NSString *directory = [NSTemporaryDirectory() stringByAppendingPathComponent:[@"idh-lan-ab-" stringByAppendingString:NSUUID.UUID.UUIDString]];
            NSString *path = [directory stringByAppendingPathComponent:@"result.json"];
            self.result[@"resultPath"] = path; self.result[@"exportOK"] = @YES;
            NSData *data = [NSJSONSerialization dataWithJSONObject:self.result options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil];
            int fd = -1; BOOL ok = data && mkdir(directory.fileSystemRepresentation, 0700) == 0;
            if (ok) { fd = open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_EXCL, 0600); ok = fd >= 0; }
            const uint8_t *bytes = data.bytes; size_t offset = 0;
            while (ok && offset < data.length) {
                ssize_t n = write(fd, bytes + offset, data.length - offset);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { ok = NO; break; } offset += (size_t)n;
            }
            if (fd >= 0) { if (fsync(fd) != 0) ok = NO; if (close(fd) != 0) ok = NO; }
            if (!ok) { self.result[@"exportOK"] = @NO; self.result[@"qualified"] = @NO; self.result[@"exportErrno"] = @(errno); }
            NSDictionary *result = [self.result copy];
            dispatch_async(dispatch_get_main_queue(), ^{ self.completion(result); gRun = nil; });
        });
    });
}
@end

@interface IDHLanABViewController : UIViewController
@property(nonatomic, strong) UITextView *input;
@property(nonatomic, strong) UITextView *output;
@property(nonatomic, strong) UIButton *runButton;
- (void)runConfig:(NSDictionary *)config;
@end
@implementation IDHLanABViewController
- (void)viewDidLoad {
    [super viewDidLoad]; self.view.backgroundColor = UIColor.systemBackgroundColor;
    UILabel *title = [UILabel new]; title.numberOfLines = 0;
    title.text = @"LAN A/B (A: Loader-only; B: Agent enabled)\n15s passive path window, then optional one LAN GET. Daemon controls Agent; Host never self-loads. No automatic network request or permission changes.";
    self.input = [UITextView new]; self.input.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.input.text = @"{\"schema\":1,\"phase\":\"A\",\"token\":\"REPLACE_TOKEN\",\"durationSeconds\":15,\"manifestSHA256\":\"REPLACE_MANIFEST_SHA256\",\"componentUUIDs\":{\"loader\":[],\"agent\":[]}}";
    self.input.layer.borderWidth = 1; self.input.layer.borderColor = UIColor.separatorColor.CGColor;
    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem]; [self.runButton setTitle:@"Run configured A/B diagnostic" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(runTapped) forControlEvents:UIControlEventTouchUpInside];
    self.output = [UITextView new]; self.output.editable = NO; self.output.font = self.input.font;
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[title, self.input, self.runButton, self.output]];
    stack.axis = UILayoutConstraintAxisVertical; stack.spacing = 8; stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack]; UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[[stack.topAnchor constraintEqualToAnchor:g.topAnchor constant:8], [stack.bottomAnchor constraintEqualToAnchor:g.bottomAnchor constant:-8],
        [stack.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:8], [stack.trailingAnchor constraintEqualToAnchor:g.trailingAnchor constant:-8], [self.input.heightAnchor constraintEqualToConstant:160]]];
}
- (void)runTapped {
    NSError *error; id c = [NSJSONSerialization JSONObjectWithData:[self.input.text dataUsingEncoding:NSUTF8StringEncoding] options:0 error:&error];
    if (error) { self.output.text = error.localizedDescription; return; } [self runConfig:c];
}
- (void)runConfig:(NSDictionary *)config {
    [self loadViewIfNeeded]; NSString *error = ABConfigError(config);
    if (error || gRun) { self.output.text = error ?: @"A diagnostic is already running; no parallel/overlapping runs."; return; }
    [self.input resignFirstResponder]; self.runButton.enabled = NO; self.output.text = @"Collecting 15 seconds; remain foreground. This is not a pass/fix claim.";
    IDHLanABRun *run = [IDHLanABRun new]; run.config = config;
    __weak typeof(self) weak = self;
    run.completion = ^(NSDictionary *r) {
        IDHLanABViewController *s = weak; s.runButton.enabled = YES;
        NSData *d = [NSJSONSerialization dataWithJSONObject:r options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:nil];
        s.output.text = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
        NSLog(@"[IDH_LAN_AB] token=%@ phase=%@ qualified=%@ path=%@", config[@"token"], config[@"phase"], r[@"qualified"], r[@"resultPath"]);
    };
    gRun = run; [run start];
}
@end
UIViewController *IDHLanABMakeViewController(void) { return [IDHLanABViewController new]; }
void IDHLanABOpenURL(UIViewController *controller, NSURL *url) {
    if (![controller isKindOfClass:IDHLanABViewController.class] || ![url.scheme.lowercaseString isEqual:@"dhtest"] || ![url.host isEqual:@"idhab"]) return;
    NSURLComponents *c = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
    NSString *text = nil; NSUInteger found = 0;
    for (NSURLQueryItem *item in c.queryItems) if ([item.name isEqual:@"config"]) { text = item.value; found++; }
    if (found != 1 || text.length > 16384) return;
    id config = [NSJSONSerialization JSONObjectWithData:[text dataUsingEncoding:NSUTF8StringEncoding] options:0 error:nil];
    [(IDHLanABViewController *)controller runConfig:config];
}
