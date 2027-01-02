#import "idh_session_service.h"
#import "idh_device_api.h"

@interface IDHForward : NSObject
@property (nonatomic, copy) NSString *callID;
@property (nonatomic, copy) NSString *generation;
@property (nonatomic, copy) NSString *name;
@property (nonatomic, copy) NSDictionary *arguments;
@property (nonatomic, copy) NSDictionary *result;
@property (nonatomic) BOOL delivered;
@property (nonatomic) dispatch_semaphore_t semaphore;
@end

@implementation IDHForward
@end

#import "idh_session_store.h"
#import "idh_device_apps.h"
#import "idh_app_settings.h"
#import "idh_oop_observer.h"
#import "idh_oop_observer.inc.m"
#import "../src/core/dh_capture_schema.h"
#import "../src/core/dh_app_settings_schema.h"
#import "../src/session/idh_product_contract.h"
#import "../src/session/idh_session_ipc.h"
#import "../src/dh_shared.h"
#import <Security/Security.h>
#include <errno.h>
#include <math.h>
#include <signal.h>
#include <unistd.h>

static const NSUInteger defaultMaxRecords = 2000;
static const NSUInteger defaultMaxBytes = 2 * 1024 * 1024;
static const NSTimeInterval defaultRecordSeconds = 300;
static const NSUInteger maxStoredEventsPerApp = 20000;
static const NSTimeInterval heartbeatSeconds = 5;
#ifndef IDH_ALIVE_GRACE_SECONDS
#define IDH_ALIVE_GRACE_SECONDS 20
#endif
static const NSTimeInterval aliveGraceSeconds = IDH_ALIVE_GRACE_SECONDS;
static const uint64_t maxJSONInteger = 9007199254740991ULL;

static NSString *stringValue(id value, NSUInteger maximum) {
    return [value isKindOfClass:NSString.class] && [value length] && [value length] <= maximum ? value : nil;
}

static NSString *identifier(id value) {
    NSString *text = stringValue(value, 36);
    return text && [[NSUUID alloc] initWithUUIDString:text] ? text.lowercaseString : nil;
}

static NSNumber *integerValue(id value, uint64_t maximum) {
    if (![value isKindOfClass:NSNumber.class]) return nil;
    double number = [value doubleValue];
    return number >= 0 && number <= maximum && floor(number) == number ? @([value unsignedLongLongValue]) : nil;
}

static NSDictionary *failure(NSString *reason) {
    return @{@"ok": @NO, @"error": reason};
}

static NSDictionary *defaultLimits(void) {
    return @{@"maxRecords": @(defaultMaxRecords), @"maxBytes": @(defaultMaxBytes), @"recordSeconds": @((NSUInteger)defaultRecordSeconds)};
}

static NSDictionary *mergeLimits(id changes, NSDictionary *current) {
    if (![changes isKindOfClass:NSDictionary.class] || ![changes count]) return nil;
    NSDictionary *ceilings = defaultLimits();
    NSMutableDictionary *merged = [current mutableCopy];
    for (NSString *key in changes) {
        NSNumber *ceiling = ceilings[key];
        id raw = changes[key];
        if (!ceiling || ![raw isKindOfClass:NSNumber.class] ||
            CFGetTypeID((__bridge CFTypeRef)raw) == CFBooleanGetTypeID()) return nil;
        NSNumber *value = integerValue(raw, ceiling.unsignedLongLongValue);
        if (value.unsignedLongLongValue < ([key isEqualToString:@"maxBytes"] ? 512 : 1)) return nil;
        merged[key] = value;
    }
    return [merged copy];
}

static BOOL scopeContains(NSString *scopePath, NSString *bundle) {
    NSArray *bundles = [NSDictionary dictionaryWithContentsOfFile:scopePath][DH_KEY_BUNDLES];
    return [bundles isKindOfClass:NSArray.class] && [bundles containsObject:bundle];
}

static NSString *bundleForExecutable(NSString *executable) {
    NSString *directory = executable.stringByDeletingLastPathComponent;
    if (![directory.pathExtension isEqualToString:@"app"]) return nil;
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[directory stringByAppendingPathComponent:@"Info.plist"]];
    if (![executable.lastPathComponent isEqual:info[@"CFBundleExecutable"]]) return nil;
    return stringValue(info[@"CFBundleIdentifier"], 255);
}

static NSDictionary *projectEvent(id value, NSString *generation) {
    if (![value isKindOfClass:NSDictionary.class]) return nil;
    NSDictionary *input = value;
    NSNumber *seq = integerValue(input[@"seq"], maxJSONInteger);
    NSNumber *sourceSeq = integerValue(input[@"sourceSeq"], maxJSONInteger);
    NSNumber *time = integerValue(input[@"timeMs"], maxJSONInteger);
    NSNumber *category = integerValue(input[@"category"], 8);
    NSNumber *update = integerValue(input[@"update"], 1);
    if (!seq.unsignedLongLongValue || !sourceSeq || !time || !category || !update) return nil;
    NSMutableDictionary *event = [@{@"seq": seq, @"sourceSeq": sourceSeq, @"timeMs": time,
                                    @"category": category, @"update": @(update.boolValue)} mutableCopy];
    if ([@[@"crypto", @"network", @"observation", @"function"] containsObject:input[@"kind"] ?: NSNull.null])
        event[@"kind"] = input[@"kind"];
    if ([@[@"entry", @"leave", @"complete", @"aborted"] containsObject:input[@"phase"] ?: NSNull.null])
        event[@"phase"] = input[@"phase"];
    for (NSString *key in @[@"callId", @"parentCallId", @"asyncTaskId"]) {
        NSString *text = stringValue(input[key], 96);
        NSString *prefix = [generation stringByAppendingString:[key isEqualToString:@"asyncTaskId"] ? @":async:" : @":"];
        if (![text hasPrefix:prefix] || text.length == prefix.length) continue;
        NSString *suffix = [text substringFromIndex:prefix.length];
        if ([suffix rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet]].location == NSNotFound)
            event[key] = text;
    }
    NSString *algo = stringValue(input[@"algorithm"], 128);
    if (algo) event[@"algorithm"] = algo;
    NSString *op = stringValue(input[@"operation"], 64);
    if (op) event[@"operation"] = op;
    for (NSString *key in @[@"detail", @"preview", @"publicKeyInfo"]) {
        NSString *text = stringValue(input[key], 1024);
        if (text) event[key] = text;
    }
    for (NSString *key in @[@"inputHex", @"outputHex"]) {
        // Match dh_session_agent's 4096-byte (8192 hex chars) export cap so payloads are not silently dropped.
        NSString *text = stringValue(input[key], 8192);
        if (text) event[key] = text;
    }
    NSString *keyHex = stringValue(input[@"keyHex"], 1024);
    if (keyHex) event[@"keyHex"] = keyHex;
    NSString *ivHex = stringValue(input[@"ivHex"], 256);
    if (ivHex) event[@"ivHex"] = ivHex;
    for (NSString *key in @[@"inLen", @"outLen", @"keyLen", @"ivLen"]) {
        NSNumber *count = integerValue(input[key], maxJSONInteger);
        if (count) event[key] = count;
    }
    return event;
}

@implementation IDHSessionService {
    IDHSessionStore *_store;
    NSString *_managerExecutable;
    NSString *_scopePath;
    NSString *_settingsPath;
    NSString *_settingsRevision;
    NSDictionary *_sessionLimits;
    BOOL _settingsReadable;
    NSMutableDictionary<NSString *, NSNumber *> *_lastAckByGeneration;
    NSMutableOrderedSet<NSString *> *_ackOrder;
    NSMutableDictionary<NSString *, NSDictionary *> *_agents;
    NSMutableDictionary<NSString *, NSDictionary *> *_presence;
    NSMutableDictionary<NSString *, NSDictionary *> *_replaced;
    NSMutableDictionary<NSString *, IDHForward *> *_forwards;
    IDHAppSettings *_appSettings;
    dispatch_semaphore_t _domainRequests;
}

- (instancetype)initWithManagerExecutable:(NSString *)path scopePreferences:(NSString *)scopePath {
    self = [super init];
    if (!self) return nil;
    _managerExecutable = [path copy];
    _scopePath = [scopePath copy];
    _lastAckByGeneration = [NSMutableDictionary new];
    _ackOrder = [NSMutableOrderedSet new];
    _agents = [NSMutableDictionary new];
    _presence = [NSMutableDictionary new];
    _replaced = [NSMutableDictionary new];
    _forwards = [NSMutableDictionary new];
    _domainRequests = dispatch_semaphore_create(8);
    _apiStatus = @"starting";
    _appSettings = [[IDHAppSettings alloc] initWithPath:
        [IDHSessionStateDirectory stringByAppendingPathComponent:@"app-settings-v2.json"]];
    _settingsPath = [IDHSessionStateDirectory stringByAppendingPathComponent:@"session-settings.json"];
    _settingsRevision = @"0";
    _sessionLimits = defaultLimits();
    NSError *settingsError = nil;
    NSData *settings = [NSData dataWithContentsOfFile:_settingsPath options:0 error:&settingsError];
    if (settings) {
        id saved = [NSJSONSerialization JSONObjectWithData:settings options:0 error:NULL];
        if ([saved isKindOfClass:NSDictionary.class]) {
            NSString *revision = identifier(saved[@"revision"]);
            NSDictionary *limits = mergeLimits(saved[@"deviceSession"], _sessionLimits);
            if (revision && limits) {
                _settingsRevision = revision;
                _sessionLimits = limits;
                _settingsReadable = YES;
            }
        }
    } else {
        _settingsReadable = [settingsError.domain isEqualToString:NSCocoaErrorDomain] &&
                            settingsError.code == NSFileReadNoSuchFileError;
    }
    if (!_settingsReadable) NSLog(@"idhjd: saved settings could not be loaded");
    _store = [[IDHSessionStore alloc] initWithPath:[IDHSessionStateDirectory stringByAppendingPathComponent:@"sessions.sqlite3"]];
    if (!_store) return nil;
    return self;
}

- (NSDictionary *)settingsSnapshot {
    if (!_settingsReadable) return failure(@"settings_storage_error");
    return @{@"ok": @YES, @"revision": _settingsRevision, @"deviceSession": _sessionLimits};
}

- (NSDictionary *)updateSettings:(NSDictionary *)request {
    if (!_settingsReadable) return failure(@"settings_storage_error");
    NSString *expected = stringValue(request[@"revision"], 36);
    if (!expected || request.count != 2) return failure(@"invalid_settings");
    if (![_settingsRevision isEqualToString:expected]) return failure(@"revision_conflict");
    NSDictionary *limits = mergeLimits(request[@"deviceSession"], _sessionLimits);
    if (!limits) return failure(@"invalid_settings");
    if ([_sessionLimits isEqualToDictionary:limits]) return [self settingsSnapshot];
    NSString *revision = NSUUID.UUID.UUIDString.lowercaseString;
    NSData *data = [NSJSONSerialization dataWithJSONObject:@{@"revision": revision, @"deviceSession": limits}
                                                  options:0 error:NULL];
    if (!data || ![data writeToFile:_settingsPath options:NSDataWritingAtomic error:NULL])
        return failure(@"settings_storage_error");
    _settingsRevision = revision;
    _sessionLimits = limits;
    return [self settingsSnapshot];
}

- (void)expirePresence {
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    for (NSString *generation in [_replaced.allKeys copy]) {
        if (now >= [_replaced[generation][@"until"] doubleValue]) [_replaced removeObjectForKey:generation];
    }
    NSMutableArray<NSString *> *stale = [NSMutableArray new];
    for (NSString *generation in _presence) {
        NSDictionary *entry = _presence[generation];
        pid_t pid = [entry[@"pid"] intValue];
        BOOL exited = pid > 1 && kill(pid, 0) == -1 && errno == ESRCH;
        BOOL alive = pid > 1 && !exited;
        BOOL inFlight = NO;
        for (IDHForward *fw in _forwards.allValues) {
            if ([fw.generation isEqualToString:generation]) { inFlight = YES; break; }
        }
        NSTimeInterval ttl = alive ? aliveGraceSeconds : heartbeatSeconds;
        BOOL quiet = (!inFlight || !alive) && (now - [entry[@"seen"] doubleValue] > ttl);
        if (exited || quiet) [stale addObject:generation];
    }
    [_presence removeObjectsForKeys:stale];
}

- (NSDictionary *)appSettingsForBundle:(NSString *)bundle {
    [self expirePresence];
    NSArray<NSDictionary *> *live = [self liveProcessesForBundle:bundle];
    NSDictionary *snap = [_appSettings snapshotForBundle:bundle processes:live];
    if (!live.count && [snap[@"ok"] boolValue] &&
        [bundle isKindOfClass:NSString.class] && bundle.length &&
        scopeContains(_scopePath, bundle)) {
        NSDictionary *diag = IDHOopDiagnoseOfflineBundle(
            bundle, YES, IDHSessionModeEnabled(), DHIsProtectedCoreBundle(bundle));
        if ([diag[@"osRunning"] boolValue]) {
            NSMutableDictionary *enriched = [snap mutableCopy];
            enriched[@"diagnosis"] = diag;
            return enriched;
        }
    }
    return snap;
}

- (NSDictionary *)updateAppSettingsForBundle:(NSString *)bundle request:(NSDictionary *)request {
    [self expirePresence];
    return [_appSettings updateForBundle:bundle request:request processes:[self liveProcessesForBundle:bundle]];
}

- (void)expire {
    [self expirePresence];
}

- (NSDictionary *)notePresence:(NSDictionary *)message bundle:(NSString *)bundle pid:(pid_t)pid {
    NSString *generation = identifier(message[@"processGeneration"]);
    NSString *build = stringValue(message[@"agentBuild"], 40);
    if(build && ![build isEqual:@DH_VERSION_STR])return @{@"ok":@NO,@"error":@"component_mismatch",@"expectedVersion":@DH_VERSION_STR,@"observedVersion":build};
    NSNumber *httpPort = integerValue(message[@"httpPort"], 65535);
    if (!generation || !build || pid <= 1 ||
        (message[@"httpPort"] && (!httpPort || [httpPort unsignedIntegerValue] < 1024)))
        return failure(@"invalid_agent_identity");
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    NSMutableArray<NSString *> *replaced = [NSMutableArray new];
    for (NSString *existing in _presence) {
        NSDictionary *old = _presence[existing];
        if ([old[@"pid"] intValue] == pid && ![existing isEqualToString:generation]) {
            _replaced[existing] = @{@"pid": @(pid), @"until": @(now + heartbeatSeconds)};
            [replaced addObject:existing];
        }
    }
    [_presence removeObjectsForKeys:replaced];
    if (!_presence[generation] && _presence.count >= 32) {
        NSString *oldest = nil;
        for (NSString *existing in _presence) {
            if (!oldest || [_presence[existing][@"seen"] doubleValue] < [_presence[oldest][@"seen"] doubleValue])
                oldest = existing;
        }
        if (oldest) [_presence removeObjectForKey:oldest];
    }
    NSMutableDictionary *agentInfo = [@{@"bundleId": bundle, @"pid": @(pid),
                                        @"processGeneration": generation, @"agentBuild": build, @"seen": @(now)} mutableCopy];
    if (httpPort) agentInfo[@"httpPort"] = httpPort;
    NSDictionary *actual=DHAppSettingsValidate(message[@"appSettings"]);
    if (actual) {
        agentInfo[@"appSettings"]=actual;
        NSString *applied=message[@"appSettingsRevision"];
        if ([applied isEqual:@"0"] || identifier(applied)) agentInfo[@"appSettingsRevision"]=applied;
        NSDictionary *bindings=DHCaptureValidateBindings(message[@"captureBindings"]);
        if(bindings)agentInfo[@"captureBindings"]=bindings;
    }
    _presence[generation]=agentInfo;
    if (!_agents[bundle] && _agents.count >= 32) [_agents removeObjectForKey:_agents.allKeys.firstObject];
    _agents[bundle] = @{@"info": agentInfo, @"seen": @(now)};
    return @{@"ok": @YES,@"scopeEnabled":@(scopeContains(_scopePath,bundle)),@"modeEnabled":@(IDHSessionModeEnabled())};
}

- (NSArray<NSDictionary *> *)liveProcessesForBundle:(NSString *)bundle {
    NSMutableArray *live = [NSMutableArray new];
    for (NSDictionary *entry in _presence.allValues)
        if ([entry[@"bundleId"] isEqualToString:bundle]) [live addObject:entry];
    return live;
}

- (NSDictionary *)offlineFailureForBundle:(NSString *)bundle {
    NSDictionary *diag = IDHOopDiagnoseOfflineBundle(
        bundle, scopeContains(_scopePath, bundle), IDHSessionModeEnabled(), DHIsProtectedCoreBundle(bundle));
    if (diag) return @{@"ok": @NO, @"error": @"not_online", @"diagnosis": diag};
    return failure(@"not_online");
}

- (NSDictionary *)processIdentity:(NSDictionary *)arguments {
    [self expirePresence];
    NSString *bundle = stringValue(arguments[@"bundleId"], 255);
    if (!bundle) return failure(@"invalid_arguments");
    NSString *generation = nil;
    if (arguments[@"processGeneration"]) {
        generation = identifier(arguments[@"processGeneration"]);
        if (!generation) return failure(@"invalid_arguments");
    }
    NSArray<NSDictionary *> *live = [self liveProcessesForBundle:bundle];
    NSDictionary *entry = nil;
    if (!generation) {
        if (live.count == 1) entry = live[0];
        else if (live.count == 0) return [self offlineFailureForBundle:bundle];
        else return failure(@"process_generation_required");
    } else {
        entry = _presence[generation];
        if (entry && ![entry[@"bundleId"] isEqualToString:bundle]) entry = nil;
    }
    if (!entry) {
        NSDictionary *replaced = generation ? _replaced[generation] : nil;
        if (replaced && NSProcessInfo.processInfo.systemUptime < [replaced[@"until"] doubleValue])
            return failure(@"pid_reused");
        return live.count ? failure(@"stale_generation") : [self offlineFailureForBundle:bundle];
    }
    pid_t pid = [entry[@"pid"] intValue];
    if (pid > 1 && kill(pid, 0) == -1 && errno == ESRCH) {
        [_presence removeObjectForKey:entry[@"processGeneration"]];
        return [self offlineFailureForBundle:bundle];
    }
    for (NSDictionary *other in _presence.allValues) {
        if ([other[@"pid"] intValue] == pid &&
            ![other[@"processGeneration"] isEqualToString:entry[@"processGeneration"]])
            return failure(@"pid_reused");
    }
    NSMutableDictionary *identity = [@{@"ok": @YES, @"bundleId": bundle, @"pid": @(pid),
                                       @"processGeneration": entry[@"processGeneration"],
                                       @"agentBuild": entry[@"agentBuild"] ?: @""} mutableCopy];
    if (entry[@"httpPort"]) identity[@"httpPort"] = entry[@"httpPort"];
    return identity;
}

static BOOL isFastReadTool(NSString *name) {
    static NSSet<NSString *> *fastReads;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fastReads = [NSSet setWithArray:@[
            @"capabilities.list",
            @"query_events", @"get_event", @"get_stats", @"list_hooks", @"agent_ping",
            @"get_capabilities", @"get_diag", @"get_capture_coverage", @"read_memory",
            @"symbolicate", @"list_loaded_images", @"list_images", @"list_imports",
            @"get_macho_info", @"get_memory_mapping", @"query_noise", @"get_call",
            @"dump_status", @"list_files", @"read_file", @"list_keychain_items",
            @"get_flow_state", @"get_async_tasks", @"get_async_registrations",
            @"get_flow_diagnostics", @"get_unwind_state", @"get_timer_state",
            @"get_operation_state", @"get_swift_state", @"get_swift_tasks",
            @"get_swift_events", @"get_dispatch_entry_state", @"get_control_trace_state",
            @"get_webkit_probe", @"trace_live_read", @"resolve_symbol",
        ]];
    });
    return [name isKindOfClass:NSString.class] && [fastReads containsObject:name];
}

static NSString *forwardLane(NSString *name) {
    if ([name isEqual:@"wait_events"]) return @"wait";
    if (isFastReadTool(name)) return @"fast_read";
    return @"ordinary";
}

static NSDictionary *normalizeDeviceArguments(NSDictionary *arguments, NSDictionary *properties) {
    if (![arguments isKindOfClass:NSDictionary.class] || !arguments.count) return arguments;
    NSMutableDictionary *m = nil;
    NSArray<NSArray<NSString *> *> *pairs = @[
        @[@"bundleId", @"bundle_id"],
        @[@"processGeneration", @"process_generation"],
        @[@"processGenerations", @"process_generations"],
        @[@"address", @"addr"],
        @[@"image", @"module"],
        @[@"limit", @"max_results"],
        @[@"size", @"length"],
        @[@"classMethod", @"class_method"],
    ];
    for (NSArray<NSString *> *pair in pairs) {
        NSString *camel = pair[0], *snake = pair[1];
        BOOL wantsCamel = properties ? (properties[camel] != nil && properties[snake] == nil) : YES;
        BOOL wantsSnake = properties ? (properties[snake] != nil && properties[camel] == nil) : NO;
        if (wantsCamel && !arguments[camel] && arguments[snake]) {
            if (!m) m = [arguments mutableCopy];
            m[camel] = m[snake];
            [m removeObjectForKey:snake];
        } else if (wantsSnake && !arguments[snake] && arguments[camel]) {
            if (!m) m = [arguments mutableCopy];
            m[snake] = m[camel];
            [m removeObjectForKey:camel];
        }
    }
    return m ?: arguments;
}

- (NSDictionary *)beginForwardLocked:(NSString *)name arguments:(NSDictionary *)arguments {
    if (![name isKindOfClass:NSString.class] || !name.length || name.length > 64) return failure(@"invalid_arguments");
    if ([arguments isKindOfClass:NSDictionary.class] && !arguments[@"bundleId"] && arguments[@"bundle_id"]) {
        NSMutableDictionary *norm = [arguments mutableCopy];
        norm[@"bundleId"] = norm[@"bundle_id"];
        [norm removeObjectForKey:@"bundle_id"];
        arguments = norm;
    }
    NSDictionary *identity = [self processIdentity:arguments];
    if (![identity[@"ok"] boolValue]) return identity;
    NSString *generation = identity[@"processGeneration"];
    // Scope controls new work, not the lifetime of an already resident image.
    if (!IDHSessionModeEnabled() || !scopeContains(_scopePath, identity[@"bundleId"]))
        return failure(@"scope_or_mode_disabled");
    // Three isolated lanes per generation: wait (1), fast_read (4), ordinary/heavy (1).
    // Fast read-only operations (query_events/get_stats/get_event/agent_ping) never stall behind slow objc_call/find_xrefs.
    if (_forwards.count >= 64) {
        return @{@"ok": @NO, @"error": @"busy", @"lane": @"global",
                 @"queue_depth": @(_forwards.count), @"maxInFlight": @64, @"retry_after_ms": @500};
    }
    NSString *lane = forwardLane(name);
    NSUInteger laneCap = [lane isEqual:@"fast_read"] ? 4 : 1;
    NSMutableArray<NSString *> *inLane = [NSMutableArray array];
    for (IDHForward *existing in _forwards.allValues) {
        if ([existing.generation isEqual:generation] && [forwardLane(existing.name) isEqual:lane]) {
            [inLane addObject:existing.name ?: @""];
        }
    }
    if (inLane.count >= laneCap) {
        return @{@"ok": @NO, @"error": @"busy",
                 @"lane": lane,
                 @"queue_depth": @(_forwards.count),
                 @"lane_in_flight": @(inLane.count),
                 @"maxInFlight": @(laneCap),
                 @"retry_after_ms": [lane isEqual:@"fast_read"] ? @250 : @500,
                 @"in_flight": inLane.count == 1 ? inLane.firstObject : [inLane componentsJoinedByString:@","]};
    }
    NSMutableDictionary *forwarded = [arguments mutableCopy] ?: [NSMutableDictionary new];
    [forwarded removeObjectForKey:@"bundleId"];
    [forwarded removeObjectForKey:@"processGeneration"];
    NSData *encoded = [NSJSONSerialization dataWithJSONObject:forwarded options:0 error:NULL];
    if (!encoded || encoded.length > IDH_SESSION_MAX_TOOL_ARGUMENT_BYTES) return failure(@"too_large");
    IDHForward *call = [IDHForward new];
    call.callID = [NSUUID UUID].UUIDString.lowercaseString;
    call.generation = generation;
    call.name = name;
    call.arguments = forwarded;
    call.semaphore = dispatch_semaphore_create(0);
    _forwards[call.callID] = call;
    return @{@"ok": @YES, @"generation": generation, @"callID": call.callID};
}

- (NSDictionary *)pendingCallForGeneration:(NSString *)generation {
    NSString *bundle = _presence[generation][@"bundleId"];
    if (!bundle || !IDHSessionModeEnabled() || !scopeContains(_scopePath, bundle)) {
        // Recheck at delivery too: an admitted but not delivered call can race
        // scope revocation. Do not pretend an already executing call was undone.
        for (IDHForward *call in _forwards.allValues) {
            if (![call.generation isEqual:generation] || call.delivered || call.result) continue;
            call.delivered = YES;
            call.result = IDHCapabilityError(@"scope_or_mode_disabled", nil);
            dispatch_semaphore_signal(call.semaphore);
        }
        return nil;
    }
    for (IDHForward *call in _forwards.allValues) {
        if (![call.generation isEqual:generation] || call.delivered) continue;
        call.delivered = YES;
        return @{@"id": call.callID, @"name": call.name, @"arguments": call.arguments ?: @{},
                 @"processGeneration": generation};
    }
    return nil;
}

- (BOOL)hasPendingCallForGeneration:(NSString *)generation {
    if (!generation.length) return NO;
    for (IDHForward *call in _forwards.allValues) {
        if ([call.generation isEqual:generation] && !call.delivered) return YES;
    }
    return NO;
}

static uint64_t forwardTimeoutSeconds(NSString *name, NSDictionary *arguments) {
    if ([name isEqualToString:@"trace_function"] ||
        [name isEqualToString:@"trace_control_arm"] ||
        [name isEqualToString:@"trace_live_arm"]) {
        NSNumber *maxMs = [arguments[@"max_ms"] isKindOfClass:NSNumber.class] ? arguments[@"max_ms"] : nil;
        uint64_t requestedSec = maxMs ? (uint64_t)((maxMs.doubleValue / 1000.0) + 10.0) : 35ULL;
        if (requestedSec < 15ULL) requestedSec = 15ULL;
        if (requestedSec > 45ULL) requestedSec = 45ULL;
        return requestedSec;
    }
    if ([name isEqualToString:@"find_xrefs"] ||
        [name isEqualToString:@"find_string_refs"] ||
        [name isEqualToString:@"find_selector_refs"] ||
        [name isEqualToString:@"find_function_refs"] ||
        [name isEqualToString:@"search_memory"] ||
        [name isEqualToString:@"start_dump"]) {
        return 35ULL;
    }
    if ([name isEqualToString:@"native_call"]) return 30ULL;
    if ([name isEqualToString:@"objc_call"]) return 25ULL;
    return 15ULL;
}

- (void)completeForward:(NSString *)generation callID:(NSString *)callID result:(NSDictionary *)result {
    IDHForward *call = _forwards[callID];
    if (!call || ![call.generation isEqualToString:generation] || call.result) return;
    call.result = IDHCapabilityResultIsValid(result) ? result : IDHCapabilityError(@"protocol_mismatch", @{@"expected": @"domain_capability_result"});
    dispatch_semaphore_signal(call.semaphore);
}

- (NSDictionary *)forwardTool:(NSString *)name arguments:(NSDictionary *)arguments queue:(dispatch_queue_t)queue {
    __block NSDictionary *begun;
    __block IDHForward *call;
    __block pid_t targetPid = 0;
    __block NSString *targetBundle = nil;
    dispatch_sync(queue, ^{
        begun = [self beginForwardLocked:name arguments:arguments];
        if ([begun[@"ok"] boolValue]) {
            call = _forwards[begun[@"callID"]];
            NSDictionary *entry = call.generation ? _presence[call.generation] : nil;
            targetPid = [entry[@"pid"] isKindOfClass:NSNumber.class] ? (pid_t)[entry[@"pid"] intValue] : 0;
            targetBundle = [entry[@"bundleId"] isKindOfClass:NSString.class] ? entry[@"bundleId"] : nil;
        }
    });
    if (![begun[@"ok"] boolValue]) return IDHCapabilityError(begun[@"error"], begun);
    uint64_t timeoutSec = forwardTimeoutSeconds(name, arguments);
    long wait = dispatch_semaphore_wait(call.semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeoutSec * NSEC_PER_SEC)));
    __block NSDictionary *result;
    dispatch_sync(queue, ^{
        if (_forwards[call.callID] == call) [_forwards removeObjectForKey:call.callID];
        if (wait == 0 && call.result) {
            if (call.generation && _presence[call.generation]) {
                NSMutableDictionary *refreshed = [_presence[call.generation] mutableCopy];
                refreshed[@"seen"] = @(NSProcessInfo.processInfo.systemUptime);
                _presence[call.generation] = refreshed;
            }
            result = call.result;
        } else {
            NSDictionary *entry = call.generation ? _presence[call.generation] : nil;
            pid_t pid = [entry[@"pid"] isKindOfClass:NSNumber.class] ? (pid_t)[entry[@"pid"] intValue] : targetPid;
            NSString *bundle = [entry[@"bundleId"] isKindOfClass:NSString.class] ? entry[@"bundleId"] : targetBundle;
            BOOL dead = (pid > 1 && kill(pid, 0) != 0 && errno == ESRCH);
            if (dead) {
                if (call.generation) [_presence removeObjectForKey:call.generation];
                result = IDHCapabilityError(@"target_terminated", @{
                    @"code": @"TARGET_TERMINATED",
                    @"bundleId": bundle ?: @"",
                    @"pid": @(pid),
                    @"processGeneration": call.generation ?: @"",
                    @"message": @"Target process exited or crashed during call; relaunch the app and reinstall dynamic hooks",
                });
            } else {
                result = IDHCapabilityError(@"agent_timeout", nil);
            }
        }
    });
    return result;
}

- (NSDictionary *)deviceRequest:(id)request queue:(dispatch_queue_t)queue {
    id requestId=[request isKindOfClass:NSDictionary.class]?request[@"requestId"]:nil;
    // HTTP and authenticated local SDK calls share this admission limit.
    // At most eight long domain calls must never consume all sixteen Mach/Unix workers
    // needed by Agent presence/results. Admission never waits or adds another queue.
    if (dispatch_semaphore_wait(_domainRequests, DISPATCH_TIME_NOW))
        return IDHDeviceResponse(requestId,IDHCapabilityError(@"busy",@{@"lane":@"daemon",@"maxInFlight":@8,@"queue_depth":@8,@"retry_after_ms":@500}));
    @try {
        NSString *operation=[request isKindOfClass:NSDictionary.class]?request[@"operation"]:nil;
        NSDictionary *response=IDHCapabilityExecuteSafely(operation, ^{
            return [self executeDeviceRequest:request queue:queue];
        });
        // The helper returns a complete response normally; an unexpected outer
        // RPC exception is still a pure domain result that needs its envelope.
        return [response[@"protocol"] isEqual:IDH_DEVICE_PROTOCOL]?response:IDHDeviceResponse(requestId,response);
    } @finally {
        dispatch_semaphore_signal(_domainRequests);
    }
}

- (NSDictionary *)executeDeviceRequest:(id)request queue:(dispatch_queue_t)queue {
    NSDictionary *checked=IDHValidateDeviceRequest(request);
    id requestId=[request isKindOfClass:NSDictionary.class]?request[@"requestId"]:nil;
    if(![checked[@"ok"] boolValue])return IDHDeviceResponse(requestId,checked);
    NSString *operation=request[@"operation"];NSDictionary *arguments=request[@"arguments"];
    if([operation isEqual:@"capabilities.list"]) {
        arguments = normalizeDeviceArguments(arguments, @{@"bundleId": @YES, @"processGeneration": @YES});
        for(NSString *key in arguments)if(![@[@"bundleId",@"processGeneration"] containsObject:key])
            return IDHDeviceResponse(requestId,IDHCapabilityError(@"invalid_arguments",nil));
        NSMutableArray *operations=[IDHDeviceOperations() mutableCopy];
        if(!arguments[@"bundleId"] && !arguments[@"processGeneration"])
            return IDHDeviceResponse(requestId,IDHCapabilitySuccess(@{@"operations":operations,@"source":@{@"scope":@"device",@"available":@YES,@"processAvailable":@NO}}));
        __block NSDictionary *identity;
        dispatch_sync(queue, ^{identity=[self processIdentity:arguments];});
        if(![identity[@"ok"] boolValue])return IDHDeviceResponse(requestId,IDHDomainFromBusinessResult(identity));
        NSDictionary *bound=@{@"bundleId":identity[@"bundleId"],@"processGeneration":identity[@"processGeneration"]};
        NSDictionary *result=[self forwardTool:@"capabilities.list" arguments:bound queue:queue];
        if(![result[@"ok"] boolValue])return IDHDeviceResponse(requestId,result);
        id remote=result[@"data"][@"operations"];
        if(![remote isKindOfClass:NSArray.class] || [remote count]>128)return IDHDeviceResponse(requestId,IDHCapabilityError(@"invalid_capability_catalogue",nil));
        NSMutableSet *seen=[NSMutableSet new];for(NSDictionary *d in operations)[seen addObject:d[@"name"]];
        for(id raw in remote) {
            if(![raw isKindOfClass:NSDictionary.class])return IDHDeviceResponse(requestId,IDHCapabilityError(@"invalid_capability_catalogue",nil));
            NSDictionary *d=raw;id ro=d[@"readOnly"],rp=d[@"requiresProcess"];
            if(![d[@"name"] isKindOfClass:NSString.class] || ![d[@"name"] length] || [seen containsObject:d[@"name"]] ||
               ![d[@"description"] isKindOfClass:NSString.class] || ![d[@"inputSchema"] isKindOfClass:NSDictionary.class] ||
               ![ro isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)ro)!=CFBooleanGetTypeID() ||
               ![rp isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)rp)!=CFBooleanGetTypeID() || ![rp boolValue] || ![d[@"origin"] isEqual:@"process"])
                return IDHDeviceResponse(requestId,IDHCapabilityError(@"invalid_capability_catalogue",nil));
            [seen addObject:d[@"name"]];[operations addObject:d];
        }
        __block NSDictionary *after;dispatch_sync(queue, ^{after=[self processIdentity:bound];});
        if(![after[@"ok"] boolValue] || ![after[@"pid"] isEqual:identity[@"pid"]])return IDHDeviceResponse(requestId,IDHCapabilityError(@"stale_generation",nil));
        NSMutableDictionary *source=[identity mutableCopy];[source removeObjectForKey:@"ok"];source[@"scope"]=@"process";source[@"available"]=@YES;
        return IDHDeviceResponse(requestId,IDHCapabilitySuccess(@{@"operations":operations,@"source":source}));
    }
    NSDictionary *definition=nil;
    for(NSDictionary *candidate in IDHDeviceOperations())if([candidate[@"name"] isEqual:operation]){definition=candidate;break;}
    if(definition){
        NSDictionary *props = [definition[@"inputSchema"] isKindOfClass:NSDictionary.class] ? definition[@"inputSchema"][@"properties"] : nil;
        arguments = normalizeDeviceArguments(arguments, [props isKindOfClass:NSDictionary.class] ? props : nil);
        NSDictionary *error=IDHCapabilityArgumentError(arguments,definition[@"inputSchema"]);
        if(error)return IDHDeviceResponse(requestId,IDHCapabilityError(@"invalid_arguments",error));
        // Mode-0 out-of-process Mach observers touch zero daemon ivars and may block up to 10s (oop_hw_watch);
        // execute them off stateQueue so Agent presence/heartbeats and /health never stall.
        if([operation hasPrefix:@"oop_"]) {
            NSDictionary *result = IDHCapabilityExecuteSafely(operation, ^{
                return IDHDomainFromBusinessResult([self read:operation arguments:arguments]);
            });
            return IDHDeviceResponse(requestId, result);
        }
        // relaunch_app / stop_app call blocking idh_app_control() (550ms-8s); snapshot presence and verify
        // processGenerations under stateQueue, then run idh_app_control() off stateQueue so loader_bootstrap,
        // agent_presence, and /health never stall during app launch.
        if ([operation isEqualToString:@"relaunch_app"] || [operation isEqualToString:@"stop_app"]) {
            __block NSDictionary *prepError = nil;
            __block NSString *bundle = nil;
            __block NSArray *expectedPids = nil;
            __block NSArray *live = nil;
            dispatch_sync(queue, ^{
                prepError = [self prepareAppControlLocked:arguments bundle:&bundle expectedPids:&expectedPids live:&live];
            });
            if (prepError) return IDHDeviceResponse(requestId, IDHDomainFromBusinessResult(prepError));
            NSDictionary *result = IDHCapabilityExecuteSafely(operation, ^{
                NSMutableDictionary *ctrl = [idh_app_control(bundle, [operation isEqualToString:@"relaunch_app"], expectedPids) mutableCopy];
                ctrl[@"observedProcesses"] = live ?: @[];
                return IDHDomainFromBusinessResult(ctrl);
            });
            return IDHDeviceResponse(requestId, result);
        }
        __block NSDictionary *result;
        dispatch_sync(queue, ^{result=IDHCapabilityExecuteSafely(operation, ^{
            return IDHDomainFromBusinessResult([self read:operation arguments:arguments]);
        });});
        return IDHDeviceResponse(requestId,result);
    }
    return IDHDeviceResponse(requestId,[self forwardTool:operation arguments:arguments queue:queue]);
}
- (NSDictionary *)localDeviceRequest:(id)request executable:(NSString *)executable queue:(dispatch_queue_t)queue {
    if(![_managerExecutable isEqualToString:executable])
        return IDHDeviceResponse(nil,IDHCapabilityError(@"manager_required",nil));
    return [self deviceRequest:request queue:queue];
}

- (NSDictionary *)productContract {
    return IDHMakeProductContract(@DH_VERSION_STR,@IDH_MIN_SUPPORTED_IOS);
}

- (NSArray<NSString *> *)enabledAgentBundles {
    if (!IDHSessionModeEnabled()) return @[];
    id value = [NSDictionary dictionaryWithContentsOfFile:_scopePath][DH_KEY_BUNDLES];
    if (![value isKindOfClass:NSArray.class]) return @[];
    NSMutableArray *bundles = [NSMutableArray new];
    for (id item in value)
        if (stringValue(item,255) && !DHIsProtectedCoreBundle(item) && ![bundles containsObject:item]) [bundles addObject:item];
    return bundles;
}

- (NSDictionary *)health {
    [self expirePresence];
    NSArray *entries = [_presence.allValues sortedArrayUsingDescriptors:@[
        [NSSortDescriptor sortDescriptorWithKey:@"bundleId" ascending:YES],
        [NSSortDescriptor sortDescriptorWithKey:@"pid" ascending:YES],
    ]];
    NSMutableArray *apps = [NSMutableArray new];
    for (NSDictionary *entry in entries) {
        NSMutableDictionary *app = [@{@"bundleId": entry[@"bundleId"], @"pid": entry[@"pid"],
                                      @"processGeneration": entry[@"processGeneration"]} mutableCopy];
        if (entry[@"httpPort"]) app[@"httpPort"] = entry[@"httpPort"];
        [apps addObject:app];
    }
    return @{@"ok": @YES, @"service": @"idhjd", @"version": @DH_VERSION_STR, @"productContract":[self productContract], @"apps": apps};
}

// 以 App 为单位直接接收事件批次：按 processGeneration 幂等去重后直接入库，多 App 并发互不抢锁。
- (NSDictionary *)synchronizeAgent:(NSDictionary *)message bundle:(NSString *)bundle pid:(pid_t)pid {
    if (!IDHSessionModeEnabled() || !scopeContains(_scopePath, bundle)) return failure(@"scope_or_mode_disabled");
    NSString *generation = identifier(message[@"processGeneration"]);
    NSString *build = stringValue(message[@"agentBuild"], 40);
    if(build && ![build isEqual:@DH_VERSION_STR])return @{@"ok":@NO,@"error":@"component_mismatch",@"expectedVersion":@DH_VERSION_STR,@"observedVersion":build};
    NSNumber *paused = integerValue(message[@"paused"], 1);
    NSArray *categories = message[@"enabledCategories"];
    if (!generation || !build || !paused || ![categories isKindOfClass:NSArray.class] || categories.count > 9)
        return failure(@"invalid_agent_identity");
    for (id item in categories) if (!integerValue(item, 8)) return failure(@"invalid_category");

    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    NSDictionary *agent = @{@"bundleId": bundle, @"pid": @(pid), @"processGeneration": generation,
                            @"agentBuild": build, @"paused": @(paused.boolValue), @"enabledCategories": categories};
    if (!_agents[bundle] && _agents.count >= 32) [_agents removeObjectForKey:_agents.allKeys.firstObject];
    _agents[bundle] = @{@"info": agent, @"seen": @(now)};

    NSArray *incoming = message[@"events"];
    if (![incoming isKindOfClass:NSArray.class] || incoming.count > IDH_SESSION_MAX_BATCH)
        return failure(@"invalid_batch");

    uint64_t acked = [_lastAckByGeneration[generation] unsignedLongLongValue];
    uint64_t previous = 0;
    NSMutableArray<NSDictionary *> *accepted = [NSMutableArray array];
    for (id item in incoming) {
        NSDictionary *event = projectEvent(item, generation);
        uint64_t seq = [event[@"seq"] unsignedLongLongValue];
        if (!event || seq <= previous) return failure(@"invalid_event");
        previous = seq;
        if (seq <= acked) continue;
        [accepted addObject:event];
        acked = seq;
    }

    if (accepted.count && ![_store appendEvents:accepted forBundle:bundle maxPerApp:maxStoredEventsPerApp])
        return failure(@"storage_error");

    if (![_ackOrder containsObject:generation]) {
        if (_ackOrder.count >= 128) {
            NSString *evicted = _ackOrder.firstObject;
            [_ackOrder removeObjectAtIndex:0];
            [_lastAckByGeneration removeObjectForKey:evicted];
        }
        [_ackOrder addObject:generation];
    }
    _lastAckByGeneration[generation] = @(acked);
    return @{@"ok": @YES, @"lastSeq": @(acked)};
}

- (NSDictionary *)onlineAgentForBundle:(NSString *)bundle {
    [self expirePresence];
    NSArray<NSDictionary *> *live = [self liveProcessesForBundle:bundle];
    if (live.count && scopeContains(_scopePath, bundle)) return live.firstObject;
    NSDictionary *registration = _agents[bundle];
    if (registration && NSProcessInfo.processInfo.systemUptime - [registration[@"seen"] doubleValue] <= heartbeatSeconds &&
        scopeContains(_scopePath, bundle)) return registration[@"info"];
    return nil;
}

- (NSArray<NSDictionary *> *)enrichedAppSummaries {
    [self expirePresence];
    NSArray<NSDictionary *> *summaries = [_store appSummaries];
    if (!summaries) return nil;
    NSMutableArray<NSDictionary *> *out = [NSMutableArray arrayWithCapacity:summaries.count];
    for (NSDictionary *item in summaries) {
        NSMutableDictionary *row = [item mutableCopy];
        NSString *bundle = item[@"bundleId"];
        NSDictionary *live = [self liveProcessesForBundle:bundle].firstObject;
        row[@"running"] = @(live != nil);
        if (live[@"pid"]) row[@"pid"] = live[@"pid"];
        if (live[@"processGeneration"]) row[@"processGeneration"] = live[@"processGeneration"];
        if (live[@"httpPort"]) row[@"httpPort"] = live[@"httpPort"];
        [out addObject:row];
    }
    return out;
}

- (NSDictionary *)statusForBundle:(NSString *)bundle {
    NSDictionary *summary = [_store appSummaryForBundle:bundle];
    BOOL mode = IDHSessionModeEnabled();
    return @{@"ok": @YES, @"modeEnabled": @(mode), @"apiStatus": self.apiStatus,
             @"scopeEnabled": @(scopeContains(_scopePath, bundle)),
             @"agent": (mode ? [self onlineAgentForBundle:bundle] : nil) ?: NSNull.null,
             @"settings": [self settingsSnapshot],
             @"summary": summary, @"sessions": @[]};
}

- (NSDictionary *)handleLocalMessage:(NSDictionary *)message executable:(NSString *)executable pid:(pid_t)pid audit:(__unused NSData *)audit {
    if (![integerValue(message[@"protocol"], IDH_SESSION_PROTOCOL) isEqual:@(IDH_SESSION_PROTOCOL)])
        return failure(@"unsupported_protocol");
    NSString *action = stringValue(message[@"action"], 32);
    [self expire];
    if ([action isEqualToString:@"loader_bootstrap"]) {
        if(![message[@"loaderBuild"] isEqual:@DH_VERSION_STR])return failure(@"component_mismatch");
        NSString *bundle=bundleForExecutable(executable);
        if(!bundle || DHIsProtectedCoreBundle(bundle))return failure(@"invalid_agent");
        return @{@"ok":@YES,@"scopeEnabled":@(IDHSessionModeEnabled() && scopeContains(_scopePath,bundle))};
    }
    if ([action isEqualToString:@"agent_sync"]) {
        NSString *bundle = bundleForExecutable(executable);
        if (!bundle || [bundle isEqualToString:@"com.iosdecrypthub.manager"]) return failure(@"invalid_agent");
        return [self synchronizeAgent:message bundle:bundle pid:pid];
    }
    if ([action isEqualToString:@"agent_bootstrap"]) {
        if(!IDHSessionModeEnabled())return failure(@"scope_or_mode_disabled");
        NSString *bundle=bundleForExecutable(executable);
        if(!bundle || [bundle isEqual:@"com.iosdecrypthub.manager"])return failure(@"invalid_agent");
        if(!scopeContains(_scopePath,bundle))return failure(@"scope_disabled");
        NSDictionary *noted=[self notePresence:message bundle:bundle pid:pid];
        if(![noted[@"ok"] boolValue])return noted;
        return @{@"ok":@YES,@"appSettings":[_appSettings deliveryForBundle:bundle] ?: (id)NSNull.null};
    }
    if ([action isEqualToString:@"agent_presence"]) {
        NSString *bundle = bundleForExecutable(executable);
        if (!bundle || [bundle isEqualToString:@"com.iosdecrypthub.manager"]) return failure(@"invalid_agent");
        NSDictionary *noted = [self notePresence:message bundle:bundle pid:pid];
        if (![noted[@"ok"] boolValue]) return noted;
        NSMutableDictionary *reply = [noted mutableCopy];
        NSString *generation = identifier(message[@"processGeneration"]);
        NSDictionary *call = [self pendingCallForGeneration:generation];
        if (call) reply[@"call"] = call;
        NSDictionary *settings = [_appSettings deliveryForBundle:bundle];
        if (settings && [noted[@"scopeEnabled"] boolValue] && IDHSessionModeEnabled()) reply[@"appSettings"] = settings;
        return reply;
    }
    if ([action isEqualToString:@"agent_app_settings_get"] || [action isEqualToString:@"agent_app_settings_set"]) {
        // Derive the App from the authenticated Unix peer, never a supplied bundleId.
        NSString *bundle = bundleForExecutable(executable);
        NSString *generation = identifier(message[@"processGeneration"]);
        NSDictionary *entry = generation ? _presence[generation] : nil;
        if (!bundle || !generation || !entry || [entry[@"pid"] intValue] != pid ||
            ![entry[@"bundleId"] isEqualToString:bundle] || !scopeContains(_scopePath, bundle))
            return failure(@"stale_generation");
        if ([action isEqualToString:@"agent_app_settings_get"]) return [self appSettingsForBundle:bundle];
        return [self updateAppSettingsForBundle:bundle
            request:[message[@"settings"] isKindOfClass:NSDictionary.class] ? message[@"settings"] : @{}];
    }
    if ([action isEqualToString:@"agent_result"]) {
        NSString *bundle = bundleForExecutable(executable);
        NSString *generation = identifier(message[@"processGeneration"]);
        NSString *callID = identifier(message[@"id"]);
        NSDictionary *entry = generation ? _presence[generation] : nil;
        if (!bundle || !generation || !callID || !entry || [entry[@"pid"] intValue] != pid ||
            ![entry[@"bundleId"] isEqualToString:bundle]) return failure(@"stale_generation");
        NSDictionary *result = [message[@"result"] isKindOfClass:NSDictionary.class] ? message[@"result"] : failure(@"invalid_result");
        [self completeForward:generation callID:callID result:result];
        return @{@"ok": @YES, @"hasPending": @([self hasPendingCallForGeneration:generation])};
    }
    if (![_managerExecutable isEqualToString:executable]) return failure(@"manager_required");
    if ([action isEqual:@"app_settings_get"]) return [self appSettingsForBundle:message[@"bundleId"]];
    if ([action isEqual:@"app_settings_set"]) return [self updateAppSettingsForBundle:message[@"bundleId"]
        request:[message[@"settings"] isKindOfClass:NSDictionary.class] ? message[@"settings"] : @{}];
    if ([action isEqualToString:@"registrations"]) {
        NSMutableDictionary *online = [NSMutableDictionary new];
        [self expirePresence];
        for (NSDictionary *entry in _presence.allValues) {
            NSString *bundle=entry[@"bundleId"];
            if(bundle)online[bundle]=entry;
        }
        return @{@"ok": @YES, @"agents": online, @"modeEnabled": @(IDHSessionModeEnabled()),
                 @"remoteListen": @(self.remoteListen),
                 @"apiStatus": self.apiStatus};
    }
    if ([action isEqualToString:@"set_remote_listen"]) {
        NSNumber *enabled = integerValue(message[@"enabled"], 1);
        if (!enabled) return failure(@"invalid_mode");
        if (!self.remoteListenChange) return failure(@"not_ready");
        NSDictionary *result = self.remoteListenChange(enabled.boolValue);
        self.remoteListen = [result[@"remoteListen"] boolValue];
        self.apiStatus = result[@"apiStatus"];
        // OFF disconnects network clients even if persisting the user's intent fails.
        // ON is committed only after bind succeeds; a storage error fails closed.
        BOOL stored = enabled.boolValue && [result[@"ok"] boolValue]
            ? [[NSData data] writeToFile:IDHSessionRemotePath options:NSDataWritingAtomic error:NULL]
            : (unlink(IDHSessionRemotePath.fileSystemRepresentation) == 0 || errno == ENOENT);
        if (!stored) {
            NSDictionary *closed = self.remoteListenChange(NO);
            self.remoteListen = [closed[@"remoteListen"] boolValue]; self.apiStatus = closed[@"apiStatus"];
            return @{@"ok": @NO, @"error": @"storage_error", @"remoteListen": @(self.remoteListen),
                     @"apiStatus": self.apiStatus};
        }
        return result;
    }
    if ([action isEqualToString:@"session_settings"]) {
        NSDictionary *settings = message[@"settings"];
        if (![settings isKindOfClass:NSDictionary.class]) return failure(@"invalid_settings");
        return [self updateSettings:settings];
    }
    if ([action isEqualToString:@"set_mode"]) {
        NSNumber *enabled = integerValue(message[@"enabled"], 1);
        if (!enabled) return failure(@"invalid_mode");
        if (enabled.boolValue) {
            if (unlink(IDHSessionModeDisabledPath.fileSystemRepresentation) && errno != ENOENT)
                return failure(@"storage_error");
        } else {
            if (![[NSData data] writeToFile:IDHSessionModeDisabledPath options:NSDataWritingAtomic error:NULL])
                return failure(@"storage_error");
            [_agents removeAllObjects];
        }
        return @{@"ok": @YES};
    }
    if ([action isEqualToString:@"read"])
        return [self read:message[@"tool"] arguments:message[@"arguments"]];
    NSString *bundle = stringValue(message[@"bundleId"], 255);
    if (!bundle) return failure(@"invalid_bundle");
    if ([action isEqualToString:@"status"]) return [self statusForBundle:bundle];
    return failure(@"unknown_action");
}

- (NSDictionary *)prepareAppControlLocked:(NSDictionary *)arguments
                                   bundle:(NSString **)bundleOut
                             expectedPids:(NSArray **)expectedPidsOut
                                     live:(NSArray **)liveOut {
    NSString *bundle = stringValue(arguments[@"bundleId"], 255);
    if (!bundle) return failure(@"invalid_arguments");
    [self expirePresence];
    NSArray *live = [self liveProcessesForBundle:bundle];
    id requested = arguments[@"processGenerations"];
    NSArray *expectedPids = nil;
    if (requested) {
        if (![requested isKindOfClass:NSArray.class] || [requested count] > 32) return failure(@"invalid_process_set");
        NSMutableSet *set = [NSMutableSet new];
        for (id item in requested) {
            NSString *g = identifier(item);
            if (!g || [set containsObject:g]) return failure(@"invalid_process_set");
            [set addObject:g];
        }
        NSMutableSet *actual = [NSMutableSet new];
        NSMutableArray *pids = [NSMutableArray new];
        for (NSDictionary *entry in live) {
            [actual addObject:entry[@"processGeneration"]];
            [pids addObject:entry[@"pid"]];
        }
        if (![actual isEqualToSet:set]) return failure(@"stale_generation");
        // An empty Agent registry (e.g. suspended past heartbeat TTL) is
        // not an empty OS process set. Keep the generation-set check, but
        // let confirmed App recovery enumerate its exact executable path.
        expectedPids = live.count ? pids : nil;
    }
    if (bundleOut) *bundleOut = bundle;
    if (expectedPidsOut) *expectedPidsOut = expectedPids;
    if (liveOut) *liveOut = live;
    return nil;
}

- (NSDictionary *)read:(NSString *)tool arguments:(NSDictionary *)arguments {
    if (![tool isKindOfClass:NSString.class] || ![arguments isKindOfClass:NSDictionary.class])
        return failure(@"invalid_arguments");
    if ([tool isEqualToString:@"list_installed_apps"]) {
        NSMutableDictionary *base = [idh_apps_list() mutableCopy];
        BOOL userOnly = [arguments[@"user_only"] isKindOfClass:NSNumber.class] && [arguments[@"user_only"] boolValue];
        NSString *bundleQuery = [arguments[@"bundle"] isKindOfClass:NSString.class] ? [arguments[@"bundle"] lowercaseString] : nil;
        if (userOnly || bundleQuery.length > 0) {
            NSMutableArray *filtered = [NSMutableArray array];
            for (NSDictionary *app in base[@"apps"]) {
                if (userOnly && ![app[@"kind"] isEqualToString:@"user"]) continue;
                if (bundleQuery.length > 0) {
                    NSString *bid = [app[@"bundleId"] isKindOfClass:NSString.class] ? [app[@"bundleId"] lowercaseString] : @"";
                    NSString *nm = [app[@"name"] isKindOfClass:NSString.class] ? [app[@"name"] lowercaseString] : @"";
                    if (![bid containsString:bundleQuery] && ![nm containsString:bundleQuery]) continue;
                }
                [filtered addObject:app];
            }
            base[@"apps"] = filtered;
        }
        NSArray *recorded = [self enrichedAppSummaries];
        if (recorded) base[@"recorded"] = recorded;
        return base;
    }
    if ([tool isEqualToString:@"list_sessions"]) {
        NSArray<NSDictionary *> *recorded = [self enrichedAppSummaries];
        if (!recorded) return failure(@"storage_error");
        NSMutableArray *items = [NSMutableArray arrayWithCapacity:recorded.count];
        for (NSDictionary *app in recorded) {
            NSMutableDictionary *entry = [@{
                @"sessionId": app[@"bundleId"],
                @"bundleId": app[@"bundleId"],
                @"status": [app[@"running"] boolValue] ? @"observing" : @"idle",
                @"count": app[@"count"] ?: @0,
                @"lastSeq": app[@"lastSeq"] ?: @0,
                @"createdAtMs": app[@"updatedAtMs"] ?: @0,
                @"byCategory": app[@"byCategory"] ?: @[@0,@0,@0,@0,@0,@0,@0,@0,@0],
            } mutableCopy];
            if (app[@"pid"]) entry[@"pid"] = app[@"pid"];
            if (app[@"processGeneration"]) entry[@"processGeneration"] = app[@"processGeneration"];
            [items addObject:entry];
        }
        return @{@"ok": @YES, @"sessions": items};
    }
    if ([tool isEqualToString:@"get_session_settings"]) return [self settingsSnapshot];
    if ([tool isEqualToString:@"set_session_settings"]) return [self updateSettings:arguments];
    if ([tool isEqualToString:@"get_process_identity"]) return [self processIdentity:arguments];
    if ([tool isEqual:@"generate_device_profile"]) return DHDeviceProfileGenerate();
    if ([tool isEqual:@"get_app_settings"])
        return [self appSettingsForBundle:arguments[@"bundleId"]];
    if ([tool isEqual:@"set_app_settings"])
        return [self updateAppSettingsForBundle:arguments[@"bundleId"] request:@{
            @"revision":arguments[@"revision"] ?: NSNull.null, @"settings":arguments[@"settings"] ?: NSNull.null,
            @"processGenerations":arguments[@"processGenerations"] ?: NSNull.null}];
    if ([tool isEqualToString:@"get_injection_scope"])
        return @{@"ok": @YES, @"scope": idh_scope_read() ?: @[]};
    if ([tool isEqualToString:@"set_injection_scope"]) {
        id addList = arguments[@"add"];
        id removeList = arguments[@"remove"];
        return idh_scope_apply([addList isKindOfClass:NSArray.class] ? addList : @[],
                               [removeList isKindOfClass:NSArray.class] ? removeList : @[]);
    }
    if ([tool isEqualToString:@"relaunch_app"] || [tool isEqualToString:@"stop_app"]) {
        NSString *bundle = nil;
        NSArray *expectedPids = nil;
        NSArray *live = nil;
        NSDictionary *prepError = [self prepareAppControlLocked:arguments bundle:&bundle expectedPids:&expectedPids live:&live];
        if (prepError) return prepError;
        NSMutableDictionary *result = [idh_app_control(bundle, [tool isEqual:@"relaunch_app"], expectedPids) mutableCopy];
        result[@"observedProcesses"] = live ?: @[];
        return result;
    }
    if ([tool isEqualToString:@"clear_app_events"]) {
        NSString *bundle = stringValue(arguments[@"bundleId"] ?: arguments[@"bundle_id"], 255);
        if (!bundle) return failure(@"invalid_arguments");
        NSDictionary *cleared = [_store clearEventsForBundle:bundle];
        return cleared ?: failure(@"storage_error");
    }
    if ([tool isEqualToString:@"read_app_events"]) {
        NSString *bundle = stringValue(arguments[@"bundle_id"] ?: arguments[@"bundleId"], 255);
        if (!bundle) return failure(@"invalid_arguments");
        NSNumber *limit = integerValue(arguments[@"limit"] ?: @150, 500);
        if (!limit.unsignedIntegerValue) return failure(@"invalid_pagination");
        NSNumber *after = nil, *before = nil;
        if (arguments[@"after"] != nil) {
            after = integerValue(arguments[@"after"], maxJSONInteger);
            if (!after) return failure(@"invalid_pagination");
        }
        if (arguments[@"before"] != nil) {
            before = integerValue(arguments[@"before"], maxJSONInteger);
            if (!before || !before.unsignedLongLongValue) return failure(@"invalid_pagination");
        }
        NSMutableArray<NSNumber *> *cats = nil;
        if ([arguments[@"categories"] isKindOfClass:NSArray.class]) {
            cats = [NSMutableArray array];
            for (id item in arguments[@"categories"]) {
                NSNumber *c = integerValue(item, 8);
                if (!c) return failure(@"invalid_arguments");
                [cats addObject:c];
            }
        }
        NSString *seqField = [arguments[@"seq_field"] isKindOfClass:NSString.class] ? arguments[@"seq_field"] : @"archive";
        NSDictionary *page = [_store queryEventsForBundle:bundle categories:cats
                                                    after:after before:before seqField:seqField limit:limit.unsignedIntegerValue];
        return page ?: failure(@"storage_error");
    }
    if ([tool isEqualToString:@"oop_memory_read"]) return IDHOopMemoryRead(arguments);
    if ([tool isEqualToString:@"oop_memory_read_batch"]) return IDHOopMemoryReadBatch(arguments);
    if ([tool isEqualToString:@"oop_scan_crypto"]) return IDHOopScanCrypto(arguments);
    if ([tool isEqualToString:@"oop_sample_threads"]) return IDHOopSampleThreads(arguments);
    if ([tool isEqualToString:@"oop_hw_watch"]) return IDHOopHwWatch(arguments);
    if ([tool isEqualToString:@"oop_list_images"]) return IDHOopListImages(arguments);
    if ([tool isEqualToString:@"oop_vm_regions"]) return IDHOopVmRegions(arguments);
    return failure(@"unknown_tool");
}
@end
