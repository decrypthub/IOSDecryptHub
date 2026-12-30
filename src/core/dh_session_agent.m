#include "dh_capture_bindings.h"
#if DH_DEVICE_SESSIONS
#import "dh_session_agent.h"
#import "dh_event.h"
#import "dh_health.h"
#import "log_store.h"
#import "dh_log_json.h"
#import "dh_capability_dispatch.h"
#import "dh_capability_validation.h"
#import "dh_capture_schema.h"
#import "dh_capture.h"
#import "dh_spoof.h"
#import "dh_app_settings_schema.h"
#import "dh_app_settings_runtime.h"
#import "../session/idh_session_ipc.h"
#import "../session/idh_capability_result.h"
#include <os/lock.h>
#include <stdatomic.h>
#include <time.h>

static dispatch_source_t syncTimer;
static dispatch_source_t syncWake;
static dispatch_source_t presenceWake;
static dispatch_queue_t capabilityQueue;
static dispatch_queue_t fastReadQueue;
static dispatch_queue_t waitQueue;
static atomic_bool capabilityInFlight;
static atomic_int fastReadInFlight;
static atomic_bool waitInFlight;
static atomic_uint_fast64_t activePollUntilNs;
static atomic_bool burstPolling;
static os_unfair_lock timerBurstLock = OS_UNFAIR_LOCK_INIT;

static uint64_t monotonicNowNs(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void setTimerBurstMode(BOOL burst) {
    if (!syncTimer) return;
    os_unfair_lock_lock(&timerBurstLock);
    bool cur = atomic_load_explicit(&burstPolling, memory_order_relaxed);
    if (cur == (bool)burst) {
        os_unfair_lock_unlock(&timerBurstLock);
        return;
    }
    atomic_store_explicit(&burstPolling, (bool)burst, memory_order_release);
    uint64_t interval = burst ? (40ULL * NSEC_PER_MSEC) : (NSEC_PER_SEC / 2);
    uint64_t leeway = burst ? (5ULL * NSEC_PER_MSEC) : (NSEC_PER_SEC / 10);
    dispatch_source_set_timer(syncTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)interval), interval, leeway);
    os_unfair_lock_unlock(&timerBurstLock);
}
static os_unfair_lock stateLock = OS_UNFAIR_LOCK_INIT;
static atomic_bool recording;
static NSMutableArray<NSDictionary *> *pending;
static uint64_t nextSequence;
static uint64_t dropped;
static NSUInteger queuePeak;
static NSString *appSettingsRevision;

static NSString *clippedText(id value, NSUInteger maxChars) {
    if (![value isKindOfClass:NSString.class] || ![value length]) return nil;
    NSString *s = value;
    return s.length > maxChars ? [[s substringToIndex:maxChars] stringByAppendingString:@"…"] : s;
}

static void setRecordingEnabled(BOOL enabled) {
    dh_capture_set_ready(enabled);
    os_unfair_lock_lock(&stateLock);
    if (enabled) {
        if (!pending) {
            pending = [NSMutableArray new];
            queuePeak = 0;
        }
        atomic_store(&recording, true);
    } else {
        atomic_store(&recording, false);
        pending = nil;
        queuePeak = 0;
    }
    os_unfair_lock_unlock(&stateLock);
}

void dh_session_agent_prepare(void) {
    // Prime the authoritative document before installing collectors, without a multi-second constructor wait.
    setRecordingEnabled(NO);
    // Only the authenticated root service decides mode/scope; an App sandbox cannot read its private mode file.
    NSDictionary *reply=IDHSessionRequestWithTimeout(@{@"action":@"agent_bootstrap",@"processGeneration":DHProcessGeneration(),@"agentBuild":@DH_VERSION_STR},20);
    NSDictionary *delivery=reply[@"appSettings"];
    NSDictionary *settings=DHAppSettingsValidate([delivery isKindOfClass:NSDictionary.class]?delivery[@"settings"]:nil);
    NSString *revision=[delivery isKindOfClass:NSDictionary.class]?delivery[@"revision"]:nil;
    if([reply[@"ok"] boolValue] && settings && ([revision isEqual:@"0"] || [[NSUUID alloc] initWithUUIDString:revision])) {
        NSDictionary *applied=DHAppSettingsApplyRuntime(settings);
        if([applied[@"ok"] boolValue]) {appSettingsRevision=[revision copy];setRecordingEnabled(YES);return;}
    }
    dh_diag_append(DH_DIAG_GENERAL,"WARN","startup settings not ready within bounded bootstrap; capture stays closed until asynchronous confirmation");
}

void dh_session_record(DHLogEntry *entry, BOOL update) {
    if (!atomic_load(&recording) || entry.restoredFromJournal) return;
    BOOL wake = NO;
    os_unfair_lock_lock(&stateLock);
    if (atomic_load(&recording) && pending) {
        uint64_t sequence = ++nextSequence;
        if (pending.count < IDH_SESSION_PENDING_CAPACITY) {
            NSDictionary *context = entry.eventContext;
            NSMutableDictionary *summary = [@{
                @"seq": @(sequence), @"timeMs": @(entry.timestampMs), @"sourceSeq": @(entry.seq),
                @"category": @(entry.category), @"update": @(update),
            } mutableCopy];
            for (NSString *key in @[@"kind", @"phase", @"callId", @"parentCallId", @"asyncTaskId"]) {
                id value = context[key];
                if ([value isKindOfClass:NSString.class] && [value length] && [value length] <= 96)
                    summary[key] = value;
            }
            NSDictionary *fields = dh_log_entry_summary(entry);
            NSString *algo = clippedText(fields[@"algorithm"], 120);
            NSString *op = clippedText(fields[@"operation"], 60);
            NSString *detail = clippedText(fields[@"detail"], 220);
            NSString *preview = clippedText(fields[@"preview"], 220);
            NSString *pubInfo = clippedText(entry.publicKeyInfo, 220);
            if (algo) summary[@"algorithm"] = algo;
            if (op) summary[@"operation"] = op;
            if (detail) summary[@"detail"] = detail;
            if (preview) summary[@"preview"] = preview;
            if (pubInfo) summary[@"publicKeyInfo"] = pubInfo;
            if (entry.input && (entry.input.length || entry.category <= DHCategoryAsymmetric))
                summary[@"inLen"] = @(entry.input.length);
            if (entry.output && (entry.output.length || entry.category <= DHCategoryAsymmetric))
                summary[@"outLen"] = @(entry.output.length);
            if (entry.key.length) {
                summary[@"keyLen"] = @(entry.key.length);
                summary[@"keyHex"] = DHHexFromData([entry.key subdataWithRange:NSMakeRange(0, MIN(entry.key.length, 64))]);
            }
            if (entry.iv.length) {
                summary[@"ivLen"] = @(entry.iv.length);
                summary[@"ivHex"] = DHHexFromData([entry.iv subdataWithRange:NSMakeRange(0, MIN(entry.iv.length, 32))]);
            }
            if (entry.input.length)
                summary[@"inputHex"] = DHHexFromData([entry.input subdataWithRange:NSMakeRange(0, MIN(entry.input.length, 4096))]);
            if (entry.output.length)
                summary[@"outputHex"] = DHHexFromData([entry.output subdataWithRange:NSMakeRange(0, MIN(entry.output.length, 4096))]);
            [pending addObject:summary];
            queuePeak = MAX(queuePeak, pending.count);
            wake = (pending.count == 1 || pending.count == IDH_SESSION_MAX_BATCH);
        } else {
            dropped++;
        }
    }
    os_unfair_lock_unlock(&stateLock);
    if (wake && syncWake) dispatch_source_merge_data(syncWake, 1);
}

static BOOL syncAgent(void) {
    int saved = dh_in_hook;
    dh_in_hook = 1;
    @try {
        if (!atomic_load(&recording)) return NO;
        DHLogStore *store = [DHLogStore shared];
        NSMutableArray *categories = [NSMutableArray array];
        for (NSInteger category = DHCategoryDigest; category <= DHCategoryOther; category++) {
            if (![store isPausedForCategory:category]) [categories addObject:@(category)];
        }
        os_unfair_lock_lock(&stateLock);
        NSUInteger length = MIN(pending.count, IDH_SESSION_MAX_BATCH);
        if (!length) {
            os_unfair_lock_unlock(&stateLock);
            return NO;
        }
        NSArray<NSDictionary *> *batch = [pending subarrayWithRange:NSMakeRange(0, length)];
        uint64_t latest = nextSequence;
        NSMutableDictionary *request = [@{
            @"action": @"agent_sync", @"processGeneration": DHProcessGeneration(),
            @"agentBuild": @DH_VERSION_STR, @"paused": @(store.paused), @"enabledCategories": categories,
            @"events": batch, @"dropped": @(dropped),
            @"sourceDropped": @(store.droppedEventCount), @"queuePeak": @(queuePeak),
        } mutableCopy];
        os_unfair_lock_unlock(&stateLock);

        while (length > 1) {
            NSData *probe = [NSJSONSerialization dataWithJSONObject:request options:0 error:NULL];
            if (probe.length && probe.length <= IDH_SESSION_MAX_EVENT_BYTES - 4096) break;
            length /= 2;
            request[@"events"] = [batch subarrayWithRange:NSMakeRange(0, length)];
        }

        NSDictionary *reply = IDHSessionRequest(request);
        if (![reply[@"ok"] boolValue]) {
            if ([reply[@"error"] isEqualToString:@"scope_or_mode_disabled"]) setRecordingEnabled(NO);
            return NO;
        }
        NSNumber *lastSeq = reply[@"lastSeq"];
        if (![lastSeq isKindOfClass:NSNumber.class]) return NO;
        uint64_t acknowledged = lastSeq.unsignedLongLongValue;
        if (acknowledged > latest) return NO;
        os_unfair_lock_lock(&stateLock);
        NSUInteger count = 0;
        for (NSDictionary *event in pending) {
            if ([event[@"seq"] unsignedLongLongValue] > acknowledged) break;
            count++;
        }
        if (count) [pending removeObjectsInRange:NSMakeRange(0, count)];
        BOOL more = count && pending.count > 0;
        os_unfair_lock_unlock(&stateLock);
        return more;
    } @finally {
        dh_in_hook = saved;
    }
}

static void drain(void) {
    NSUInteger limit = IDH_SESSION_PENDING_CAPACITY / IDH_SESSION_MAX_BATCH;
    for (NSUInteger batch = 0; batch < limit; batch++) {
        @autoreleasepool {
            if (!syncAgent()) return;
        }
    }
    if (syncWake) dispatch_source_merge_data(syncWake, 1);
}

static void sendCallResult(NSDictionary *call, NSDictionary *result) {
    NSDictionary *ack = IDHSessionRequest(@{@"action": @"agent_result", @"processGeneration": DHProcessGeneration(),
                                            @"id": call[@"id"] ?: @"", @"result": result});
    // Briefly poll at 40ms for 2s after any completed call so sequential multi-chunk
    // pulls (read_file / read_memory) do not stall 500ms between chunks, then return to idle 500ms.
    atomic_store_explicit(&activePollUntilNs, monotonicNowNs() + 2ULL * NSEC_PER_SEC, memory_order_release);
    setTimerBurstMode(YES);
    if ([ack[@"hasPending"] isKindOfClass:NSNumber.class] && [ack[@"hasPending"] boolValue] && presenceWake) {
        dispatch_source_merge_data(presenceWake, 1);
    }
}

static BOOL isFastReadOperation(NSString *name) {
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

static NSDictionary *normalizeForwardedArguments(NSString *name, NSDictionary *rawArgs, NSString *generation) {
    NSDictionary *args = [rawArgs isKindOfClass:NSDictionary.class] ? rawArgs : @{};
    if (!name.length) return args;
    NSMutableDictionary *filled = nil;
    // Normalize common snake_case / camelCase aliases so direct /api/device callers
    // never trip on traceId vs trace_id or integer category IDs (0..8).
    if (([name isEqualToString:@"trace_live_read"] || [name isEqualToString:@"trace_live_cancel"]) &&
        args[@"trace_id"] == nil && [args[@"traceId"] isKindOfClass:NSString.class]) {
        filled = [args mutableCopy];
        filled[@"trace_id"] = args[@"traceId"];
        [filled removeObjectForKey:@"traceId"];
    }
    if (([name isEqualToString:@"query_events"] || [name isEqualToString:@"wait_events"]) &&
        [args[@"category"] isKindOfClass:NSNumber.class]) {
        NSInteger cid = [args[@"category"] integerValue];
        if (cid >= 0 && cid < dh_log_category_count()) {
            if (!filled) filled = [args mutableCopy];
            filled[@"category"] = @(dh_log_category_name(cid));
        }
    }
    // Schema-driven bidirectional synonym normalization (IDH-17) + process_generation auto-fill.
    for (NSDictionary *def in [DHCapabilityDispatcher operations]) {
        if (![def[@"name"] isEqualToString:name]) continue;
        NSDictionary *props = def[@"inputSchema"][@"properties"];
        if ([props isKindOfClass:NSDictionary.class]) {
            static NSArray<NSArray<NSString *> *> *kAliases;
            static dispatch_once_t once;
            dispatch_once(&once, ^{
                kAliases = @[
                    @[@"addr", @"address"], @[@"address", @"addr"],
                    @[@"image", @"module"], @[@"module", @"image"],
                    @[@"limit", @"max_results"], @[@"max_results", @"limit"],
                    @[@"size", @"length"], @[@"length", @"size"],
                    @[@"classMethod", @"class_method"], @[@"class_method", @"classMethod"],
                    @[@"traceId", @"trace_id"],
                ];
            });
            for (NSArray<NSString *> *pair in kAliases) {
                NSString *alias = pair[0], *canon = pair[1];
                NSDictionary *cur = filled ?: args;
                if (props[canon] != nil && props[alias] == nil &&
                    cur[canon] == nil && cur[alias] != nil) {
                    if (!filled) filled = [cur mutableCopy];
                    filled[canon] = cur[alias];
                    [filled removeObjectForKey:alias];
                }
            }
        }
        if (generation.length) {
            NSDictionary *current = filled ?: args;
            NSArray *req = def[@"inputSchema"][@"required"];
            BOOL isRequiredPG = ([req isKindOfClass:NSArray.class] && [req containsObject:@"process_generation"]);
            BOOL isAllowedPG = isRequiredPG ||
                               ([props isKindOfClass:NSDictionary.class] && props[@"process_generation"] != nil);
            if (isRequiredPG && current[@"process_generation"] == nil) {
                if (!filled) filled = [current mutableCopy];
                filled[@"process_generation"] = generation;
            } else if (!isAllowedPG && current[@"process_generation"] != nil &&
                       [current[@"process_generation"] isEqual:generation]) {
                if (!filled) filled = [current mutableCopy];
                [filled removeObjectForKey:@"process_generation"];
            }
        }
        break;
    }
    return filled ?: args;
}

static void performCall(NSDictionary *call) {
    // A separate execution queue must not inherit the heartbeat thread's TLS.
    // Keep all IPC/serialization quiet; explicit tools set their own scope on
    // their actual direct/heavy worker, and restore it in @finally.
    int saved = dh_in_hook;
    dh_in_hook = 1;
    @try {
        NSDictionary *result = IDHCapabilityExecuteSafely(call[@"name"], ^NSDictionary *{
            NSString *generation = call[@"processGeneration"];
            if (![generation isKindOfClass:NSString.class] || ![generation isEqualToString:DHProcessGeneration()])
                return IDHCapabilityError(@"stale_generation", nil);
            NSString *opName = call[@"name"] ?: @"";
            NSDictionary *effectiveArgs = normalizeForwardedArguments(opName, call[@"arguments"], generation);
            NSDictionary *value = [DHCapabilityDispatcher execute:opName arguments:effectiveArgs];
            if (!IDHCapabilityResultIsValid(value)) value = IDHCapabilityError(@"invalid_capability_result", nil);
            NSData *encoded = [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
            if (!encoded || encoded.length > IDH_SESSION_MAX_TOOL_RESULT_BYTES)
                value = IDHCapabilityError(@"too_large", @{@"limitBytes":@(IDH_SESSION_MAX_TOOL_RESULT_BYTES), @"actualBytes":@(encoded.length)});
            return value;
        });
        sendCallResult(call, result);
    } @finally {
        dh_in_hook = saved;
    }
}

static BOOL enqueueCall(NSDictionary *call) {
    NSString *opName = [call[@"name"] isKindOfClass:NSString.class] ? call[@"name"] : @"";
    BOOL waiting = [opName isEqual:@"wait_events"];
    BOOL fastRead = !waiting && isFastReadOperation(opName);
    if (fastRead) {
        int cur = atomic_load_explicit(&fastReadInFlight, memory_order_acquire);
        while (cur < 4) {
            if (atomic_compare_exchange_weak_explicit(&fastReadInFlight, &cur, cur + 1,
                                                      memory_order_acq_rel, memory_order_acquire)) {
                dispatch_async(fastReadQueue, ^{
                    @autoreleasepool {
                        @try { performCall(call); }
                        @finally { atomic_fetch_sub_explicit(&fastReadInFlight, 1, memory_order_release); }
                    }
                });
                return YES;
            }
        }
        sendCallResult(call, IDHCapabilityError(@"busy", @{
            @"maxInFlight": @4, @"queue_depth": @(cur), @"lane": @"fast_read", @"retry_after_ms": @250}));
        return NO;
    }
    dispatch_queue_t queue = waiting ? waitQueue : capabilityQueue;
    atomic_bool *slot = waiting ? &waitInFlight : &capabilityInFlight;
    bool expected = false;
    // Three isolated lanes: wait (1), fast_read (4), ordinary/heavy (1).
    // Slow objc_call / find_xrefs on ordinary never freezes query_events / get_stats on fast_read.
    if (!queue || !atomic_compare_exchange_strong(slot, &expected, true)) {
        int totalActive = (atomic_load(&capabilityInFlight) ? 1 : 0)
                        + (atomic_load(&waitInFlight) ? 1 : 0)
                        + atomic_load(&fastReadInFlight);
        sendCallResult(call, IDHCapabilityError(@"busy", @{
            @"maxInFlight": @1, @"queue_depth": @(totalActive),
            @"lane": waiting ? @"wait" : @"ordinary", @"retry_after_ms": @500}));
        return NO;
    }
    dispatch_async(queue, ^{
        @autoreleasepool {
            @try { performCall(call); }
            @finally { atomic_store(slot, false); }
        }
    });
    return YES;
}

static BOOL announcePresence(void) {
    int saved = dh_in_hook;
    dh_in_hook = 1;
    @try {
        NSMutableDictionary *presence = [@{@"action": @"agent_presence",
                                           @"processGeneration": DHProcessGeneration(),
                                           @"agentBuild": @DH_VERSION_STR} mutableCopy];
        unsigned httpPort = dh_health_transport_get().port;
        if (httpPort) presence[@"httpPort"] = @(httpPort);
        presence[@"appSettings"]=DHAppSettingsRuntimeSnapshot();
        presence[@"captureBindings"]=DHCaptureRuntimeBindings();
        static unsigned long reportedOverflow;
        unsigned long overflow=dh_capture_original_overflow();
        if(overflow>reportedOverflow){reportedOverflow=overflow;dh_diag_append(DH_DIAG_GENERAL,"WARN","original-entry receipt registry capacity reached; some methods have no receipt");}
        if (appSettingsRevision && dh_capture_ready()) presence[@"appSettingsRevision"]=appSettingsRevision;
        NSDictionary *reply=IDHSessionRequest(presence);
        NSDictionary *delivery=[reply[@"appSettings"] isKindOfClass:NSDictionary.class] ? reply[@"appSettings"] : nil;
        NSDictionary *settings=DHAppSettingsValidate(delivery[@"settings"]);
        NSString *revision=[delivery[@"revision"] isKindOfClass:NSString.class] ? delivery[@"revision"] : nil;
        if (settings && ([revision isEqual:@"0"] || [[NSUUID alloc] initWithUUIDString:revision])) {
            if (!appSettingsRevision || ![DHAppSettingsRuntimeSnapshot() isEqual:settings]) {
                NSDictionary *applied=DHAppSettingsApplyRuntime(settings);
                if ([applied[@"ok"] boolValue] && [applied[@"settings"] isEqual:settings]) appSettingsRevision=[revision copy];
            } else appSettingsRevision=[revision copy];
        }
        NSDictionary *call = [reply[@"call"] isKindOfClass:NSDictionary.class] ? reply[@"call"] : nil;
        for (int drained = 0; call && drained < 6; drained++) {
            enqueueCall(call);
            if (drained + 1 >= 6) break;
            NSDictionary *nextReply = IDHSessionRequest(presence);
            call = [nextReply[@"call"] isKindOfClass:NSDictionary.class] ? nextReply[@"call"] : nil;
        }
        BOOL ready=[reply[@"ok"] boolValue] && [reply[@"scopeEnabled"] boolValue] && settings && [appSettingsRevision isEqual:revision] && [DHAppSettingsRuntimeSnapshot() isEqual:settings];
        if(ready) dh_install_spoof_objc_hooks(); // Safe retry for frameworks loaded after bootstrap.
        return ready;
    } @finally {
        dh_in_hook = saved;
    }
}

static void tick(void) {
    // Cover the entire maintenance transaction, including the mode-file read
    // after announcePresence restores its own scope. Explicit target tools
    // still enter their separate dispatch_tool_scoped execution scope.
    int saved = dh_in_hook;
    dh_in_hook = 1;
    @try {
        if (atomic_load_explicit(&burstPolling, memory_order_acquire) &&
            monotonicNowNs() > atomic_load_explicit(&activePollUntilNs, memory_order_acquire)) {
            setTimerBurstMode(NO);
        }
        BOOL inScope = announcePresence();
        if (!inScope) {
            setRecordingEnabled(NO);
            return;
        }
        setRecordingEnabled(YES);
        if (syncWake) dispatch_source_merge_data(syncWake, 1);
    } @finally {
        dh_in_hook = saved;
    }
}

BOOL dh_session_agent_start(void) {
    dispatch_queue_t heartbeatQueue = dispatch_queue_create("com.iosdecrypthub.session.heartbeat", DISPATCH_QUEUE_SERIAL);
    dispatch_queue_t deliveryQueue = dispatch_queue_create("com.iosdecrypthub.session.delivery", DISPATCH_QUEUE_SERIAL);
    capabilityQueue = dispatch_queue_create("com.iosdecrypthub.session.capability", DISPATCH_QUEUE_SERIAL);
    fastReadQueue = dispatch_queue_create("com.iosdecrypthub.session.fastread", DISPATCH_QUEUE_CONCURRENT);
    waitQueue = dispatch_queue_create("com.iosdecrypthub.session.wait", DISPATCH_QUEUE_SERIAL);
    syncWake = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, deliveryQueue);
    dispatch_source_set_event_handler(syncWake, ^{ drain(); });
    dispatch_resume(syncWake);
    presenceWake = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, heartbeatQueue);
    dispatch_source_set_event_handler(presenceWake, ^{ (void)announcePresence(); });
    dispatch_resume(presenceWake);
    syncTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, heartbeatQueue);
    dispatch_source_set_timer(syncTimer, DISPATCH_TIME_NOW, NSEC_PER_SEC / 2, NSEC_PER_SEC / 10);
    dispatch_source_set_event_handler(syncTimer, ^{ tick(); });
    dispatch_resume(syncTimer);
    return YES; // heartbeat scheduled; capture remains fail-closed until root confirmation.
}
#endif
