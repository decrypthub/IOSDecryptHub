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

static dispatch_source_t syncTimer;
static dispatch_source_t syncWake;
static dispatch_queue_t capabilityQueue;
static dispatch_queue_t waitQueue;
static atomic_bool capabilityInFlight;
static atomic_bool waitInFlight;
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
                summary[@"inputHex"] = DHHexFromData([entry.input subdataWithRange:NSMakeRange(0, MIN(entry.input.length, 256))]);
            if (entry.output.length)
                summary[@"outputHex"] = DHHexFromData([entry.output subdataWithRange:NSMakeRange(0, MIN(entry.output.length, 256))]);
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
    IDHSessionRequest(@{@"action": @"agent_result", @"processGeneration": DHProcessGeneration(),
                        @"id": call[@"id"] ?: @"", @"result": result});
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
            NSDictionary *value = [DHCapabilityDispatcher execute:call[@"name"] ?: @"" arguments:call[@"arguments"] ?: @{}];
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
    BOOL waiting = [call[@"name"] isEqual:@"wait_events"];
    dispatch_queue_t queue = waiting ? waitQueue : capabilityQueue;
    atomic_bool *slot = waiting ? &waitInFlight : &capabilityInFlight;
    bool expected = false;
    // One long-poll slot and one ordinary serial slot, zero queued requests.
    // A legal 12s wait must not block get_stats or grow an unbounded backlog.
    // The original dispatcher still owns heavy-tool serialization and TLS.
    if (!queue || !atomic_compare_exchange_strong(slot, &expected, true)) {
        sendCallResult(call, IDHCapabilityError(@"busy", @{@"maxInFlight":@2, @"lane":waiting?@"wait":@"ordinary"}));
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
        if (call) enqueueCall(call);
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
    waitQueue = dispatch_queue_create("com.iosdecrypthub.session.wait", DISPATCH_QUEUE_SERIAL);
    syncWake = dispatch_source_create(DISPATCH_SOURCE_TYPE_DATA_ADD, 0, 0, deliveryQueue);
    dispatch_source_set_event_handler(syncWake, ^{ drain(); });
    dispatch_resume(syncWake);
    syncTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, heartbeatQueue);
    dispatch_source_set_timer(syncTimer, DISPATCH_TIME_NOW, NSEC_PER_SEC / 2, NSEC_PER_SEC / 10);
    dispatch_source_set_event_handler(syncTimer, ^{ tick(); });
    dispatch_resume(syncTimer);
    return YES; // heartbeat scheduled; capture remains fail-closed until root confirmation.
}
#endif
