// Included once by hook_network.m. Observe the original stream, never replace,
// pre-open, pre-read, seek, schedule, change a delegate, or reconstruct its bytes.
#include "dh_network_stream_state.h"
#import <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include "dh_thunk.h"

#define DH_NET_STREAM_PUBLIC_ENTRY_ADAPTERS 1
static int g_dh_net_cf_read_entry = -4, g_dh_net_cf_buffer_entry = -4;
static char g_dh_net_cf_read_reason[192] = "not installed";
static char g_dh_net_cf_buffer_reason[192] = "not installed";

#define DH_NET_STREAM_PREVIEW_MAX (16 * 1024)
#define DH_NET_DELEGATE_RESP_MAX  (64 * 1024)
#define DH_NET_STREAM_ATTEMPTS_MAX 4
#define DH_NET_OBSERVER_MAX 96

// Stable slots contain only real original IMPs. An inherited observer is reused;
// an overriding concrete method gets its own forwarding IMP, not a global orig.
typedef struct { Class cls; SEL sel; IMP original; IMP replacement; } DHNetObserverSlot;
static DHNetObserverSlot g_dh_net_observers[DH_NET_OBSERVER_MAX];
static size_t g_dh_net_observer_count;
static pthread_mutex_t g_dh_net_observer_lock = PTHREAD_MUTEX_INITIALIZER;
typedef id (^DHNetObserverFactory)(IMP original);
static BOOL dh_net_observe_selector(Class cls, SEL sel, const char *name, DHNetObserverFactory factory) {
    if (!cls) return NO;
    pthread_mutex_lock(&g_dh_net_observer_lock);
    Method method = class_getInstanceMethod(cls, sel);
    IMP original = method ? method_getImplementation(method) : NULL;
    for (size_t i = 0; i < g_dh_net_observer_count; i++) {
        if (g_dh_net_observers[i].replacement == original && g_dh_net_observers[i].sel == sel) {
            pthread_mutex_unlock(&g_dh_net_observer_lock); return YES;
        }
    }
    if (!original || g_dh_net_observer_count == DH_NET_OBSERVER_MAX) {
        pthread_mutex_unlock(&g_dh_net_observer_lock); return NO;
    }
    IMP replacement = imp_implementationWithBlock(factory(original));
    if (!replacement) { pthread_mutex_unlock(&g_dh_net_observer_lock); return NO; }
    const char *types = method_getTypeEncoding(method);
    if (!class_addMethod(cls, sel, replacement, types)) class_replaceMethod(cls, sel, replacement, types);
    BOOL installed = class_getMethodImplementation(cls, sel) == replacement;
    if (installed) {
        DHNetObserverSlot *slot = &g_dh_net_observers[g_dh_net_observer_count++];
        *slot = (DHNetObserverSlot){cls, sel, original, replacement};
        dh_capture_record_original(name, (void **)&slot->original);
    } else imp_removeBlock(replacement);
    pthread_mutex_unlock(&g_dh_net_observer_lock);
    return installed;
}

@class DHNetStreamBody;
@interface DHNetStreamAttempt : NSObject {
@public DHNetStreamState state;
}
@property (weak) DHNetStreamBody *owner;
@property (weak) NSInputStream *stream;
@property (strong) NSMutableData *prefix;
@property (copy) NSString *source;
@property (copy) NSString *concreteClass;
@property (copy) NSString *readErrorDomain;
@property NSInteger readErrorCode;
@property NSUInteger number;
@property BOOL active;
@property BOOL ambiguous;
@property BOOL objcReadInstalled;
@property BOOL objcCloseInstalled;
@property BOOL objcOpenInstalled;
@property BOOL openObserved;
@end
@implementation DHNetStreamAttempt
@end
@interface DHNetStreamBody : NSObject
@property (strong) NSMutableArray<DHNetStreamAttempt *> *attempts;
@property (weak) id task;
@property (weak) DHNetSnap *snap;
@property uint64_t epoch;
@property NSUInteger totalAttempts;
@property BOOL finished;
@property BOOL cancelRequested;
@property BOOL captureInterrupted;
@property BOOL observerLimit;
@property NSUInteger nilStreamRequests;
@property (copy) NSString *outcome;
@end
@implementation DHNetStreamBody
- (instancetype)init { if ((self = [super init])) { _attempts = [NSMutableArray new]; _epoch = dh_capture_operation_epoch(DH_OP_NETWORK_HTTP); _outcome = @"pending"; } return self; }
@end
@interface DHNetStreamReader : NSObject
@property (strong) NSHashTable<DHNetStreamAttempt *> *attempts;
@end
@implementation DHNetStreamReader
- (instancetype)init { if ((self = [super init])) _attempts = [NSHashTable weakObjectsHashTable]; return self; }
@end
static const void *kDHNetStreamReader = &kDHNetStreamReader;
static _Thread_local unsigned g_dh_stream_read_depth;
static _Thread_local unsigned g_dh_stream_close_depth;
static _Thread_local unsigned g_dh_stream_open_depth;
static void dh_net_stream_entry_refresh(id task);
static void dh_net_delegate_chunk_refresh(id task, DHNetSnap *snap, NSData *respData);
static void dh_net_enrich(id task, DHNetSnap *snap, NSData *respData, NSURLResponse *resp, NSError *err);
static void dh_net_track_body_stream(DHNetSnap *snap, NSInputStream *stream, NSString *source, BOOL retry);

static NSArray<DHNetStreamAttempt *> *dh_net_stream_readers(id stream) {
    DHNetStreamReader *reader = objc_getAssociatedObject(stream, kDHNetStreamReader);
    if (!reader) return nil;
    @synchronized (reader) { return reader.attempts.allObjects; }
}
static void dh_net_stream_observed_read(id stream, const void *bytes, int64_t result, NSUInteger requested) {
    for (DHNetStreamAttempt *attempt in dh_net_stream_readers(stream)) {
        DHNetStreamBody *body = attempt.owner;
        if (!body) continue;
        BOOL refresh = NO;
        @synchronized (body) {
            if (!attempt.active || body.finished) continue;
            if (!dh_capture_operation_enabled(DH_OP_NETWORK_HTTP) || body.epoch != dh_capture_operation_epoch(DH_OP_NETWORK_HTTP)) {
                body.captureInterrupted = YES; attempt.active = NO; continue;
            }
            uint64_t before = attempt->state.observed;
            if (result > 0 && !attempt.prefix) attempt.prefix = [NSMutableData dataWithLength:DH_NET_STREAM_PREVIEW_MAX];
            dh_net_stream_append(&attempt->state, attempt.prefix.mutableBytes, DH_NET_STREAM_PREVIEW_MAX, bytes, result, requested);
            if (result < 0 && [stream respondsToSelector:@selector(streamError)]) {
                NSError *error = [stream streamError]; attempt.readErrorDomain = error.domain; attempt.readErrorCode = error.code;
            }
            refresh = result <= 0 || before == 0 || (before < DH_NET_STREAM_PREVIEW_MAX && before / 4096 != attempt->state.observed / 4096);
        }
        if (refresh) dh_net_stream_entry_refresh(body.task);
    }
}
static void dh_net_stream_observed_close(id stream) {
    for (DHNetStreamAttempt *attempt in dh_net_stream_readers(stream)) {
        DHNetStreamBody *body = attempt.owner;
        if (!body) continue;
        @synchronized (body) { if (attempt.active) attempt->state.closed = 1; }
        dh_net_stream_entry_refresh(body.task);
    }
}
static void dh_net_stream_will_open(id stream) {
    // Reopening a terminal original stream is a new attempt even if the App
    // deliberately reuses its identity. A redundant open on a live stream is not.
    for (DHNetStreamAttempt *attempt in dh_net_stream_readers(stream)) {
        DHNetStreamBody *body = attempt.owner; DHNetSnap *snap = body.snap;
        if (!body || !snap) continue;
        BOOL retry = NO;
        @synchronized (body) { retry = attempt.active && !body.finished && (attempt->state.eof || attempt->state.closed || attempt->state.read_error); }
        if (retry) dh_net_track_body_stream(snap, stream, @"original-stream-reopen", YES);
    }
}
static void dh_net_stream_observed_open(id stream) {
    for (DHNetStreamAttempt *attempt in dh_net_stream_readers(stream)) {
        DHNetStreamBody *body = attempt.owner; if (!body) continue;
        @synchronized (body) { if (attempt.active) attempt.openObserved = YES; }
    }
}
static BOOL dh_net_install_stream_open(NSInputStream *stream) {
    return dh_net_observe_selector(object_getClass(stream), @selector(open), "-[NSInputStream open]", ^id(IMP original) {
        return [^(id target) {
            int incoming = errno; unsigned nested = g_dh_stream_open_depth++;
            if (!nested) @try { dh_net_stream_will_open(target); } @catch (__unused NSException *e) {}
            errno = incoming;
            @try { ((void (*)(id, SEL))original)(target, @selector(open)); }
            @finally { --g_dh_stream_open_depth; }
            int saved = errno;
            if (!nested) @try { dh_net_stream_observed_open(target); } @catch (__unused NSException *e) {}
            errno = saved;
        } copy];
    });
}
static BOOL dh_net_install_stream_read(NSInputStream *stream) {
    return dh_net_observe_selector(object_getClass(stream), @selector(read:maxLength:), "-[NSInputStream read:maxLength:]", ^id(IMP original) {
        return [^(id target, uint8_t *buffer, NSUInteger maximum) {
            int incoming = errno;
            BOOL tracked = objc_getAssociatedObject(target, kDHNetStreamReader) != nil;
            errno = incoming;
            if (!tracked) return ((NSInteger (*)(id, SEL, uint8_t *, NSUInteger))original)(target, @selector(read:maxLength:), buffer, maximum);
            NSInteger result; unsigned nested = g_dh_stream_read_depth++;
            @try { result = ((NSInteger (*)(id, SEL, uint8_t *, NSUInteger))original)(target, @selector(read:maxLength:), buffer, maximum); }
            @finally { --g_dh_stream_read_depth; }
            int saved = errno;
            if (!nested) @try { dh_net_stream_observed_read(target, buffer, result, maximum); } @catch (__unused NSException *e) {}
            errno = saved; return result;
        } copy];
    });
}
static BOOL dh_net_install_stream_close(NSInputStream *stream) {
    return dh_net_observe_selector(object_getClass(stream), @selector(close), "-[NSInputStream close]", ^id(IMP original) {
        return [^(id target) {
            unsigned nested = g_dh_stream_close_depth++;
            @try { ((void (*)(id, SEL))original)(target, @selector(close)); }
            @finally { --g_dh_stream_close_depth; }
            int saved = errno;
            if (!nested) @try { dh_net_stream_observed_close(target); } @catch (__unused NSException *e) {}
            errno = saved;
        } copy];
    });
}
static void dh_net_track_body_stream(DHNetSnap *snap, NSInputStream *stream, NSString *source, BOOL retry) {
    if (!snap || !stream) return;
    if (!snap.streamBody) snap.streamBody = [DHNetStreamBody new];
    DHNetStreamBody *body = snap.streamBody;
    body.snap = snap;
    @synchronized (body) {
        if (body.finished) return;
        for (DHNetStreamAttempt *old in body.attempts) if (old.stream == stream && old.active) {
            if (!retry) return;
            old.active = NO;
        }
        DHNetStreamReader *reader;
        @synchronized (stream) {
            reader = objc_getAssociatedObject(stream, kDHNetStreamReader);
            if (!reader) { reader = [DHNetStreamReader new]; objc_setAssociatedObject(stream, kDHNetStreamReader, reader, OBJC_ASSOCIATION_RETAIN_NONATOMIC); }
        }
        DHNetStreamAttempt *attempt = [DHNetStreamAttempt new];
        attempt.owner = body; attempt.stream = stream; attempt.active = YES;
        attempt.source = source; attempt.concreteClass = NSStringFromClass(object_getClass(stream));
        attempt.number = ++body.totalAttempts;
        attempt.objcReadInstalled = dh_net_install_stream_read(stream);
        attempt.objcCloseInstalled = dh_net_install_stream_close(stream);
        attempt.objcOpenInstalled = dh_net_install_stream_open(stream);
        @synchronized (reader) {
            NSArray *others = reader.attempts.allObjects;
            if (others.count >= 8) { body.observerLimit = YES; return; }
            for (DHNetStreamAttempt *other in others) if (other.active && other.owner != body) { other.ambiguous = YES; attempt.ambiguous = YES; }
            [reader.attempts addObject:attempt];
        }
        if (body.attempts.count == DH_NET_STREAM_ATTEMPTS_MAX) [body.attempts removeObjectAtIndex:0];
        [body.attempts addObject:attempt];
    }
}
// This snapshot is bounded to four attempts / 64 KiB total retained prefixes.
// input is ONLY the latest attempt, never concatenated replayed request bodies.
static NSDictionary *dh_net_stream_snapshot(DHNetStreamBody *body, NSData **prefix, NSString **note) {
    if (!body) return nil;
    @synchronized (body) {
        NSMutableArray *rows = [NSMutableArray new];
        for (DHNetStreamAttempt *attempt in body.attempts) {
            DHNetStreamState s = attempt->state;
            [rows addObject:@{@"attempt": @(attempt.number), @"source": attempt.source ?: @"", @"concreteClass": attempt.concreteClass ?: @"",
                @"observedBytes": @(s.observed), @"capturedBytes": @(attempt.ambiguous ? 0 : s.kept), @"truncated": @(s.truncated),
                @"eofObserved": @(s.eof), @"readError": @(s.read_error), @"closedObserved": @(s.closed),
                @"counterOverflow": @(s.counter_overflow), @"invalidReadResult": @(s.invalid_result),
                @"taskAssociationAmbiguous": @(attempt.ambiguous), @"objcReadInstalled": @(attempt.objcReadInstalled), @"objcCloseInstalled": @(attempt.objcCloseInstalled), @"objcOpenInstalled": @(attempt.objcOpenInstalled), @"openObserved": @(attempt.openObserved),
                @"errorDomain": attempt.readErrorDomain ?: @"", @"errorCode": @(attempt.readErrorCode)}];
        }
        DHNetStreamAttempt *last = body.attempts.lastObject;
        BOOL latestKnown = last && last.number == body.totalAttempts;
        if (prefix) *prefix = latestKnown && !last.ambiguous && last->state.kept ? [NSData dataWithBytes:last.prefix.bytes length:last->state.kept] : nil;
        NSString *state = body.captureInterrupted ? @"capture-interrupted" : (body.observerLimit && !latestKnown ? @"observer-limit-not-observed" : (!last ? @"awaiting-stream" : (last.ambiguous ? @"shared-stream-task-ambiguous" : (!last->state.observed && !last->state.eof ? @"not-observed" : @"observed-read-bytes"))));
        if (note) *note = [NSString stringWithFormat:@"[HTTPBodyStream state=%@ outcome=%@ attempt=%lu/%lu observed=%llu captured=%lu truncated=%@ eof=%@ readError=%@ cancelRequested=%@; original stream unchanged; read boundaries only]", state, body.outcome, (unsigned long)(latestKnown ? last.number : 0), (unsigned long)body.totalAttempts, (unsigned long long)(latestKnown ? last->state.observed : 0), (unsigned long)(latestKnown && !last.ambiguous ? last->state.kept : 0), latestKnown && last->state.truncated ? @"true" : @"false", latestKnown && last->state.eof ? @"true" : @"false", latestKnown && last->state.read_error ? @"true" : @"false", body.cancelRequested ? @"true" : @"false"];
        return @{@"source": @"HTTPBodyStream", @"state": state, @"outcome": body.outcome ?: @"pending", @"cancelRequested": @(body.cancelRequested),
            @"captureInterrupted": @(body.captureInterrupted), @"observerLimit": @(body.observerLimit), @"attemptsTotal": @(body.totalAttempts),
            @"nilStreamRequests": @(body.nilStreamRequests),
            @"attemptsDropped": @(body.totalAttempts > rows.count ? body.totalAttempts - rows.count : 0), @"selectedAttempt": @(latestKnown ? last.number : 0),
            @"prefixLimitPerAttempt": @(DH_NET_STREAM_PREVIEW_MAX), @"attempts": rows,
            @"cfReadEntryInline": @(g_dh_net_cf_read_entry >= 0), @"cfReadEntryAdapter": @(g_dh_net_cf_read_entry),
            @"cfReadEntryError": @(g_dh_net_cf_read_reason),
            @"cfGetBufferEntryInline": @(g_dh_net_cf_buffer_entry >= 0), @"cfGetBufferEntryAdapter": @(g_dh_net_cf_buffer_entry),
            @"cfGetBufferEntryError": @(g_dh_net_cf_buffer_reason),
            @"coverage": @"NSInputStream.read:maxLength:; public CFReadStreamRead/GetBuffer entry when entryInline=true, otherwise imported slots only; unobserved readers are not empty bodies"};
    }
}
static void dh_net_stream_finish(DHNetStreamBody *body, NSError *error) {
    if (!body) return;
    @synchronized (body) {
        body.finished = YES;
        body.outcome = !error ? @"complete" : ([error.domain isEqual:NSURLErrorDomain] && error.code == NSURLErrorCancelled ? @"cancelled" : @"error");
    }
}
static CFIndex (*orig_dh_CFReadStreamRead)(CFReadStreamRef, UInt8 *, CFIndex);
static const UInt8 *(*orig_dh_CFReadStreamGetBuffer)(CFReadStreamRef, CFIndex, CFIndex *);
// Only the typed registry may publish these trampolines. Import-slot rebinding
// and dlsym redirection must never overwrite them with the patched public entry.
static CFIndex (*orig_dh_CFReadStreamReadEntry)(CFReadStreamRef, UInt8 *, CFIndex);
static const UInt8 *(*orig_dh_CFReadStreamGetBufferEntry)(CFReadStreamRef, CFIndex, CFIndex *);
static Boolean (*orig_dh_CFReadStreamOpen)(CFReadStreamRef);
static void (*orig_dh_CFReadStreamClose)(CFReadStreamRef);
static Boolean hooked_dh_CFReadStreamOpen(CFReadStreamRef stream) {
    if (!orig_dh_CFReadStreamOpen) { errno = ENOSYS; return false; }
    int incoming = errno; unsigned nested = g_dh_stream_open_depth++;
    if (!nested) @try { dh_net_stream_will_open((__bridge id)stream); } @catch (__unused NSException *e) {}
    errno = incoming; Boolean result;
    @try { result = orig_dh_CFReadStreamOpen(stream); } @finally { --g_dh_stream_open_depth; }
    int saved = errno;
    if (!nested && result) @try { dh_net_stream_observed_open((__bridge id)stream); } @catch (__unused NSException *e) {}
    errno = saved; return result;
}
static void hooked_dh_CFReadStreamClose(CFReadStreamRef stream) {
    if (!orig_dh_CFReadStreamClose) { errno = ENOSYS; return; }
    unsigned nested = g_dh_stream_close_depth++;
    @try { orig_dh_CFReadStreamClose(stream); } @finally { --g_dh_stream_close_depth; }
    int saved = errno;
    if (!nested) @try { dh_net_stream_observed_close((__bridge id)stream); } @catch (__unused NSException *e) {}
    errno = saved;
}
static CFIndex dh_net_forward_CFReadStreamRead(CFReadStreamRef stream, UInt8 *buffer, CFIndex maximum,
    CFIndex (*original)(CFReadStreamRef, UInt8 *, CFIndex)) {
    if (!original) { errno = ENOSYS; return -1; }
    int incoming = errno;
    BOOL tracked = objc_getAssociatedObject((__bridge id)stream, kDHNetStreamReader) != nil;
    errno = incoming;
    if (!tracked) return original(stream, buffer, maximum);
    CFIndex result; unsigned nested = g_dh_stream_read_depth++;
    @try { result = original(stream, buffer, maximum); }
    @finally { --g_dh_stream_read_depth; }
    int saved = errno;
    if (!nested && maximum >= 0) @try { dh_net_stream_observed_read((__bridge id)stream, buffer, result, (NSUInteger)maximum); } @catch (__unused NSException *e) {}
    errno = saved; return result;
}
static CFIndex hooked_dh_CFReadStreamRead(CFReadStreamRef stream, UInt8 *buffer, CFIndex maximum) {
    return dh_net_forward_CFReadStreamRead(stream, buffer, maximum, orig_dh_CFReadStreamRead);
}
static CFIndex entry_dh_CFReadStreamRead(CFReadStreamRef stream, UInt8 *buffer, CFIndex maximum) {
    return dh_net_forward_CFReadStreamRead(stream, buffer, maximum,
        __atomic_load_n(&orig_dh_CFReadStreamReadEntry, __ATOMIC_ACQUIRE));
}
static const UInt8 *dh_net_forward_CFReadStreamGetBuffer(CFReadStreamRef stream, CFIndex maximum, CFIndex *count,
    const UInt8 *(*original)(CFReadStreamRef, CFIndex, CFIndex *)) {
    if (!original) { errno = ENOSYS; return NULL; }
    int incoming = errno;
    BOOL tracked = objc_getAssociatedObject((__bridge id)stream, kDHNetStreamReader) != nil;
    errno = incoming;
    if (!tracked) return original(stream, maximum, count);
    const UInt8 *result; unsigned nested = g_dh_stream_read_depth++;
    @try { result = original(stream, maximum, count); }
    @finally { --g_dh_stream_read_depth; }
    int saved = errno;
    // CF documents returned bytes as consumed. Only observe this ORIGINAL call's
    // buffer while valid; never issue GetBuffer ourselves or infer EOF from NULL.
    if (!nested && count && result && *count > 0) @try {
        NSUInteger requested = maximum > 0 ? (NSUInteger)maximum : (NSUInteger)*count;
        dh_net_stream_observed_read((__bridge id)stream, result, *count, requested);
    } @catch (__unused NSException *e) {}
    errno = saved; return result;
}
static const UInt8 *hooked_dh_CFReadStreamGetBuffer(CFReadStreamRef stream, CFIndex maximum, CFIndex *count) {
    return dh_net_forward_CFReadStreamGetBuffer(stream, maximum, count, orig_dh_CFReadStreamGetBuffer);
}
static const UInt8 *entry_dh_CFReadStreamGetBuffer(CFReadStreamRef stream, CFIndex maximum, CFIndex *count) {
    return dh_net_forward_CFReadStreamGetBuffer(stream, maximum, count,
        __atomic_load_n(&orig_dh_CFReadStreamGetBufferEntry, __ATOMIC_ACQUIRE));
}
static void install_body_stream_hooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // Resolve the actual public provider, not this Agent's dlsym redirect.
        // No private CF layout/callback, new backend, or PAC policy is introduced.
        int savedGuard = dh_in_hook; dh_in_hook = 1;
        void *readTarget = dlsym(RTLD_DEFAULT, "CFReadStreamRead");
        void *bufferTarget = dlsym(RTLD_DEFAULT, "CFReadStreamGetBuffer");
        dh_in_hook = savedGuard;
        g_dh_net_cf_read_entry = dh_thunk_install_adapter((uint64_t)(uintptr_t)readTarget,
            (void *)entry_dh_CFReadStreamRead, (void **)&orig_dh_CFReadStreamReadEntry,
            "HTTPBodyStream public CF read", "CFIndex(CFReadStreamRef,UInt8*,CFIndex)",
            g_dh_net_cf_read_reason, sizeof(g_dh_net_cf_read_reason));
        g_dh_net_cf_buffer_entry = dh_thunk_install_adapter((uint64_t)(uintptr_t)bufferTarget,
            (void *)entry_dh_CFReadStreamGetBuffer, (void **)&orig_dh_CFReadStreamGetBufferEntry,
            "HTTPBodyStream public CF buffer", "const UInt8*(CFReadStreamRef,CFIndex,CFIndex*)",
            g_dh_net_cf_buffer_reason, sizeof(g_dh_net_cf_buffer_reason));
        struct rebinding r[4]; size_t count = 0;
        // A successful public-entry adapter covers direct calls and imports.
        // Do not interpose its imports again or republish entry as its original.
        if (g_dh_net_cf_read_entry < 0) r[count++] = (struct rebinding){"CFReadStreamRead", hooked_dh_CFReadStreamRead, (void **)&orig_dh_CFReadStreamRead};
        if (g_dh_net_cf_buffer_entry < 0) r[count++] = (struct rebinding){"CFReadStreamGetBuffer", hooked_dh_CFReadStreamGetBuffer, (void **)&orig_dh_CFReadStreamGetBuffer};
        r[count++] = (struct rebinding){"CFReadStreamOpen", hooked_dh_CFReadStreamOpen, (void **)&orig_dh_CFReadStreamOpen};
        r[count++] = (struct rebinding){"CFReadStreamClose", hooked_dh_CFReadStreamClose, (void **)&orig_dh_CFReadStreamClose};
        DHRebindCaptureSymbols(r, count);
        struct rebinding active[4]; size_t activeCount = 0;
        for (size_t i = 0; i < count; i++) if (*r[i].replaced) active[activeCount++] = r[i];
        // Register the immutable trampoline for readiness/provider identity; the
        // redirect table will not substitute an unrelated provider's resolution.
        if (g_dh_net_cf_read_entry >= 0) {
            dh_capture_record_original("CFReadStreamRead", (void **)&orig_dh_CFReadStreamReadEntry);
            active[activeCount++] = (struct rebinding){"CFReadStreamRead", entry_dh_CFReadStreamRead, (void **)&orig_dh_CFReadStreamReadEntry};
        }
        if (g_dh_net_cf_buffer_entry >= 0) {
            dh_capture_record_original("CFReadStreamGetBuffer", (void **)&orig_dh_CFReadStreamGetBufferEntry);
            active[activeCount++] = (struct rebinding){"CFReadStreamGetBuffer", entry_dh_CFReadStreamGetBuffer, (void **)&orig_dh_CFReadStreamGetBufferEntry};
        }
        if (activeCount) dh_dlsym_register_rebindings(active, activeCount);
        if (g_dh_net_cf_read_entry < 0) dh_health_hook_fail(DH_DIAG_SYS, "CFReadStreamRead public entry; import-only fallback");
        if (g_dh_net_cf_buffer_entry < 0) dh_health_hook_fail(DH_DIAG_SYS, "CFReadStreamGetBuffer public entry; import-only fallback");
    });
}
static void dh_net_observe_task_lifecycle(id task) {
    if (!dh_net_observe_selector(object_getClass(task), @selector(cancel), "-[NSURLSessionTask cancel]", ^id(IMP original) {
        return [^(id target) {
            int incoming = errno;
            @try { DHNetSnap *snap = objc_getAssociatedObject(target, kDHNetSnap); if (snap.streamBody) @synchronized (snap.streamBody) { snap.streamBody.cancelRequested = YES; } } @catch (__unused NSException *e) {}
            errno = incoming;
            ((void (*)(id, SEL))original)(target, @selector(cancel));
            int saved = errno;
            @try { DHNetSnap *snap = objc_getAssociatedObject(target, kDHNetSnap); if (snap.streamBody) { @synchronized (snap.streamBody) { snap.streamBody.cancelRequested = YES; } dh_net_stream_entry_refresh(target); } } @catch (__unused NSException *e) {}
            errno = saved;
        } copy];
    })) dh_health_hook_fail(DH_DIAG_SYS, "-[NSURLSessionTask cancel] stream observer");
}
static _Thread_local unsigned g_dh_delegate_recv_depth;
static _Thread_local unsigned g_dh_delegate_complete_depth;
static void dh_net_observe_stream_delegate(id session) {
    id delegate = [session isKindOfClass:NSURLSession.class] ? [(NSURLSession *)session delegate] : nil;
    Class cls = object_getClass(delegate);
    if (!cls) return;
    SEL retry = @selector(URLSession:task:needNewBodyStream:);
    if ([delegate respondsToSelector:retry]) dh_net_observe_selector(cls, retry, "-[NSURLSessionTaskDelegate URLSession:task:needNewBodyStream:]", ^id(IMP original) {
        return [^(id target, NSURLSession *s, NSURLSessionTask *task, void (^completion)(NSInputStream *)) {
            if (!completion) { ((void (*)(id, SEL, id, id, id))original)(target, retry, s, task, completion); return; }
            void (^wrapped)(NSInputStream *) = ^(NSInputStream *stream) {
                int saved = errno;
                @try { DHNetSnap *snap = objc_getAssociatedObject(task, kDHNetSnap); if (snap && snap.captureEpoch == dh_capture_operation_epoch(DH_OP_NETWORK_HTTP) && dh_capture_operation_enabled(DH_OP_NETWORK_HTTP)) { if (!stream && snap.streamBody) @synchronized (snap.streamBody) { snap.streamBody.nilStreamRequests++; } dh_net_track_body_stream(snap, stream, @"delegate-needNewBodyStream", YES); } } @catch (__unused NSException *e) {}
                errno = saved; completion(stream);
            };
            ((void (*)(id, SEL, id, id, id))original)(target, retry, s, task, wrapped);
        } copy];
    });
    SEL complete = @selector(URLSession:task:didCompleteWithError:);
    BOOL hasComplete = [delegate respondsToSelector:complete] && class_getInstanceMethod(cls, complete) != NULL;
    SEL recvData = @selector(URLSession:dataTask:didReceiveData:);
    if ([delegate respondsToSelector:recvData]) dh_net_observe_selector(cls, recvData, "-[NSURLSessionDataDelegate URLSession:dataTask:didReceiveData:]", ^id(IMP original) {
        return [^(id target, NSURLSession *s, NSURLSessionDataTask *task, NSData *data) {
            int saved = errno;
            unsigned nested = g_dh_delegate_recv_depth++;
            if (!nested && data.length && dh_capture_operation_enabled(DH_OP_NETWORK_HTTP)) @try {
                DHNetSnap *snap = objc_getAssociatedObject(task, kDHNetSnap);
                if (snap && !snap.completionPaired && !snap.delegateEnriched &&
                    snap.captureEpoch == dh_capture_operation_epoch(DH_OP_NETWORK_HTTP)) {
                    NSData *snapshotForDirect = nil;
                    @synchronized (snap) {
                        if (!snap.respBuffer) snap.respBuffer = [NSMutableData data];
                        snap.respObservedBytes += data.length;
                        if (snap.respBuffer.length < DH_NET_DELEGATE_RESP_MAX) {
                            NSUInteger room = DH_NET_DELEGATE_RESP_MAX - snap.respBuffer.length;
                            NSUInteger take = MIN(data.length, room);
                            if (take) [snap.respBuffer appendBytes:data.bytes length:take];
                        }
                        if (!hasComplete) snapshotForDirect = [snap.respBuffer copy];
                    }
                    if (!hasComplete && snapshotForDirect) {
                        dh_net_delegate_chunk_refresh(task, snap, snapshotForDirect);
                    }
                }
            } @catch (__unused NSException *e) {}
            errno = saved;
            @try { ((void (*)(id, SEL, id, id, id))original)(target, recvData, s, task, data); }
            @finally { --g_dh_delegate_recv_depth; }
        } copy];
    });
    if (hasComplete) dh_net_observe_selector(cls, complete, "-[NSURLSessionTaskDelegate URLSession:task:didCompleteWithError:]", ^id(IMP original) {
        return [^(id target, NSURLSession *s, NSURLSessionTask *task, NSError *error) {
            int saved = errno;
            unsigned nested = g_dh_delegate_complete_depth++;
            if (!nested) @try {
                DHNetSnap *snap = objc_getAssociatedObject(task, kDHNetSnap);
                if (snap && !snap.completionPaired && !snap.delegateEnriched) {
                    NSData *respData = nil;
                    BOOL shouldEnrich = NO;
                    @synchronized (snap) {
                        if (!snap.delegateEnriched) {
                            snap.delegateEnriched = YES;
                            shouldEnrich = YES;
                            if (snap.respBuffer.length) {
                                respData = [snap.respBuffer copy];
                                if (snap.respObservedBytes > respData.length && !snap.respNote.length) {
                                    snap.respNote = [NSString stringWithFormat:@"[delegate response truncated: captured %lu / %llu bytes]",
                                                     (unsigned long)respData.length, (unsigned long long)snap.respObservedBytes];
                                }
                                snap.respBuffer = nil;
                            }
                        }
                    }
                    if (shouldEnrich && (snap.streamBody || respData.length || task.response || error)) {
                        dh_net_enrich(task, snap, respData, task.response, error);
                    }
                }
            } @catch (__unused NSException *e) {}
            errno = saved;
            @try { ((void (*)(id, SEL, id, id, id))original)(target, complete, s, task, error); }
            @finally { --g_dh_delegate_complete_depth; }
        } copy];
    });
}
