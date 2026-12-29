// dh_objc_ext.m — ObjC 运行时扩展：有界句柄池、ARM64 NSInvocation 编组(含浮点与 block)、
// 占位类防护、安全 GPBMessage 构建器、以及基于 Darwin malloc_zone_t 的活实例精确 isa 枚举。
#import "dh_objc_ext.h"
#import "capabilities/dh_capability_common.h"
#import "analysis.h"
#import "dh_event.h"
#import "log_store.h"
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <math.h>
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <os/lock.h>
#include <ptrauth.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

// ============================================================
// 1. 有界对象句柄池（绑定当前 processGeneration + TTL + LRU 上限）
// ============================================================

#define DH_OBJC_HANDLE_CAP 64
#define DH_OBJC_HANDLE_DEFAULT_TTL 300.0
#define DH_OBJC_HANDLE_MAX_TTL 600.0
#define DH_OBJC_CALL_MAX_ARGS 24

@interface DHObjcHandleEntry : NSObject
@property (nonatomic, copy) NSString *handleId;
@property (nonatomic, copy) NSString *generation;
@property (nonatomic, strong) id object;
@property (nonatomic, copy) NSString *className;
@property (nonatomic, assign) NSTimeInterval createdAt;
@property (nonatomic, assign) NSTimeInterval expiresAt;
@property (nonatomic, assign) NSTimeInterval lastUsedAt;
@property (nonatomic, assign) int64_t expiresAtWallMs;
@end
@implementation DHObjcHandleEntry
@end

static os_unfair_lock gHandleLock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSString *, DHObjcHandleEntry *> *gHandlePool = nil;
static NSMutableSet<NSString *> *gExpiredHandles = nil;
static uint64_t gHandleSeq = 0;

static void dh_handle_sweep_locked(NSTimeInterval now, NSString *gen) {
    if (!gHandlePool.count) return;
    NSMutableArray<NSString *> *expired = [NSMutableArray array];
    for (NSString *key in gHandlePool) {
        DHObjcHandleEntry *e = gHandlePool[key];
        if (now >= e.expiresAt || ![e.generation isEqualToString:gen]) {
            [expired addObject:key];
            if (now >= e.expiresAt && [e.generation isEqualToString:gen]) {
                if (!gExpiredHandles) gExpiredHandles = [NSMutableSet set];
                if (gExpiredHandles.count >= 128) [gExpiredHandles removeAllObjects];
                [gExpiredHandles addObject:key];
            }
        }
    }
    if (expired.count) [gHandlePool removeObjectsForKeys:expired];
}

NSDictionary *dh_objc_handle_retain(id obj, double ttlSeconds) {
    if (!obj) return nil;
    if (!isfinite(ttlSeconds) || ttlSeconds <= 0) ttlSeconds = DH_OBJC_HANDLE_DEFAULT_TTL;
    if (ttlSeconds > DH_OBJC_HANDLE_MAX_TTL) ttlSeconds = DH_OBJC_HANDLE_MAX_TTL;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    int64_t wallExpiresMs = (int64_t)(([[NSDate date] timeIntervalSince1970] + ttlSeconds) * 1000.0);
    NSString *gen = DHProcessGeneration() ?: @"proc";
    NSString *genTag = gen.length > 8 ? [gen substringToIndex:8] : gen;

    os_unfair_lock_lock(&gHandleLock);
    if (!gHandlePool) gHandlePool = [NSMutableDictionary dictionaryWithCapacity:DH_OBJC_HANDLE_CAP];
    dh_handle_sweep_locked(now, gen);
    if (gHandlePool.count >= DH_OBJC_HANDLE_CAP) {
        NSString *oldestKey = nil;
        NSTimeInterval oldestUse = INFINITY;
        for (NSString *k in gHandlePool) {
            DHObjcHandleEntry *e = gHandlePool[k];
            if (e.lastUsedAt < oldestUse) { oldestUse = e.lastUsedAt; oldestKey = k; }
        }
        if (oldestKey) [gHandlePool removeObjectForKey:oldestKey];
    }
    uint64_t seq = ++gHandleSeq;
    NSString *hid = [NSString stringWithFormat:@"h_%llu_%@", seq, genTag];
    DHObjcHandleEntry *entry = [DHObjcHandleEntry new];
    entry.handleId = hid;
    entry.generation = gen;
    entry.object = obj;
    entry.className = NSStringFromClass(object_getClass(obj)) ?: @"?";
    entry.createdAt = now;
    entry.expiresAt = now + ttlSeconds;
    entry.expiresAtWallMs = wallExpiresMs;
    entry.lastUsedAt = now;
    gHandlePool[hid] = entry;
    NSUInteger poolSize = gHandlePool.count;
    os_unfair_lock_unlock(&gHandleLock);

    return @{
        @"handle_id": hid,
        @"handle_expires_in_sec": @((NSInteger)llround(ttlSeconds)),
        @"handle_expires_at_ms": @(wallExpiresMs),
        @"handle_pool_size": @(poolSize),
        @"handle_pool_cap": @(DH_OBJC_HANDLE_CAP),
        @"class": entry.className,
        @"address": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)(__bridge void *)obj],
    };
}

static NSDictionary *dh_objc_handle_extend(NSString *handleId, double ttlSeconds, NSString **errorOut) {
    if (![handleId isKindOfClass:NSString.class] || !handleId.length) {
        if (errorOut) *errorOut = @"empty handle id";
        return nil;
    }
    if (!isfinite(ttlSeconds) || ttlSeconds <= 0) ttlSeconds = DH_OBJC_HANDLE_DEFAULT_TTL;
    if (ttlSeconds > DH_OBJC_HANDLE_MAX_TTL) ttlSeconds = DH_OBJC_HANDLE_MAX_TTL;
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    int64_t wallExpiresMs = (int64_t)(([[NSDate date] timeIntervalSince1970] + ttlSeconds) * 1000.0);
    NSString *gen = DHProcessGeneration() ?: @"proc";
    os_unfair_lock_lock(&gHandleLock);
    dh_handle_sweep_locked(now, gen);
    DHObjcHandleEntry *entry = gHandlePool[handleId];
    NSDictionary *res = nil;
    if (entry) {
        entry.expiresAt = now + ttlSeconds;
        entry.expiresAtWallMs = wallExpiresMs;
        entry.lastUsedAt = now;
        res = @{
            @"handle_id": entry.handleId,
            @"extended": @YES,
            @"handle_expires_in_sec": @((NSInteger)llround(ttlSeconds)),
            @"handle_expires_at_ms": @(wallExpiresMs),
            @"class": entry.className ?: @"?",
        };
    }
    os_unfair_lock_unlock(&gHandleLock);
    if (!res && errorOut) {
        dh_objc_handle_resolve(handleId, errorOut);
    }
    return res;
}

id dh_objc_handle_resolve(NSString *handleId, NSString **errorOut) {
    if (![handleId isKindOfClass:NSString.class] || !handleId.length) {
        if (errorOut) *errorOut = @"empty handle id";
        return nil;
    }
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    NSString *gen = DHProcessGeneration() ?: @"proc";
    NSString *genTag = gen.length > 8 ? [gen substringToIndex:8] : gen;
    os_unfair_lock_lock(&gHandleLock);
    dh_handle_sweep_locked(now, gen);
    DHObjcHandleEntry *entry = gHandlePool[handleId];
    BOOL wasExpired = NO;
    id obj = nil;
    if (entry) {
        entry.lastUsedAt = now;
        obj = entry.object;
    } else if (gExpiredHandles && [gExpiredHandles containsObject:handleId]) {
        wasExpired = YES;
    }
    os_unfair_lock_unlock(&gHandleLock);
    if (!obj && errorOut) {
        NSArray<NSString *> *parts = [handleId componentsSeparatedByString:@"_"];
        NSString *handleGenTag = parts.count >= 3 ? parts[2] : nil;
        if (handleGenTag.length && ![handleGenTag isEqualToString:genTag]) {
            *errorOut = [NSString stringWithFormat:@"handle '%@' belongs to an old process generation (current=%@); process was restarted — re-acquire the handle", handleId, genTag];
        } else if (wasExpired) {
            *errorOut = [NSString stringWithFormat:@"handle '%@' expired (TTL elapsed, process is still alive); re-retain the object or use extend_handle before expiry", handleId];
        } else {
            *errorOut = [NSString stringWithFormat:@"handle '%@' not found in handle pool (may have been released or evicted by LRU cap %d)", handleId, DH_OBJC_HANDLE_CAP];
        }
    }
    return obj;
}

BOOL dh_objc_handle_release(NSString *handleId) {
    if (![handleId isKindOfClass:NSString.class] || !handleId.length) return NO;
    os_unfair_lock_lock(&gHandleLock);
    BOOL existed = (gHandlePool[handleId] != nil);
    if (existed) [gHandlePool removeObjectForKey:handleId];
    os_unfair_lock_unlock(&gHandleLock);
    return existed;
}

// ============================================================
// 2. 占位类检测 + 安全 isa 校验 + 选择子家族判定
// ============================================================

static uint64_t dh_ext_strip_isa_ptr(uint64_t isa) {
    uint64_t stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asda);
    if (stripped != isa && stripped >= 0x100000000ULL && (stripped & 7ULL) == 0) return stripped;
    stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asia);
    if (stripped != isa && stripped >= 0x100000000ULL && (stripped & 7ULL) == 0) return stripped;
    uint64_t m36 = (isa & 0x0000000FFFFFFFFFULL) & ~7ULL;
    if (m36 >= 0x100000000ULL) return m36;
    uint64_t m48 = (isa & 0x0000FFFFFFFFFFFFULL) & ~7ULL;
    if (m48 >= 0x100000000ULL) return m48;
    return (isa & ~7ULL);
}

static BOOL dh_ext_read_u64(uint64_t addr, uint64_t *out) {
    if (addr < 0x100000000ULL || (addr & 7ULL) != 0) return NO;
    uint8_t buf[8] = {0};
    if (analysis_read_memory(addr, 8, buf, sizeof(buf)) != 8) return NO;
    memcpy(out, buf, sizeof(uint64_t));
    return YES;
}

static BOOL dh_ext_verify_class_ptr(uint64_t cand) {
    if (cand < 0x100000000ULL || (cand & 7ULL) != 0) return NO;
    static uint64_t gNSObjectAddr = 0;
    static uint64_t gNSObjectMetaAddr = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class rootCls = [NSObject class];
        Class rootMeta = object_getClass((id)rootCls);
        gNSObjectAddr = (uint64_t)(uintptr_t)ptrauth_strip((__bridge void *)rootCls, ptrauth_key_asda);
        gNSObjectMetaAddr = (uint64_t)(uintptr_t)ptrauth_strip((__bridge void *)rootMeta, ptrauth_key_asda);
    });
    if (!gNSObjectMetaAddr) return NO;
    if (cand == gNSObjectAddr || cand == gNSObjectMetaAddr) return YES;

    uint64_t rawMeta = 0;
    if (!dh_ext_read_u64(cand, &rawMeta) || !rawMeta) return NO;
    uint64_t meta = dh_ext_strip_isa_ptr(rawMeta);
    if (meta < 0x100000000ULL || (meta & 7ULL) != 0) return NO;

    uint64_t rawRootMeta = 0;
    if (!dh_ext_read_u64(meta, &rawRootMeta) || !rawRootMeta) return NO;
    uint64_t rootMeta = dh_ext_strip_isa_ptr(rawRootMeta);
    if (rootMeta == gNSObjectMetaAddr) return YES;

    // Support non-NSObject root classes (e.g. Swift._SwiftObject) without touching objc_copyClassList.
    if (rootMeta == meta && meta != cand) {
        Dl_info info = {0};
        if (!dladdr((void *)(uintptr_t)cand, &info) || !info.dli_fbase) return NO;
        uint64_t cur = cand;
        for (int depth = 0; depth < 64; depth++) {
            uint64_t sup = 0;
            if (!dh_ext_read_u64(cur + 8, &sup)) return NO;
            if (sup == 0) return YES;
            uint64_t next = dh_ext_strip_isa_ptr(sup);
            if (next == gNSObjectAddr) return YES;
            if (next == cur || next < 0x100000000ULL) return NO;
            cur = next;
        }
    }
    return NO;
}

static Class dh_ext_class_from_isa(uint64_t isa) {
    // O(1) safe class validation without objc_copyClassList() to avoid triggering
    // realizeAllClasses() -> swift_getSingletonMetadata SIGSEGV in Swift apps.
    if (!isa) return Nil;
    uint64_t masked48 = (isa & 0x0000FFFFFFFFFFFFULL) & ~0x7ULL;
    uint64_t masked39 = (isa & 0x0000007FFFFFFFFFULL) & ~0x7ULL;
    uint64_t masked36 = (isa & 0x0000000FFFFFFFFFULL) & ~0x7ULL;
    uint64_t masked33 = (isa & 0x00000001FFFFFFFFULL) & ~0x7ULL;
    uint64_t cands[7] = {
        (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asda),
        (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asia),
        isa,
        masked48, masked39, masked36, masked33,
    };
    for (int i = 0; i < 7; i++) {
        uint64_t cand = cands[i];
        if (!cand) continue;
        BOOL seen = NO;
        for (int j = 0; j < i; j++) { if (cands[j] == cand) { seen = YES; break; } }
        if (seen) continue;
        if (dh_ext_verify_class_ptr(cand)) return (__bridge Class)(void *)(uintptr_t)cand;
    }
    return Nil;
}

Class dh_objc_validate_live_object(uint64_t addr, uint64_t *isaOut) {
    if (isaOut) *isaOut = 0;
    if (addr < 0x100000000ULL || (addr & 7) != 0) return Nil;
    uint8_t isaBuf[8] = {0};
    if (analysis_read_memory(addr, 8, isaBuf, sizeof(isaBuf)) != 8) return Nil;
    uint64_t isa = 0;
    memcpy(&isa, isaBuf, sizeof(isa));
    if (isaOut) *isaOut = isa;
    if (!isa) return Nil;
    return dh_ext_class_from_isa(isa);
}

static BOOL dh_sel_in_family(NSString *selName, const char *family) {
    if (!selName.length || !family) return NO;
    const char *s = selName.UTF8String;
    if (!s) return NO;
    while (*s == '_') s++;
    size_t flen = strlen(family);
    if (strncmp(s, family, flen) != 0) return NO;
    char next = s[flen];
    return next == '\0' || !islower((unsigned char)next);
}

static BOOL dh_sel_is_init_family(NSString *selName) {
    return dh_sel_in_family(selName, "init");
}

static BOOL dh_sel_returns_owned(NSString *selName) {
    return dh_sel_in_family(selName, "alloc") ||
           dh_sel_in_family(selName, "new") ||
           dh_sel_in_family(selName, "copy") ||
           dh_sel_in_family(selName, "mutableCopy") ||
           dh_sel_in_family(selName, "init");
}

BOOL dh_objc_is_placeholder(id obj, NSString *selectorName) {
    if (!obj) return NO;
    if ([selectorName isEqualToString:@"alloc"] || [selectorName isEqualToString:@"allocWithZone:"]) return YES;
    Class cls = object_getClass(obj);
    const char *cname = cls ? class_getName(cls) : NULL;
    if (!cname) return NO;
    return strstr(cname, "Placeholder") != NULL || strstr(cname, "placeholder") != NULL;
}

static const char *dh_skip_type_qualifiers(const char *t) {
    if (!t) return "";
    while (*t == 'r' || *t == 'n' || *t == 'N' || *t == 'o' || *t == 'O' || *t == 'R' || *t == 'V') t++;
    return t;
}

// ============================================================
// 3. 异步回调 block 支持（有界环保留 + 可选回调事件记录）
// ============================================================

#define DH_BLOCK_RING_CAP 64
static os_unfair_lock gBlockRingLock = OS_UNFAIR_LOCK_INIT;
static NSMutableArray *gBlockRing = nil;

static void dh_retain_callback_block(id block) {
    if (!block) return;
    os_unfair_lock_lock(&gBlockRingLock);
    if (!gBlockRing) gBlockRing = [NSMutableArray arrayWithCapacity:DH_BLOCK_RING_CAP];
    if (gBlockRing.count >= DH_BLOCK_RING_CAP) [gBlockRing removeObjectAtIndex:0];
    [gBlockRing addObject:block];
    os_unfair_lock_unlock(&gBlockRingLock);
}

static NSString *dh_safe_callback_arg_desc(id obj) {
    if (!obj) return @"nil";
    if (dh_objc_is_placeholder(obj, nil)) {
        return [NSString stringWithFormat:@"<%@: 0x%llx>",
                NSStringFromClass(object_getClass(obj)) ?: @"Placeholder",
                (unsigned long long)(uintptr_t)(__bridge void *)obj];
    }
    @try {
        if ([obj isKindOfClass:[NSString class]]) {
            NSString *s = (NSString *)obj;
            return s.length > 512 ? [[s substringToIndex:512] stringByAppendingString:@"…"] : s;
        }
        if ([obj isKindOfClass:[NSData class]]) {
            NSData *d = (NSData *)obj;
            NSUInteger take = MIN(d.length, (NSUInteger)512);
            return [NSString stringWithFormat:@"NSData(%lu) %@%@", (unsigned long)d.length,
                    DHHexFromData([d subdataWithRange:NSMakeRange(0, take)]),
                    d.length > take ? @"…" : @""];
        }
        if ([obj isKindOfClass:[NSNumber class]]) return [(NSNumber *)obj stringValue];
        if ([obj isKindOfClass:[NSError class]]) {
            NSError *err = (NSError *)obj;
            return [NSString stringWithFormat:@"NSError(%@:%ld %@)", err.domain ?: @"?", (long)err.code, err.localizedDescription ?: @""];
        }
        return [NSString stringWithFormat:@"<%@: 0x%llx>",
                NSStringFromClass(object_getClass(obj)) ?: @"?",
                (unsigned long long)(uintptr_t)(__bridge void *)obj];
    } @catch (__unused NSException *ex) {
        return @"<callback-arg-exception>";
    }
}

static void dh_record_block_callback_raw(NSString *label, int arity, uintptr_t a0, uintptr_t a1, uintptr_t a2) {
    @autoreleasepool {
        uintptr_t rawVals[3] = {a0, a1, a2};
        int count = arity < 0 ? 0 : (arity > 3 ? 3 : arity);
        NSMutableArray<NSString *> *descs = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
        NSMutableArray<NSDictionary *> *items = [NSMutableArray arrayWithCapacity:(NSUInteger)count];
        for (int i = 0; i < count; i++) {
            uint64_t raw = (uint64_t)rawVals[i];
            Class cls = Nil;
            if (raw >= 0x100000000ULL && (raw & 7) == 0) {
                uint8_t isaBuf[8] = {0};
                if (analysis_read_memory(raw, 8, isaBuf, sizeof(isaBuf)) == 8) {
                    uint64_t isa = 0;
                    memcpy(&isa, isaBuf, sizeof(isa));
                    cls = dh_ext_class_from_isa(isa);
                }
            }
            if (cls) {
                id obj = (__bridge id)(void *)(uintptr_t)raw;
                NSString *d = dh_safe_callback_arg_desc(obj);
                [descs addObject:[NSString stringWithFormat:@"arg%d=%@", i, d]];
                [items addObject:@{
                    @"index": @(i),
                    @"kind": @"object",
                    @"class": NSStringFromClass(cls) ?: @"?",
                    @"address": [NSString stringWithFormat:@"0x%llx", raw],
                    @"description": d ?: @"",
                }];
            } else {
                NSString *d = [NSString stringWithFormat:@"0x%llx (%llu)", raw, raw];
                [descs addObject:[NSString stringWithFormat:@"arg%d=%@", i, d]];
                [items addObject:@{
                    @"index": @(i),
                    @"kind": raw == 0 ? @"null_or_zero" : @"scalar_or_pointer",
                    @"value": [NSString stringWithFormat:@"0x%llx", raw],
                    @"uint_value": @(raw),
                }];
            }
        }
        DHLogEntry *e = [DHLogEntry new];
        e.category = DHCategoryOther;
        e.algorithm = @"objc-callback";
        e.operation = label ?: @"objc_call.block";
        e.detail = descs.count ? [descs componentsJoinedByString:@"\n"] : @"(no callback args)";
        e.eventPayload = @{@"label": label ?: @"objc_call.block", @"argCount": @(count), @"arguments": items};
        e.timestamp = DHTimestampNow();
        [[DHLogStore shared] append:e];
    }
}

static id dh_make_objc_block(int arity, BOOL record, NSString *label) {
    // 回调参数使用 uintptr_t 而非 ARC id，避免回调传入 BOOL/NSUInteger/BOOL* 等标量/栈指针时
    // ARC 自动 objc_retain 引发 SIGSEGV；由 dh_record_block_callback_raw 先做安全 isa 校验再解读。
    NSString *lbl = [label copy] ?: @"objc_call.block";
    id blk = nil;
    if (arity <= 0) {
        void (^b)(void) = ^{
            if (record) dh_record_block_callback_raw(lbl, 0, 0, 0, 0);
        };
        blk = [b copy];
    } else if (arity == 1) {
        void (^b)(uintptr_t) = ^(uintptr_t a0) {
            if (record) dh_record_block_callback_raw(lbl, 1, a0, 0, 0);
        };
        blk = [b copy];
    } else if (arity == 2) {
        void (^b)(uintptr_t, uintptr_t) = ^(uintptr_t a0, uintptr_t a1) {
            if (record) dh_record_block_callback_raw(lbl, 2, a0, a1, 0);
        };
        blk = [b copy];
    } else {
        void (^b)(uintptr_t, uintptr_t, uintptr_t) = ^(uintptr_t a0, uintptr_t a1, uintptr_t a2) {
            if (record) dh_record_block_callback_raw(lbl, 3, a0, a1, a2);
        };
        blk = [b copy];
    }
    dh_retain_callback_block(blk);
    return blk;
}

// ============================================================
// 4. 通用 NSInvocation 参数封送（精确覆盖 ARM64 浮点/整数/对象/句柄/block）
// ============================================================

typedef union {
    int8_t   i8;
    uint8_t  u8;
    int16_t  i16;
    uint16_t u16;
    int32_t  i32;
    uint32_t u32;
    int64_t  i64;
    uint64_t u64;
    BOOL     b;
    float    f;
    double   d;
    void    *ptr;
    SEL      sel;
} DHArgStorage;

static BOOL dh_parse_strict_i64(NSString *s, int64_t *outVal) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    NSString *trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return NO;
    const char *cs = trimmed.UTF8String;
    if (!cs) return NO;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(cs, &end, 0);
    if (end == cs || *end != '\0' || errno == ERANGE) return NO;
    if (outVal) *outVal = (int64_t)v;
    return YES;
}

static BOOL dh_parse_strict_u64(NSString *s, uint64_t *outVal) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    NSString *trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0 || [trimmed hasPrefix:@"-"]) return NO;
    const char *cs = trimmed.UTF8String;
    if (!cs) return NO;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(cs, &end, 0);
    if (end == cs || *end != '\0' || errno == ERANGE) return NO;
    if (outVal) *outVal = (uint64_t)v;
    return YES;
}

static BOOL dh_parse_strict_double(NSString *s, double *outVal) {
    if (![s isKindOfClass:[NSString class]]) return NO;
    NSString *trimmed = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmed.length == 0) return NO;
    const char *cs = trimmed.UTF8String;
    if (!cs) return NO;
    char *end = NULL;
    errno = 0;
    double v = strtod(cs, &end);
    if (end == cs || *end != '\0' || errno == ERANGE || !isfinite(v)) return NO;
    if (outVal) *outVal = v;
    return YES;
}

static BOOL dh_parse_strict_bool(id val, BOOL *outVal) {
    if ([val isKindOfClass:[NSNumber class]]) {
        if (outVal) *outVal = [val boolValue];
        return YES;
    }
    if ([val isKindOfClass:[NSString class]]) {
        NSString *low = [[(NSString *)val stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
        if ([low isEqualToString:@"true"] || [low isEqualToString:@"yes"] || [low isEqualToString:@"1"]) {
            if (outVal) *outVal = YES;
            return YES;
        }
        if ([low isEqualToString:@"false"] || [low isEqualToString:@"no"] || [low isEqualToString:@"0"]) {
            if (outVal) *outVal = NO;
            return YES;
        }
    }
    return NO;
}

static NSData * _Nullable dh_parse_strict_hex_data(NSString *hex) {
    if (![hex isKindOfClass:[NSString class]]) return nil;
    NSString *trimmed = [hex stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed hasPrefix:@"0x"] || [trimmed hasPrefix:@"0X"]) {
        trimmed = [trimmed substringFromIndex:2];
    }
    NSMutableData *out = [NSMutableData data];
    const char *cs = trimmed.UTF8String;
    if (!cs) return nil;
    int hi = -1;
    for (const char *p = cs; *p; p++) {
        unsigned char ch = (unsigned char)*p;
        if (isspace(ch) || ch == ':' || ch == '-' || ch == '_') continue;
        int nibble = -1;
        if (ch >= '0' && ch <= '9') nibble = ch - '0';
        else if (ch >= 'a' && ch <= 'f') nibble = ch - 'a' + 10;
        else if (ch >= 'A' && ch <= 'F') nibble = ch - 'A' + 10;
        else return nil;
        if (hi < 0) hi = nibble;
        else {
            uint8_t b = (uint8_t)((hi << 4) | nibble);
            [out appendBytes:&b length:1];
            hi = -1;
        }
    }
    if (hi >= 0) return nil;
    return out;
}

static NSData * _Nullable dh_cstr_buffer_for_string(NSString *s) {
    NSData *utf8 = [s dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *buf = [NSMutableData dataWithCapacity:(utf8.length + 1)];
    if (utf8.length > 0) [buf appendData:utf8];
    uint8_t nul = 0;
    [buf appendBytes:&nul length:1];
    return buf;
}

static BOOL dh_set_invocation_arg(NSInvocation *inv, NSUInteger invIndex, const char *rawTypeEnc,
                                  id value, DHArgStorage *slot, int32_t *intOutSlot, BOOL *intOutUsed,
                                  NSMutableArray *keep, NSString *fallbackLabel, NSString **errOut) {
    const char *enc = dh_skip_type_qualifiers(rawTypeEnc);
    char tc = enc[0];
    memset(slot, 0, sizeof(*slot));

    if (tc == '{' || tc == '(' || tc == '[') {
        if (errOut) {
            *errOut = [NSString stringWithFormat:@"%@: aggregate/struct parameter type '%s' is not supported by objc_call",
                       fallbackLabel, enc];
        }
        return NO;
    }

    if ([value isKindOfClass:[NSNull class]] || !value) {
        if (tc == 'd' || tc == 'f') {
            [inv setArgument:slot atIndex:(NSInteger)invIndex];
        } else {
            void *nilPtr = NULL;
            slot->ptr = nilPtr;
            [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
        }
        return YES;
    }

    if ([value isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)value;
        if (dict[@"$intptr"]) {
            *intOutSlot = (int32_t)[dict[@"$intptr"] intValue];
            *intOutUsed = YES;
            slot->ptr = (void *)intOutSlot;
            [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
            return YES;
        }
        NSString *argType = [dict[@"type"] isKindOfClass:[NSString class]] ? [dict[@"type"] lowercaseString] : nil;
        if (argType.length > 0) {
            id val = dict[@"value"];
            if ([argType isEqualToString:@"null"] || [argType isEqualToString:@"nil"]) {
                slot->ptr = NULL;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"double"]) {
                double dv = 0.0;
                if ([val isKindOfClass:[NSNumber class]]) {
                    dv = [val doubleValue];
                    if (!isfinite(dv)) { if (errOut) *errOut = [NSString stringWithFormat:@"%@: non-finite double value", fallbackLabel]; return NO; }
                } else if (!dh_parse_strict_double(val, &dv)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid double value '%@'", fallbackLabel, val ?: @"(nil)"];
                    return NO;
                }
                if (tc == 'f') { slot->f = (float)dv; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; }
                else if (tc == '@') { NSNumber *boxed = @(dv); [keep addObject:boxed]; slot->ptr = (__bridge void *)boxed; [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex]; }
                else { slot->d = dv; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; }
                return YES;
            }
            if ([argType isEqualToString:@"float"]) {
                double dv = 0.0;
                if ([val isKindOfClass:[NSNumber class]]) {
                    dv = [val doubleValue];
                    if (!isfinite(dv)) { if (errOut) *errOut = [NSString stringWithFormat:@"%@: non-finite float value", fallbackLabel]; return NO; }
                } else if (!dh_parse_strict_double(val, &dv)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid float value '%@'", fallbackLabel, val ?: @"(nil)"];
                    return NO;
                }
                float fv = (float)dv;
                if (!isfinite(fv)) { if (errOut) *errOut = [NSString stringWithFormat:@"%@: float overflow", fallbackLabel]; return NO; }
                if (tc == 'd') { slot->d = (double)fv; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; }
                else if (tc == '@') { NSNumber *boxed = @(fv); [keep addObject:boxed]; slot->ptr = (__bridge void *)boxed; [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex]; }
                else { slot->f = fv; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; }
                return YES;
            }
            if ([argType isEqualToString:@"int"] || [argType isEqualToString:@"i32"] || [argType isEqualToString:@"i64"]) {
                int64_t n = 0;
                if ([val isKindOfClass:[NSNumber class]]) {
                    n = [val longLongValue];
                } else if (!dh_parse_strict_i64(val, &n)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid %@ value '%@'", fallbackLabel, argType, val ?: @"(nil)"];
                    return NO;
                }
                if (tc == 'c') { slot->i8 = (int8_t)n; [inv setArgument:&slot->i8 atIndex:(NSInteger)invIndex]; }
                else if (tc == 's') { slot->i16 = (int16_t)n; [inv setArgument:&slot->i16 atIndex:(NSInteger)invIndex]; }
                else if (tc == 'i') { slot->i32 = (int32_t)n; [inv setArgument:&slot->i32 atIndex:(NSInteger)invIndex]; }
                else if (tc == 'B') { slot->b = (n != 0); [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; }
                else if (tc == 'd') { slot->d = (double)n; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; }
                else if (tc == 'f') { slot->f = (float)n; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; }
                else if (tc == '@') { NSNumber *boxed = @(n); [keep addObject:boxed]; slot->ptr = (__bridge void *)boxed; [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex]; }
                else { slot->i64 = n; [inv setArgument:&slot->i64 atIndex:(NSInteger)invIndex]; }
                return YES;
            }
            if ([argType isEqualToString:@"uint"] || [argType isEqualToString:@"u32"] || [argType isEqualToString:@"u64"]) {
                uint64_t n = 0;
                if ([val isKindOfClass:[NSNumber class]]) {
                    if ([(NSNumber *)val compare:@0] == NSOrderedAscending) {
                        if (errOut) *errOut = [NSString stringWithFormat:@"%@: negative value not allowed for %@", fallbackLabel, argType];
                        return NO;
                    }
                    n = [val unsignedLongLongValue];
                } else if (!dh_parse_strict_u64(val, &n)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid %@ value '%@'", fallbackLabel, argType, val ?: @"(nil)"];
                    return NO;
                }
                if (tc == 'C') { slot->u8 = (uint8_t)n; [inv setArgument:&slot->u8 atIndex:(NSInteger)invIndex]; }
                else if (tc == 'S') { slot->u16 = (uint16_t)n; [inv setArgument:&slot->u16 atIndex:(NSInteger)invIndex]; }
                else if (tc == 'I') { slot->u32 = (uint32_t)n; [inv setArgument:&slot->u32 atIndex:(NSInteger)invIndex]; }
                else if (tc == 'd') { slot->d = (double)n; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; }
                else if (tc == 'f') { slot->f = (float)n; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; }
                else if (tc == '@') { NSNumber *boxed = @(n); [keep addObject:boxed]; slot->ptr = (__bridge void *)boxed; [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex]; }
                else { slot->u64 = n; [inv setArgument:&slot->u64 atIndex:(NSInteger)invIndex]; }
                return YES;
            }
            if ([argType isEqualToString:@"bool"]) {
                BOOL b = NO;
                if (!dh_parse_strict_bool(val, &b)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid bool value '%@'", fallbackLabel, val ?: @"(nil)"];
                    return NO;
                }
                if (tc == '@') { NSNumber *boxed = @(b); [keep addObject:boxed]; slot->ptr = (__bridge void *)boxed; [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex]; }
                else { slot->b = b; [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; }
                return YES;
            }
            if ([argType isEqualToString:@"pointer"] || [argType isEqualToString:@"ptr"]) {
                uint64_t p = 0;
                if ([val isKindOfClass:[NSNumber class]]) {
                    if ([(NSNumber *)val compare:@0] == NSOrderedAscending) {
                        if (errOut) *errOut = [NSString stringWithFormat:@"%@: negative value not allowed for %@", fallbackLabel, argType];
                        return NO;
                    }
                    p = [val unsignedLongLongValue];
                } else if (!dh_parse_strict_u64(val, &p)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: invalid pointer value '%@'", fallbackLabel, val ?: @"(nil)"];
                    return NO;
                }
                slot->ptr = (void *)(uintptr_t)p;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"sel"] || [argType isEqualToString:@"selector"]) {
                NSString *s = [val isKindOfClass:[NSString class]] ? val : @"";
                slot->sel = NSSelectorFromString(s);
                [inv setArgument:&slot->sel atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"class"]) {
                NSString *s = [val isKindOfClass:[NSString class]] ? val : @"";
                Class c = s.length ? objc_getClass(s.UTF8String) : Nil;
                if (!c) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"%@: ObjC class '%@' not found", fallbackLabel, s];
                    return NO;
                }
                slot->ptr = (__bridge void *)c;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"cstr"]) {
                if (tc == '@') {
                    if (errOut) {
                        *errOut = [NSString stringWithFormat:@"%@: cannot pass typed cstr to Objective-C object parameter '@'; use {type:'string', value:...} instead",
                                   fallbackLabel];
                    }
                    return NO;
                }
                NSString *s = [val isKindOfClass:[NSString class]] ? val : ([val description] ?: @"");
                NSData *buf = dh_cstr_buffer_for_string(s);
                [keep addObject:buf];
                slot->ptr = (void *)buf.bytes;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"handle"]) {
                NSString *hid = [val isKindOfClass:[NSString class]] ? val : nil;
                NSString *herr = nil;
                id resolved = dh_objc_handle_resolve(hid, &herr);
                if (!resolved) { if (errOut) *errOut = herr ?: @"invalid handle"; return NO; }
                [keep addObject:resolved];
                slot->ptr = (__bridge void *)resolved;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"object"]) {
                if ([val isKindOfClass:[NSString class]] && [(NSString *)val hasPrefix:@"h_"]) {
                    NSString *herr = nil;
                    id resolved = dh_objc_handle_resolve(val, &herr);
                    if (!resolved) { if (errOut) *errOut = herr ?: @"invalid handle"; return NO; }
                    [keep addObject:resolved];
                    slot->ptr = (__bridge void *)resolved;
                    [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                    return YES;
                }
                uint64_t p = [val isKindOfClass:[NSString class]] ? strtoull([val UTF8String], NULL, 0) : ([val isKindOfClass:[NSNumber class]] ? [val unsignedLongLongValue] : 0);
                uint8_t argIsaBuf[8] = {0}; uint64_t argIsa = 0;
                if (p < 0x100000000ULL || analysis_read_memory(p, 8, argIsaBuf, sizeof(argIsaBuf)) != 8) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"object 0x%llx is not readable", p];
                    return NO;
                }
                memcpy(&argIsa, argIsaBuf, sizeof(argIsa));
                if (!dh_ext_class_from_isa(argIsa)) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"object 0x%llx isa=0x%llx is not a valid live ObjC object", p, argIsa];
                    return NO;
                }
                slot->ptr = (void *)(uintptr_t)p;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"data"] || [argType isEqualToString:@"nsdata"] || [argType isEqualToString:@"nsdata_b64"]) {
                NSData *d = nil;
                if ([dict[@"hex"] isKindOfClass:[NSString class]]) {
                    d = dh_parse_strict_hex_data(dict[@"hex"]);
                } else if ([dict[@"base64"] isKindOfClass:[NSString class]]) {
                    d = [[NSData alloc] initWithBase64EncodedString:dict[@"base64"] options:NSDataBase64DecodingIgnoreUnknownCharacters];
                } else if ([val isKindOfClass:[NSString class]]) {
                    if ([argType isEqualToString:@"nsdata"] || [argType isEqualToString:@"nsdata_b64"]) {
                        d = [[NSData alloc] initWithBase64EncodedString:val options:NSDataBase64DecodingIgnoreUnknownCharacters];
                    } else {
                        d = [val dataUsingEncoding:NSUTF8StringEncoding];
                    }
                }
                if (!d) { if (errOut) *errOut = @"invalid data encoding (provide hex, base64, or value)"; return NO; }
                [keep addObject:d];
                if (tc == '^' || tc == '*') {
                    // 目标方法接收 raw pointer (如 +[NSData dataWithBytes:length:] 的 const void*)，安全传递字节缓冲指针而非 NSData* 对象头
                    slot->ptr = (void *)d.bytes;
                } else {
                    slot->ptr = (__bridge void *)d;
                }
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"string"] || [argType isEqualToString:@"nsstring"]) {
                NSString *s = [val isKindOfClass:[NSString class]] ? val : ([val description] ?: @"");
                if (tc == '*') {
                    NSData *buf = dh_cstr_buffer_for_string(s);
                    [keep addObject:buf];
                    slot->ptr = (void *)buf.bytes;
                    [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                    return YES;
                }
                if (tc == '^') {
                    if (errOut) {
                        *errOut = [NSString stringWithFormat:@"%@: refusing to pass %@ to raw pointer parameter '%s' (would pass NSString* header instead of bytes); use {type:'cstr'}, {type:'data', base64/hex:...}, {type:'pointer', value:'0x...'}, or {type:'null'}",
                                   fallbackLabel, argType, enc];
                    }
                    return NO;
                }
                [keep addObject:s];
                slot->ptr = (__bridge void *)s;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if ([argType isEqualToString:@"block"] || [argType isEqualToString:@"noop_block"]) {
                int arity = [dict[@"arity"] isKindOfClass:[NSNumber class]] ? [dict[@"arity"] intValue] : 2;
                if (arity < 0) arity = 0;
                if (arity > 3) arity = 3;
                BOOL record = [dict[@"record_callback"] boolValue];
                NSString *lbl = [dict[@"label"] isKindOfClass:[NSString class]] ? dict[@"label"] : fallbackLabel;
                id blk = dh_make_objc_block(arity, record, lbl);
                [keep addObject:blk];
                slot->ptr = (__bridge void *)blk;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            }
            if (errOut) *errOut = [NSString stringWithFormat:@"unsupported arg type '%@'", argType];
            return NO;
        }
    }

    if ([value isKindOfClass:[NSNumber class]]) {
        NSNumber *num = (NSNumber *)value;
        switch (tc) {
            case 'd': slot->d = [num doubleValue]; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; return YES;
            case 'f': slot->f = [num floatValue]; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; return YES;
            case 'B': slot->b = [num boolValue]; [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; return YES;
            case 'c': slot->i8 = [num charValue]; [inv setArgument:&slot->i8 atIndex:(NSInteger)invIndex]; return YES;
            case 'C': slot->u8 = [num unsignedCharValue]; [inv setArgument:&slot->u8 atIndex:(NSInteger)invIndex]; return YES;
            case 's': slot->i16 = [num shortValue]; [inv setArgument:&slot->i16 atIndex:(NSInteger)invIndex]; return YES;
            case 'S': slot->u16 = [num unsignedShortValue]; [inv setArgument:&slot->u16 atIndex:(NSInteger)invIndex]; return YES;
            case 'i': slot->i32 = [num intValue]; [inv setArgument:&slot->i32 atIndex:(NSInteger)invIndex]; return YES;
            case 'I': slot->u32 = [num unsignedIntValue]; [inv setArgument:&slot->u32 atIndex:(NSInteger)invIndex]; return YES;
            case 'l':
            case 'q': slot->i64 = [num longLongValue]; [inv setArgument:&slot->i64 atIndex:(NSInteger)invIndex]; return YES;
            case 'L':
            case 'Q': slot->u64 = [num unsignedLongLongValue]; [inv setArgument:&slot->u64 atIndex:(NSInteger)invIndex]; return YES;
            case '@':
                // 目标参数声明为 id / NSNumber* 时直接传 NSNumber 对象
                [keep addObject:num];
                slot->ptr = (__bridge void *)num;
                [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
                return YES;
            default: break;
        }
    }

    if (tc == '@' && ([value isKindOfClass:[NSArray class]] || [value isKindOfClass:[NSDictionary class]])) {
        [keep addObject:value];
        slot->ptr = (__bridge void *)value;
        [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
        return YES;
    }

    NSString *s = [value isKindOfClass:[NSString class]] ? value : [value description];
    if (tc == 'd') {
        double dv = 0.0;
        if (!dh_parse_strict_double(s, &dv)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"%@: cannot marshal plain string '%@' to double parameter '%s'", fallbackLabel, s ?: @"", enc];
            return NO;
        }
        slot->d = dv; [inv setArgument:&slot->d atIndex:(NSInteger)invIndex]; return YES;
    }
    if (tc == 'f') {
        double dv = 0.0;
        if (!dh_parse_strict_double(s, &dv) || !isfinite((float)dv)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"%@: cannot marshal plain string '%@' to float parameter '%s'", fallbackLabel, s ?: @"", enc];
            return NO;
        }
        slot->f = (float)dv; [inv setArgument:&slot->f atIndex:(NSInteger)invIndex]; return YES;
    }
    if (tc == ':') { slot->sel = NSSelectorFromString(s); [inv setArgument:&slot->sel atIndex:(NSInteger)invIndex]; return YES; }
    if (tc == '*') {
        // const char* 参数（如 +[NSString stringWithUTF8String:]）绝不能直接传 NSString* 指针，安全转为 NUL 结尾 UTF-8 C 字符串缓冲
        NSData *buf = dh_cstr_buffer_for_string(s ?: @"");
        [keep addObject:buf];
        slot->ptr = (void *)buf.bytes;
        [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
        return YES;
    }
    if (tc == '#') {
        Class c = s.length ? objc_getClass(s.UTF8String) : Nil;
        if (!c) {
            if (errOut) *errOut = [NSString stringWithFormat:@"%@: ObjC class '%@' not found for Class parameter", fallbackLabel, s ?: @""];
            return NO;
        }
        slot->ptr = (__bridge void *)c;
        [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
        return YES;
    }
    if (tc == '^') {
        if (errOut) {
            *errOut = [NSString stringWithFormat:@"%@: refusing to marshal plain string to raw pointer parameter '%s' (would pass NSString* header and crash/corrupt); use {type:'data', base64/hex:...}, {type:'cstr', value:...}, {type:'pointer', value:'0x...'}, {$intptr:0}, or {type:'null'}",
                       fallbackLabel, enc];
        }
        return NO;
    }
    if (tc == 'B' || tc == 'c' || tc == 'C' || tc == 's' || tc == 'S' ||
        tc == 'i' || tc == 'I' || tc == 'l' || tc == 'L' || tc == 'q' || tc == 'Q') {
        if (tc == 'B') {
            NSString *low = [[s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
            if ([low isEqualToString:@"true"] || [low isEqualToString:@"yes"] || [low isEqualToString:@"1"]) {
                slot->b = YES; [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; return YES;
            }
            if ([low isEqualToString:@"false"] || [low isEqualToString:@"no"] || [low isEqualToString:@"0"]) {
                slot->b = NO; [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; return YES;
            }
        }
        if (tc == 'C' || tc == 'S' || tc == 'I' || tc == 'L' || tc == 'Q') {
            uint64_t u = 0;
            if (!dh_parse_strict_u64(s, &u)) {
                if (errOut) *errOut = [NSString stringWithFormat:@"%@: cannot marshal plain string '%@' to unsigned scalar parameter '%s'; pass a JSON number or {type:'uint', value:...}", fallbackLabel, s ?: @"", enc];
                return NO;
            }
            if (tc == 'C') { slot->u8 = (uint8_t)u; [inv setArgument:&slot->u8 atIndex:(NSInteger)invIndex]; }
            else if (tc == 'S') { slot->u16 = (uint16_t)u; [inv setArgument:&slot->u16 atIndex:(NSInteger)invIndex]; }
            else if (tc == 'I') { slot->u32 = (uint32_t)u; [inv setArgument:&slot->u32 atIndex:(NSInteger)invIndex]; }
            else { slot->u64 = u; [inv setArgument:&slot->u64 atIndex:(NSInteger)invIndex]; }
            return YES;
        } else {
            int64_t v = 0;
            if (!dh_parse_strict_i64(s, &v)) {
                if (errOut) *errOut = [NSString stringWithFormat:@"%@: cannot marshal plain string '%@' to scalar parameter '%s'; pass a JSON number or {type:'int', value:...}", fallbackLabel, s ?: @"", enc];
                return NO;
            }
            if (tc == 'B') { slot->b = (v != 0); [inv setArgument:&slot->b atIndex:(NSInteger)invIndex]; }
            else if (tc == 'c') { slot->i8 = (int8_t)v; [inv setArgument:&slot->i8 atIndex:(NSInteger)invIndex]; }
            else if (tc == 's') { slot->i16 = (int16_t)v; [inv setArgument:&slot->i16 atIndex:(NSInteger)invIndex]; }
            else if (tc == 'i') { slot->i32 = (int32_t)v; [inv setArgument:&slot->i32 atIndex:(NSInteger)invIndex]; }
            else { slot->i64 = v; [inv setArgument:&slot->i64 atIndex:(NSInteger)invIndex]; }
            return YES;
        }
    }
    [keep addObject:s];
    slot->ptr = (__bridge void *)s;
    [inv setArgument:&slot->ptr atIndex:(NSInteger)invIndex];
    return YES;
}

// ============================================================
// 5. objc_call 完整实现
// ============================================================

NSDictionary *dh_objc_call_execute(NSDictionary *args) {
    // 允许通过 objc_call 续期一个已有句柄（可选，不强制提供 selector）
    if ([args[@"extend_handle"] isKindOfClass:NSString.class]) {
        double ttl = [args[@"retain_ttl_sec"] isKindOfClass:NSNumber.class] ? [args[@"retain_ttl_sec"] doubleValue] : DH_OBJC_HANDLE_DEFAULT_TTL;
        NSString *eerr = nil;
        NSDictionary *ext = dh_objc_handle_extend(args[@"extend_handle"], ttl, &eerr);
        if (!ext) return tool_err(eerr ?: @"handle not found or expired");
        if (![args[@"selector"] isKindOfClass:NSString.class] || ![args[@"selector"] length]) {
            return tool_ok(ext);
        }
    }

    // 允许通过 objc_call 直接释放一个或多个句柄（可选，不强制提供 selector）
    if (args[@"release_handle"] || args[@"release_handles"]) {
        NSMutableArray *released = [NSMutableArray array];
        if ([args[@"release_handle"] isKindOfClass:NSString.class]) {
            if (dh_objc_handle_release(args[@"release_handle"])) [released addObject:args[@"release_handle"]];
        }
        if ([args[@"release_handles"] isKindOfClass:NSArray.class]) {
            for (id h in args[@"release_handles"]) {
                if ([h isKindOfClass:NSString.class] && dh_objc_handle_release(h)) [released addObject:h];
            }
        }
        if (![args[@"selector"] isKindOfClass:NSString.class] || ![args[@"selector"] length]) {
            return tool_ok(@{@"released_handles": released, @"count": @(released.count)});
        }
    }

    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    NSString *selName   = [args[@"selector"] isKindOfClass:NSString.class] ? args[@"selector"] : nil;
    BOOL isClassMethod  = [args[@"class_method"] boolValue];
    NSArray *argList    = [args[@"args"] isKindOfClass:NSArray.class] ? args[@"args"] : @[];
    NSString *objStr    = [args[@"object"] isKindOfClass:NSString.class] ? args[@"object"] : nil;
    NSString *handleStr = [args[@"handle"] isKindOfClass:NSString.class] ? args[@"handle"] : nil;
    BOOL retainResult   = [args[@"retain"] boolValue];
    double retainTTL    = [args[@"retain_ttl_sec"] isKindOfClass:NSNumber.class] ? [args[@"retain_ttl_sec"] doubleValue] : DH_OBJC_HANDLE_DEFAULT_TTL;

    if (!selName.length) return tool_err(@"missing 'selector'");
    if (!className.length && !objStr.length && !handleStr.length) return tool_err(@"provide 'class', 'object', or 'handle'");
    if (argList.count > DH_OBJC_CALL_MAX_ARGS) return tool_err([NSString stringWithFormat:@"at most %d arguments supported (marshalling defines 0..%d)", DH_OBJC_CALL_MAX_ARGS, DH_OBJC_CALL_MAX_ARGS]);

    SEL sel = NSSelectorFromString(selName);
    id receiver = nil;
    Class targetCls = NULL;
    BOOL receiverFromHandle = NO;

    if (!handleStr.length && [objStr hasPrefix:@"h_"]) {
        handleStr = objStr;
        objStr = nil;
    }

    if (handleStr.length) {
        NSString *herr = nil;
        receiver = dh_objc_handle_resolve(handleStr, &herr);
        if (!receiver) return tool_err(herr ?: @"handle not found or expired");
        targetCls = object_getClass(receiver);
        receiverFromHandle = YES;
    } else if (objStr.length) {
        uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
        if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
        uint8_t isaBuf[8] = {0};
        if (analysis_read_memory(a, 8, isaBuf, sizeof(isaBuf)) != 8) {
            return tool_err([NSString stringWithFormat:@"object address 0x%llx is not readable (expired or freed pointer)", a]);
        }
        uint64_t isa = 0;
        memcpy(&isa, isaBuf, sizeof(isa));
        targetCls = dh_ext_class_from_isa(isa);
        if (!targetCls) {
            return tool_err([NSString stringWithFormat:
                @"object 0x%llx isa=0x%llx is not a valid live ObjC object (expired/freed pointer or tagged pointer)", a, isa]);
        }
        receiver = (__bridge id)(void *)(uintptr_t)a;
    } else {
        Class cls = objc_getClass(className.UTF8String);
        if (!cls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);
        targetCls = cls;
        receiver = (id)cls;
        if (!isClassMethod) return tool_err(@"instance call needs 'object' or 'handle'; set class_method:true for +method");
    }

    // GPBMessage 子类禁止直接 alloc/init/new，引导使用 +message 或 objc_build_gpb
    Class gpbBase = objc_getClass("GPBMessage");
    if (gpbBase && targetCls && [targetCls isSubclassOfClass:gpbBase]) {
        if ([selName isEqualToString:@"alloc"] ||
            [selName isEqualToString:@"allocWithZone:"] ||
            [selName isEqualToString:@"new"] ||
            [selName isEqualToString:@"init"]) {
            return tool_err([NSString stringWithFormat:
                @"refusing unsafe '%@' on GPBMessage subclass '%s' (protobuf message alloc/init without descriptor crashes host app); use +message (with retain:true) or objc_build_gpb",
                selName, class_getName(targetCls)]);
        }
    }

    Class lookupCls = isClassMethod ? object_getClass((id)receiver) : object_getClass(receiver);
    Method m = class_getInstanceMethod(lookupCls, sel);
    if (!m) return tool_err([NSString stringWithFormat:@"selector not found: %@", selName]);
    const char *typeEnc = method_getTypeEncoding(m);
    if (!typeEnc || !typeEnc[0]) return tool_err(@"missing method type encoding");

    NSMethodSignature *sig = nil;
    @try {
        sig = [NSMethodSignature signatureWithObjCTypes:typeEnc];
    } @catch (NSException *ex) {
        return tool_err([NSString stringWithFormat:@"unsupported ObjC method signature '%s': %@", typeEnc, ex.reason]);
    }
    if (!sig) return tool_err(@"failed to construct NSMethodSignature");
    if (sig.numberOfArguments < 2 + argList.count) {
        return tool_err([NSString stringWithFormat:@"too many arguments: selector '%@' expects %lu, got %lu",
                         selName, (unsigned long)(sig.numberOfArguments - 2), (unsigned long)argList.count]);
    }

    NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
    [inv setTarget:receiver];
    [inv setSelector:sel];

    NSMutableArray *keep = [NSMutableArray array];
    DHArgStorage argSlots[DH_OBJC_CALL_MAX_ARGS];
    int32_t intSlots[DH_OBJC_CALL_MAX_ARGS] = {0};
    BOOL intSlotUsed[DH_OBJC_CALL_MAX_ARGS] = {NO};
    NSString *cbLabel = [NSString stringWithFormat:@"%@.%@", className ?: @(class_getName(targetCls)), selName];

    for (NSUInteger i = 0; i < argList.count; i++) {
        const char *aenc = [sig getArgumentTypeAtIndex:(NSInteger)(i + 2)];
        NSString *aerr = nil;
        if (!dh_set_invocation_arg(inv, i + 2, aenc, argList[i], &argSlots[i],
                                   &intSlots[i], &intSlotUsed[i], keep, cbLabel, &aerr)) {
            return tool_err([NSString stringWithFormat:@"arg[%lu]: %@", (unsigned long)i, aerr ?: @"invalid argument"]);
        }
    }

    const char *retEnc = dh_skip_type_qualifiers([sig methodReturnType]);
    char rc = retEnc[0];

    NSMutableDictionary *out = [@{
        @"class": className ?: @(class_getName(targetCls)),
        @"selector": selName,
        @"class_method": isClassMethod ? @YES : @NO,
        @"arg_count": @(argList.count),
        @"return_type": @(retEnc),
    } mutableCopy];

    BOOL isObjectReturn = (rc == '@' || rc == '#');
    BOOL isInit = !isClassMethod && isObjectReturn && dh_sel_is_init_family(selName);
    BOOL returnsOwned = isObjectReturn && dh_sel_returns_owned(selName);
    // init 家族方法会消耗一次 self 引用计数；无论是句柄还是裸地址，局部 ARC 变量 receiver
    // 均持有一份强引用，调用前先 CFRetain 一次保证退出作用域时引用计数平衡。
    if (isInit && receiver) {
        CFRetain((__bridge CFTypeRef)receiver);
    }

    @try {
        [inv invoke];
    } @catch (NSException *ex) {
        return tool_err([NSString stringWithFormat:@"target raised %@: %@", ex.name, ex.reason]);
    }

    if (rc == 'v') {
        out[@"returned_nil"] = @YES;
        out[@"result"] = @"(void)";
    } else if (rc == 'd') {
        double rv = 0.0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'f') {
        float rv = 0.0f; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'B') {
        BOOL rv = NO; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'c') {
        int8_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'C') {
        uint8_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 's') {
        int16_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'S') {
        uint16_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'i') {
        int32_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'I') {
        uint32_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'l' || rc == 'q') {
        int64_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == 'L' || rc == 'Q') {
        uint64_t rv = 0; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @NO; out[@"result"] = @(rv);
    } else if (rc == '@' || rc == '#') {
        void *rawPtr = NULL;
        [inv getReturnValue:&rawPtr];
        id result = nil;
        if (rawPtr) {
            result = returnsOwned ? (__bridge_transfer id)rawPtr : (__bridge id)rawPtr;
        }
        out[@"returned_nil"] = result ? @NO : @YES;
        if (result) {
            BOOL isPlaceholder = dh_objc_is_placeholder(result, selName);
            NSString *retClass = NSStringFromClass(object_getClass(result)) ?: @"?";
            NSString *retAddr = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)(__bridge void *)result];
            out[@"return_class"] = retClass;
            out[@"return_address"] = retAddr;
            out[@"placeholder"] = @(isPlaceholder);

            if (retainResult) {
                NSDictionary *hinfo = dh_objc_handle_retain(result, retainTTL);
                if (hinfo) {
                    out[@"retained"] = @YES;
                    out[@"handle_id"] = hinfo[@"handle_id"];
                    out[@"handle_expires_in_sec"] = hinfo[@"handle_expires_in_sec"];
                    if (hinfo[@"handle_expires_at_ms"]) out[@"handle_expires_at_ms"] = hinfo[@"handle_expires_at_ms"];
                }
            } else {
                out[@"retained"] = @NO;
            }

            if (isPlaceholder) {
                // 绝不对未初始化占位类调用 -description / -length / -objCType（Foundation 必崩）
                out[@"result"] = [NSString stringWithFormat:@"<%@: %@>", retClass, retAddr];
                out[@"note"] = @"uninitialized placeholder object; pass retain:true and invoke an init... selector using handle_id";
            } else {
                NSString *desc = nil;
                @try {
                    if ([result isKindOfClass:[NSString class]]) {
                        desc = result;
                    } else if ([result isKindOfClass:[NSData class]]) {
                        NSData *d = (NSData *)result;
                        NSUInteger take = MIN(d.length, (NSUInteger)65536);
                        desc = [NSString stringWithFormat:@"NSData(%lu) %@", (unsigned long)d.length,
                                DHHexFromData([d subdataWithRange:NSMakeRange(0, MIN(take, (NSUInteger)2048))])];
                        out[@"data_length"] = @(d.length);
                        out[@"captured_length"] = @(take);
                        out[@"truncated"] = @(take < d.length);
                        out[@"data_hex"] = DHHexFromData([d subdataWithRange:NSMakeRange(0, take)]);
                        out[@"bytes_address"] = d.length ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)d.bytes] : @"0x0";
                    } else if ([result isKindOfClass:[NSNumber class]]) {
                        desc = [(NSNumber *)result stringValue];
                        out[@"number_value"] = result;
                    } else {
                        desc = [result description];
                    }
                } @catch (NSException *ex) {
                    desc = [NSString stringWithFormat:@"<%@: %@ (description threw %@)>", retClass, retAddr, ex.name];
                }
                NSUInteger fullLen = desc.length;
                BOOL resultTruncated = (fullLen > 16384);
                if (resultTruncated) desc = [[desc substringToIndex:16384] stringByAppendingString:@"…"];
                out[@"result"] = desc ?: @"";
                out[@"result_length"] = @(fullLen);
                out[@"result_truncated"] = @(resultTruncated);
            }
        }
    } else if (rc == '^' || rc == '*') {
        void *rv = NULL; [inv getReturnValue:&rv];
        out[@"returned_nil"] = @(rv == NULL);
        out[@"result"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)rv];
    } else {
        return tool_err([NSString stringWithFormat:@"unsupported return type '%s' (supported: object, void, scalar, float, double, pointer)", retEnc]);
    }

    NSMutableDictionary *outs = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < argList.count; i++) {
        if (intSlotUsed[i]) outs[[NSString stringWithFormat:@"arg%lu_int", (unsigned long)i]] = @(intSlots[i]);
    }
    if (outs.count) out[@"out_params"] = outs;
    return tool_ok(out);
}

// ============================================================
// 6. 安全 GPBMessage 构建器（create → set → serialize / retain）
// ============================================================

static id dh_build_gpb_recursive(NSString *className, NSDictionary *fields, int depth,
                                 NSMutableArray<NSString *> *appliedFields, NSString **errOut) {
    if (depth > 8) { if (errOut) *errOut = @"nested GPBMessage depth exceeds limit (8)"; return nil; }
    Class cls = objc_getClass(className.UTF8String);
    if (!cls) { if (errOut) *errOut = [NSString stringWithFormat:@"GPB class not found: %@", className]; return nil; }
    SEL msgSel = NSSelectorFromString(@"message");
    if (![cls respondsToSelector:msgSel]) {
        if (errOut) *errOut = [NSString stringWithFormat:@"class '%@' does not respond to +message (not a GPBMessage subclass)", className];
        return nil;
    }
    id msg = nil;
    @try {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        msg = [cls performSelector:msgSel];
#pragma clang diagnostic pop
    } @catch (NSException *ex) {
        if (errOut) *errOut = [NSString stringWithFormat:@"+[%@ message] raised %@: %@", className, ex.name, ex.reason];
        return nil;
    }
    if (!msg) { if (errOut) *errOut = [NSString stringWithFormat:@"+[%@ message] returned nil", className]; return nil; }

    NSMutableArray *keep = [NSMutableArray array];
    for (NSString *rawKey in fields) {
        if (![rawKey isKindOfClass:NSString.class] || !rawKey.length) continue;
        id rawVal = fields[rawKey];
        NSString *setterName = [rawKey hasSuffix:@":"] ? rawKey
            : [NSString stringWithFormat:@"set%@%@:",
               [[rawKey substringToIndex:1] uppercaseString],
               rawKey.length > 1 ? [rawKey substringFromIndex:1] : @""];
        SEL setterSel = NSSelectorFromString(setterName);
        Method m = class_getInstanceMethod(object_getClass(msg), setterSel);
        if (!m) {
            if (errOut) *errOut = [NSString stringWithFormat:@"field '%@': setter '%@' not found on %@", rawKey, setterName, className];
            return nil;
        }
        const char *enc = method_getTypeEncoding(m);
        NSMethodSignature *sig = enc ? [NSMethodSignature signatureWithObjCTypes:enc] : nil;
        if (!sig || sig.numberOfArguments < 3) {
            if (errOut) *errOut = [NSString stringWithFormat:@"field '%@': invalid setter signature on %@", rawKey, className];
            return nil;
        }

        id preparedVal = rawVal;
        if ([rawVal isKindOfClass:[NSDictionary class]] && [rawVal[@"class"] isKindOfClass:[NSString class]] && !rawVal[@"type"]) {
            NSDictionary *subFields = [rawVal[@"fields"] isKindOfClass:[NSDictionary class]] ? rawVal[@"fields"] : @{};
            NSMutableArray *subApplied = [NSMutableArray array];
            NSString *subErr = nil;
            id nested = dh_build_gpb_recursive(rawVal[@"class"], subFields, depth + 1, subApplied, &subErr);
            if (!nested) {
                if (errOut) *errOut = [NSString stringWithFormat:@"field '%@': %@", rawKey, subErr ?: @"nested build failed"];
                return nil;
            }
            [keep addObject:nested];
            preparedVal = nested;
        }

        NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
        [inv setTarget:msg];
        [inv setSelector:setterSel];
        DHArgStorage slot;
        int32_t intOut = 0; BOOL intUsed = NO;
        NSString *aerr = nil;
        const char *argEnc = [sig getArgumentTypeAtIndex:2];
        if ([preparedVal isKindOfClass:[NSObject class]] &&
            ![preparedVal isKindOfClass:[NSString class]] &&
            ![preparedVal isKindOfClass:[NSNumber class]] &&
            ![preparedVal isKindOfClass:[NSArray class]] &&
            ![preparedVal isKindOfClass:[NSDictionary class]] &&
            ![preparedVal isKindOfClass:[NSNull class]]) {
            // 嵌套构建出的 GPBMessage 实例直接以对象传入
            slot.ptr = (__bridge void *)preparedVal;
            [inv setArgument:&slot.ptr atIndex:2];
        } else if (!dh_set_invocation_arg(inv, 2, argEnc, preparedVal, &slot, &intOut, &intUsed, keep, setterName, &aerr)) {
            if (errOut) *errOut = [NSString stringWithFormat:@"field '%@' (%@): %@", rawKey, setterName, aerr ?: @"invalid value"];
            return nil;
        }
        @try {
            [inv invoke];
        } @catch (NSException *ex) {
            if (errOut) *errOut = [NSString stringWithFormat:@"field '%@' (%@) raised %@: %@", rawKey, setterName, ex.name, ex.reason];
            return nil;
        }
        [appliedFields addObject:rawKey];
    }
    return msg;
}

NSDictionary *dh_objc_build_gpb_execute(NSDictionary *args) {
    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    if (!className.length) return tool_err(@"missing 'class' (GPBMessage subclass name)");
    NSDictionary *fields = [args[@"fields"] isKindOfClass:NSDictionary.class] ? args[@"fields"] : @{};
    BOOL doSerialize = args[@"serialize"] ? [args[@"serialize"] boolValue] : YES;
    BOOL retainMsg   = [args[@"retain"] boolValue];
    double retainTTL = [args[@"retain_ttl_sec"] isKindOfClass:NSNumber.class] ? [args[@"retain_ttl_sec"] doubleValue] : DH_OBJC_HANDLE_DEFAULT_TTL;

    NSMutableArray<NSString *> *applied = [NSMutableArray array];
    NSString *err = nil;
    id msg = dh_build_gpb_recursive(className, fields, 0, applied, &err);
    if (!msg) return tool_err(err ?: @"GPB build failed");

    NSMutableDictionary *out = [@{
        @"class": NSStringFromClass(object_getClass(msg)) ?: className,
        @"object_address": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)(__bridge void *)msg],
        @"applied_fields": applied,
        @"retained": @(retainMsg),
    } mutableCopy];

    if (retainMsg) {
        NSDictionary *hinfo = dh_objc_handle_retain(msg, retainTTL);
        if (hinfo) {
            out[@"handle_id"] = hinfo[@"handle_id"];
            out[@"handle_expires_in_sec"] = hinfo[@"handle_expires_in_sec"];
        }
    }

    if (doSerialize) {
        SEL dataSel = NSSelectorFromString(@"data");
        if (![msg respondsToSelector:dataSel]) {
            out[@"serialize_error"] = @"message does not respond to -data";
        } else {
            NSData *serialized = nil;
            @try {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                id d = [msg performSelector:dataSel];
#pragma clang diagnostic pop
                if ([d isKindOfClass:[NSData class]]) serialized = (NSData *)d;
            } @catch (NSException *ex) {
                return tool_err([NSString stringWithFormat:@"-[%@ data] raised %@: %@", className, ex.name, ex.reason]);
            }
            if (serialized) {
                NSUInteger take = MIN(serialized.length, (NSUInteger)65536);
                NSData *slice = [serialized subdataWithRange:NSMakeRange(0, take)];
                out[@"serialized_length"] = @(serialized.length);
                out[@"captured_length"] = @(take);
                out[@"truncated"] = @(take < serialized.length);
                out[@"serialized_hex"] = DHHexFromData(slice);
                out[@"serialized_base64"] = [slice base64EncodedStringWithOptions:0];
            } else {
                out[@"serialized_length"] = @0;
                out[@"serialized_hex"] = @"";
                out[@"serialized_base64"] = @"";
            }
        }
    }
    return tool_ok(out);
}

// ============================================================
// 7. 活实例精确 isa 枚举（Darwin malloc_zone_t，无堆盲扫、回调零分配、mmap 隔离上下文防自匹配）
// ============================================================

#define DH_FIND_INST_MAX_LIMIT 500
#define DH_FIND_INST_MAGIC 0x444846494E44494EULL

typedef struct {
    uintptr_t cls;
    size_t    instanceSize;
} DHFindTarget;

typedef struct {
    uint64_t      magic;           // 放在偏移 0，确保 ctx 永不可能像 ObjC isa
    DHFindTarget *targets;         // mmap 分配并按 cls 升序排序（完全在 malloc zone 之外）
    unsigned      targetCount;
    size_t        minInstanceSize;
    uintptr_t     singleClass;     // targetCount == 1 时快路径
    size_t        singleSize;

    uint64_t      foundAddrs[DH_FIND_INST_MAX_LIMIT];
    uintptr_t     foundClasses[DH_FIND_INST_MAX_LIMIT];
    size_t        foundSizes[DH_FIND_INST_MAX_LIMIT];
    unsigned      foundCount;
    unsigned      limit;

    uint64_t      blocksScanned;
    uint64_t      deadlineNs;
    int           timeBudgetReached;
    int           limitReached;
} DHFindInstancesCtx;

static int dh_find_target_cmp(const void *a, const void *b) {
    uintptr_t ca = ((const DHFindTarget *)a)->cls;
    uintptr_t cb = ((const DHFindTarget *)b)->cls;
    return (ca > cb) - (ca < cb);
}

static inline const DHFindTarget *dh_find_target_lookup(const DHFindInstancesCtx *ctx, uintptr_t key) {
    if (!key) return NULL;
    if (ctx->targetCount == 1) {
        return (key == ctx->singleClass) ? &ctx->targets[0] : NULL;
    }
    unsigned lo = 0, hi = ctx->targetCount;
    while (lo < hi) {
        unsigned mid = lo + ((hi - lo) >> 1);
        uintptr_t cur = ctx->targets[mid].cls;
        if (cur == key) return &ctx->targets[mid];
        if (cur < key) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static inline const DHFindTarget *dh_match_isa_raw(const DHFindInstancesCtx *ctx, uint64_t isaRaw, vm_size_t blockSize) {
    if (!isaRaw) return NULL;
    BOOL isNonPointer = (isaRaw & 1ULL) != 0;
    const DHFindTarget *hit = NULL;
    if (isNonPointer) {
        // iOS arm64 / arm64e non-pointer isa：shiftcls 位于低 36 位（或旧版 33 位 / arm64e 47 位）
        uint64_t c36 = isaRaw & 0x0000000FFFFFFFF8ULL;
        hit = dh_find_target_lookup(ctx, (uintptr_t)c36);
        if (!hit) {
            uint64_t c33 = isaRaw & 0x00000001FFFFFFF8ULL;
            if (c33 != c36) hit = dh_find_target_lookup(ctx, (uintptr_t)c33);
        }
        if (!hit) {
            uint64_t c47 = isaRaw & 0x00007FFFFFFFFFF8ULL;
            if (c47 != c36) hit = dh_find_target_lookup(ctx, (uintptr_t)c47);
        }
    } else {
        // 原始指针 isa（或 PAC 签名原始 isa）
        hit = dh_find_target_lookup(ctx, (uintptr_t)isaRaw);
        if (!hit) {
            uint64_t stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isaRaw, ptrauth_key_asda);
            if (stripped != isaRaw) hit = dh_find_target_lookup(ctx, (uintptr_t)stripped);
        }
        if (!hit) {
            uint64_t c39 = isaRaw & 0x0000007FFFFFFFF8ULL;
            if (c39 != isaRaw) hit = dh_find_target_lookup(ctx, (uintptr_t)c39);
        }
        if (!hit) {
            uint64_t c36 = isaRaw & 0x0000000FFFFFFFF8ULL;
            if (c36 != isaRaw) hit = dh_find_target_lookup(ctx, (uintptr_t)c36);
        }
        // 原始指针首字极易与 Class[] 表/普通结构体撞车：过滤超大非对象数组
        if (hit && blockSize > 65536 && blockSize > hit->instanceSize * 16) {
            return NULL;
        }
    }
    if (!hit || blockSize < hit->instanceSize) return NULL;
    return hit;
}

static kern_return_t dh_zone_mem_reader(task_t task, vm_address_t remote_address, vm_size_t size, void **local_memory) {
    (void)task; (void)size;
    *local_memory = (void *)remote_address;
    return KERN_SUCCESS;
}

static void dh_instance_recorder(task_t task, void *context, unsigned type_mask,
                                 vm_range_t *ranges, unsigned count) {
    (void)task; (void)type_mask;
    DHFindInstancesCtx *ctx = (DHFindInstancesCtx *)context;
    if (!ctx || ctx->limitReached || ctx->timeBudgetReached) return;
    for (unsigned i = 0; i < count; i++) {
        ctx->blocksScanned++;
        if ((ctx->blocksScanned & 1023ULL) == 0 && DHMonotonicNS() >= ctx->deadlineNs) {
            ctx->timeBudgetReached = 1;
            return;
        }
        vm_address_t addr = ranges[i].address;
        vm_size_t sz = ranges[i].size;
        if (addr < 0x100000000ULL || (addr & 7) != 0 || sz < ctx->minInstanceSize) continue;
        if (addr == (vm_address_t)ctx || addr == (vm_address_t)ctx->targets) continue;

        uint64_t isaRaw = 0;
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), addr, sizeof(isaRaw), (vm_address_t)&isaRaw, &got) != KERN_SUCCESS ||
            got != sizeof(isaRaw) || !isaRaw) {
            continue;
        }

        const DHFindTarget *hit = dh_match_isa_raw(ctx, isaRaw, sz);
        if (hit) {
            if (ctx->foundCount < ctx->limit) {
                ctx->foundAddrs[ctx->foundCount] = (uint64_t)addr;
                ctx->foundClasses[ctx->foundCount] = hit->cls;
                ctx->foundSizes[ctx->foundCount] = (size_t)sz;
                ctx->foundCount++;
            }
            if (ctx->foundCount >= ctx->limit) {
                ctx->limitReached = 1;
                return;
            }
        }
    }
}

NSDictionary *dh_objc_find_instances_execute(NSDictionary *args) {
    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    if (!className.length) return tool_err(@"missing 'class'");
    Class targetCls = objc_getClass(className.UTF8String);
    if (!targetCls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);

    int limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] intValue] : 50;
    if (limit <= 0) limit = 50;
    if (limit > DH_FIND_INST_MAX_LIMIT) limit = DH_FIND_INST_MAX_LIMIT;
    BOOL includeSubclasses = [args[@"include_subclasses"] boolValue];
    int budgetMs = [args[@"time_budget_ms"] isKindOfClass:NSNumber.class] ? [args[@"time_budget_ms"] intValue] : 5000;
    if (budgetMs < 200) budgetMs = 200;
    if (budgetMs > 8000) budgetMs = 8000;

    // 关键：使用匿名 mmap 分配上下文和目标类表，彻底隔离在所有 malloc_zone 之外，杜绝自匹配！
    size_t ctxBytes = (sizeof(DHFindInstancesCtx) + 4095) & ~(size_t)4095;
    DHFindInstancesCtx *ctx = mmap(NULL, ctxBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (ctx == MAP_FAILED) return tool_err(@"out of memory (mmap ctx)");
    memset(ctx, 0, sizeof(DHFindInstancesCtx));
    ctx->magic = DH_FIND_INST_MAGIC;
    ctx->limit = (unsigned)limit;

    size_t baseSize = class_getInstanceSize(targetCls);
    if (baseSize < sizeof(void *)) baseSize = sizeof(void *);
    ctx->minInstanceSize = baseSize;

    size_t targetsMapBytes = 0;
    unsigned maxTargets = includeSubclasses ? 4096 : 1;
    targetsMapBytes = (maxTargets * sizeof(DHFindTarget) + 4095) & ~(size_t)4095;
    DHFindTarget *targets = mmap(NULL, targetsMapBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (targets == MAP_FAILED) {
        munmap(ctx, ctxBytes);
        return tool_err(@"out of memory (mmap targets)");
    }
    ctx->targets = targets;
    targets[0].cls = (uintptr_t)(__bridge void *)targetCls;
    targets[0].instanceSize = baseSize;
    ctx->targetCount = 1;

    if (includeSubclasses) {
        // 严禁调用 objc_copyClassList()（会触发 realizeAllClasses -> Swift 元数据 SIGSEGV）。
        // 改用按镜像枚举类名 + 跳过 Swift 泛型桩类(_TtGC/_TtG)，再按需 objc_lookUpClass 检查继承链。
        uint32_t imgCount = _dyld_image_count();
        for (uint32_t ii = 0; ii < imgCount && ctx->targetCount < maxTargets; ii++) {
            const char *imgPath = _dyld_get_image_name(ii);
            if (!imgPath || !imgPath[0]) continue;
            unsigned int clsCount = 0;
            const char **names = objc_copyClassNamesForImage(imgPath, &clsCount);
            if (!names) continue;
            for (unsigned int i = 0; i < clsCount && ctx->targetCount < maxTargets; i++) {
                const char *cname = names[i];
                if (!cname || !cname[0]) continue;
                if (strncmp(cname, "_TtGC", 5) == 0 || strncmp(cname, "_TtG", 4) == 0) continue;
                Class c = objc_lookUpClass(cname);
                if (!c || c == targetCls) continue;
                Class sup = class_getSuperclass(c);
                int hops = 0;
                while (sup && hops++ < 32) {
                    if (sup == targetCls) {
                        size_t isz = class_getInstanceSize(c);
                        if (isz < sizeof(void *)) isz = sizeof(void *);
                        targets[ctx->targetCount].cls = (uintptr_t)(__bridge void *)c;
                        targets[ctx->targetCount].instanceSize = isz;
                        if (isz < ctx->minInstanceSize) ctx->minInstanceSize = isz;
                        ctx->targetCount++;
                        break;
                    }
                    sup = class_getSuperclass(sup);
                }
            }
            free(names);
        }
    }

    if (ctx->targetCount > 1) {
        qsort(targets, ctx->targetCount, sizeof(DHFindTarget), dh_find_target_cmp);
    }
    ctx->singleClass = targets[0].cls;
    ctx->singleSize = targets[0].instanceSize;

    uint64_t startNs = DHMonotonicNS();
    ctx->deadlineNs = startNs + (uint64_t)budgetMs * 1000000ULL;

    vm_address_t *zones = NULL;
    unsigned int zoneCount = 0;
    unsigned int zonesScanned = 0;
    kern_return_t kr = malloc_get_all_zones(mach_task_self(), NULL, &zones, &zoneCount);
    if (kr == KERN_SUCCESS && zones) {
        for (unsigned int zi = 0; zi < zoneCount; zi++) {
            if (ctx->limitReached || ctx->timeBudgetReached) break;
            malloc_zone_t *zone = (malloc_zone_t *)zones[zi];
            if (!zone || !zone->introspect || !zone->introspect->enumerator) continue;
            zonesScanned++;
            zone->introspect->enumerator(mach_task_self(), ctx, MALLOC_PTR_IN_USE_RANGE_TYPE,
                                         (vm_address_t)zone, dh_zone_mem_reader, dh_instance_recorder);
        }
    }
    uint64_t elapsedMs = (DHMonotonicNS() - startNs) / 1000000ULL;

    // 枚举结束后复核每个命中地址仍可读且 isa 仍匹配目标类，过滤扫描期间瞬态释放的悬空块。
    NSMutableArray<NSString *> *addresses = [NSMutableArray arrayWithCapacity:ctx->foundCount];
    NSMutableArray<NSDictionary *> *instances = [NSMutableArray arrayWithCapacity:ctx->foundCount];
    NSMutableSet<NSNumber *> *seen = [NSMutableSet setWithCapacity:ctx->foundCount];
    for (unsigned i = 0; i < ctx->foundCount; i++) {
        uint64_t a = ctx->foundAddrs[i];
        NSNumber *key = @(a);
        if ([seen containsObject:key]) continue;
        uint64_t liveIsa = 0;
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)a, sizeof(liveIsa), (vm_address_t)&liveIsa, &got) != KERN_SUCCESS ||
            got != sizeof(liveIsa) || !liveIsa) {
            continue;
        }
        const DHFindTarget *verified = dh_match_isa_raw(ctx, liveIsa, ctx->foundSizes[i]);
        if (!verified) continue;
        [seen addObject:key];
        NSString *addrHex = [NSString stringWithFormat:@"0x%llx", a];
        Class matchedCls = (__bridge Class)(void *)verified->cls;
        NSString *matchedName = matchedCls ? @(class_getName(matchedCls)) : className;
        [addresses addObject:addrHex];
        [instances addObject:@{@"address": addrHex, @"class": matchedName}];
    }

    NSDictionary *res = @{
        @"class": className,
        @"include_subclasses": @(includeSubclasses),
        @"matched_classes": @(ctx->targetCount),
        @"count": @(addresses.count),
        @"limit": @(limit),
        @"truncated": @(ctx->limitReached || ctx->timeBudgetReached),
        @"time_budget_reached": @(ctx->timeBudgetReached != 0),
        @"zones_scanned": @(zonesScanned),
        @"blocks_scanned": @(ctx->blocksScanned),
        @"elapsed_ms": @(elapsedMs),
        @"addresses": addresses,
        @"instances": instances,
    };
    munmap(targets, targetsMapBytes);
    munmap(ctx, ctxBytes);
    return tool_ok(res);
}
