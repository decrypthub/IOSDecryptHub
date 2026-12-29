#import "dh_event.h"
#import "dh_call_context.h"
#import "dh_flow.h"
#import "dh_flow_swift.h"
#import "log_store.h"
#include <dlfcn.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <uuid/uuid.h>
#include "dh_health.h"
#ifndef DH_VERSION_STR
#define DH_VERSION_STR "dev"
#endif

static NSString *dh_safe_utf8_cstr(const char *s) {
    if (!s || !s[0]) return @"";
    NSString *u = [NSString stringWithUTF8String:s];
    return u ?: ([[NSString alloc] initWithBytes:s length:strlen(s) encoding:NSISOLatin1StringEncoding] ?: @"");
}

NSString *DHProcessGeneration(void) {
    static NSString *generation;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ generation = [NSUUID UUID].UUIDString.lowercaseString; });
    return generation;
}
NSString *DHCallID(uint64_t value) {
    return value ? [NSString stringWithFormat:@"%@:%llu", DHProcessGeneration(), value] : @"";
}
uint64_t DHMonotonicNS(void) {
    static mach_timebase_info_data_t tb;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ mach_timebase_info(&tb); });
    return (uint64_t)(((__uint128_t)mach_absolute_time() * tb.numer) / tb.denom);
}
void DHStampEvent(DHLogEntry *event) {
    if (event.eventContext) return;
    DHFlowBoundary();
    uint64_t tid = event.threadId;
    if (!tid) {
        pthread_threadid_np(NULL, &tid);
        event.threadId = tid;
    }
    BOOL isMain = (pthread_main_np() == 1);
    char tname[64] = {0};
    if (pthread_getname_np(pthread_self(), tname, sizeof(tname)) != 0) tname[0] = 0;
    tname[sizeof(tname) - 1] = 0;
    const char *qlabel = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
    NSString *kind = event.category <= DHCategoryAsymmetric ? @"crypto"
        : event.category == DHCategoryNetwork ? @"network" : @"observation";
    NSMutableDictionary *context=[@{@"schemaVersion": @2, @"kind": kind, @"phase": @"complete",
        @"processGeneration": DHProcessGeneration(), @"pid": @(getpid()),
        @"threadId": @(tid), @"isMainThread": @(isMain),
        @"threadName": dh_safe_utf8_cstr(tname),
        @"dispatchQueue": dh_safe_utf8_cstr(qlabel),
        @"agentBuild": @DH_VERSION_STR, @"monotonicNs": [NSString stringWithFormat:@"%llu", DHMonotonicNS()],
        @"parentCallId": DHCallID(dh_call_parent()), @"parentScope": @"active-paired-synchronous-functions"} mutableCopy];
    [context addEntriesFromDictionary:DHFlowFields(dh_call_async())];
    [context addEntriesFromDictionary:DHSwiftFieldsCurrent()];event.eventContext=context;
}

NSDictionary *DHTargetIdentity(const void *address) {
    Dl_info info = {0};
    NSMutableDictionary *out = [@{@"address": [NSString stringWithFormat:@"0x%llx", (uint64_t)address]} mutableCopy];
    int savedInternal=dh_in_hook; dh_in_hook=1;
    int resolved=address ? dladdr(address,&info) : 0;
    dh_in_hook=savedInternal;
    if (!resolved || !info.dli_fbase) return out;
    out[@"image"] = info.dli_fname ? @(info.dli_fname) : @"";
    out[@"imageBase"] = [NSString stringWithFormat:@"0x%llx", (uint64_t)info.dli_fbase];
    // rva 相对运行时镜像基址，不是 Mach-O vmaddr；可随 UUID 跨 ASLR 复用。
    out[@"rva"] = [NSString stringWithFormat:@"0x%llx", (uint64_t)address - (uint64_t)info.dli_fbase];
    const struct mach_header_64 *header = info.dli_fbase;
    if (header->magic == MH_MAGIC_64 && header->sizeofcmds <= 1024 * 1024) {
        const uint8_t *p = (const uint8_t *)(header + 1), *end = p + header->sizeofcmds;
        for (uint32_t i = 0; i < header->ncmds && p + sizeof(struct load_command) <= end; i++) {
            const struct load_command *lc = (const void *)p;
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > (size_t)(end - p)) break;
            if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
                uuid_string_t text; uuid_unparse_lower(((const struct uuid_command *)lc)->uuid, text);
                out[@"imageUUID"] = @(text); break;
            }
            p += lc->cmdsize;
        }
    }
    return out;
}

static int dh_hex_nibble(unichar c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static void dh_attach_hex_previews(NSMutableDictionary *d, NSString *hex) {
    NSUInteger byteCount = hex.length / 2;
    if (byteCount == 0) return;
    NSUInteger take = MIN(byteCount, (NSUInteger)256);
    uint8_t buf[256];
    NSMutableString *ascii = [NSMutableString stringWithCapacity:take];
    BOOL printableUtf8Candidate = YES;
    for (NSUInteger i = 0; i < take; i++) {
        int hi = dh_hex_nibble([hex characterAtIndex:i * 2]);
        int lo = dh_hex_nibble([hex characterAtIndex:i * 2 + 1]);
        if (hi < 0 || lo < 0) return;
        uint8_t b = (uint8_t)((hi << 4) | lo);
        buf[i] = b;
        [ascii appendFormat:@"%c", (b >= 0x20 && b <= 0x7e) ? (char)b : '.'];
        if (b == 0 || (b < 0x20 && b != '\t' && b != '\n' && b != '\r')) {
            printableUtf8Candidate = NO;
        }
    }
    d[@"asciiPreview"] = byteCount > take ? [ascii stringByAppendingString:@"…"] : ascii;
    if (printableUtf8Candidate) {
        NSString *u = nil;
        for (NSUInteger n = take; n >= (take > 3 ? take - 3 : 1); n--) {
            u = [[NSString alloc] initWithBytes:buf length:n encoding:NSUTF8StringEncoding];
            if (u) break;
        }
        if (u.length) {
            d[@"utf8Preview"] = byteCount > take ? [u stringByAppendingString:@"…"] : u;
        }
    }
}

static id dh_export_value(id value, NSUInteger cap) {
    if ([value isKindOfClass:NSArray.class]) {
        NSMutableArray *a = [NSMutableArray array];
        for (id item in value) [a addObject:dh_export_value(item, cap)];
        return a;
    }
    if (![value isKindOfClass:NSDictionary.class]) return value;
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    for (NSString *key in value) d[key] = dh_export_value(value[key], cap);
    NSString *hex = d[@"hex"];
    if ([hex isKindOfClass:NSString.class]) {
        NSUInteger n = MIN(hex.length / 2, cap);
        NSString *bounded = [hex substringToIndex:n * 2];
        d[@"hex"] = bounded;
        d[@"exportedLength"] = @(n);
        d[@"exportTruncated"] = @(n * 2 < hex.length);
        dh_attach_hex_previews(d, bounded);
    }
    return d;
}
NSDictionary *DHExportPayload(NSDictionary *payload, NSUInteger maxBytes) {
    return payload ? dh_export_value(payload, maxBytes) : @{};
}
