// dh_native_call.m — Lightweight direct ARM64 native call (no QBDI VM).
// Gated by allow_mutation:true; supports x0..x7, d0..d7, x8 (sret), and call-owned buffers[].
#import "dh_native_call.h"
#import "capabilities/dh_capability_common.h"
#import "analysis.h"
#import "dh_vm_map.h"
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <math.h>
#include <ptrauth.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DH_NATIVE_CALL_MAX_BUF_SINGLE 65536u
#define DH_NATIVE_CALL_MAX_BUF_TOTAL  131072u
#define DH_NATIVE_CALL_MAX_SRET       65536u

typedef struct {
    void *fn;
    uint64_t x[8];
    uint64_t x8;
    double d[8];
    uint64_t ret_x0;
    uint64_t ret_x1;
    double ret_d0;
} DHNativeCallFrame;

_Static_assert(offsetof(DHNativeCallFrame, fn) == 0, "fn offset");
_Static_assert(offsetof(DHNativeCallFrame, x) == 8, "x offset");
_Static_assert(offsetof(DHNativeCallFrame, x8) == 72, "x8 offset");
_Static_assert(offsetof(DHNativeCallFrame, d) == 80, "d offset");
_Static_assert(offsetof(DHNativeCallFrame, ret_x0) == 144, "ret_x0 offset");
_Static_assert(offsetof(DHNativeCallFrame, ret_x1) == 152, "ret_x1 offset");
_Static_assert(offsetof(DHNativeCallFrame, ret_d0) == 160, "ret_d0 offset");

#if defined(__arm64__) || defined(__aarch64__)
extern void dh_native_call_trampoline(DHNativeCallFrame *frame);
__asm__(
".section __TEXT,__text\n"
".p2align 2\n"
".globl _dh_native_call_trampoline\n"
"_dh_native_call_trampoline:\n"
"  stp x29, x30, [sp, #-32]!\n"
"  mov x29, sp\n"
"  str x19, [sp, #16]\n"
"  mov x19, x0\n"
"  ldr x16, [x19, #0]\n"
"  ldp x0, x1, [x19, #8]\n"
"  ldp x2, x3, [x19, #24]\n"
"  ldp x4, x5, [x19, #40]\n"
"  ldp x6, x7, [x19, #56]\n"
"  ldr x8, [x19, #72]\n"
"  ldp d0, d1, [x19, #80]\n"
"  ldp d2, d3, [x19, #96]\n"
"  ldp d4, d5, [x19, #112]\n"
"  ldp d6, d7, [x19, #128]\n"
"  blr x16\n"
"  stp x0, x1, [x19, #144]\n"
"  str d0, [x19, #160]\n"
"  ldr x19, [sp, #16]\n"
"  ldp x29, x30, [sp], #32\n"
"  ret\n"
);

static uint64_t dh_nc_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static BOOL dh_nc_parse_u64(id raw, uint64_t *out) {
    if (!raw || !out) return NO;
    if ([raw isKindOfClass:NSNumber.class]) {
        if (CFGetTypeID((__bridge CFTypeRef)raw) == CFBooleanGetTypeID()) return NO;
        double d = [raw doubleValue];
        if (!isfinite(d) || floor(d) != d || d < 0) return NO;
        *out = [raw unsignedLongLongValue];
        return YES;
    }
    if ([raw isKindOfClass:NSString.class]) {
        NSString *s = [(NSString *)raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!s.length || [s hasPrefix:@"-"]) return NO;
        const char *c = s.UTF8String;
        char *end = NULL;
        unsigned long long v = strtoull(c, &end, 0);
        if (end == c || (end && *end != '\0')) return NO;
        *out = (uint64_t)v;
        return YES;
    }
    return NO;
}

static BOOL dh_nc_find_image(NSString *query, const struct mach_header_64 **hdrOut, intptr_t *slideOut, NSString **pathOut) {
    uint32_t count = _dyld_image_count();
    NSString *needle = query.lowercaseString;
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        const char *name = _dyld_get_image_name(i);
        if (!hdr || hdr->magic != MH_MAGIC_64 || !name) continue;
        if (!needle.length) {
            if (hdr->filetype == MH_EXECUTE) {
                if (hdrOut) *hdrOut = hdr;
                if (slideOut) *slideOut = _dyld_get_image_vmaddr_slide(i);
                if (pathOut) *pathOut = @(name);
                return YES;
            }
            continue;
        }
        NSString *path = @(name);
        if ([path.lastPathComponent.lowercaseString isEqualToString:needle] ||
            [path.lowercaseString rangeOfString:needle].location != NSNotFound) {
            if (hdrOut) *hdrOut = hdr;
            if (slideOut) *slideOut = _dyld_get_image_vmaddr_slide(i);
            if (pathOut) *pathOut = path;
            return YES;
        }
    }
    return NO;
}

static NSString *dh_nc_encode_hex(const uint8_t *bytes, NSUInteger length) {
    static const char digits[] = "0123456789abcdef";
    NSMutableData *encoded = [NSMutableData dataWithLength:length * 2];
    char *text = encoded.mutableBytes;
    for (NSUInteger j = 0; j < length; j++) {
        text[2 * j] = digits[bytes[j] >> 4];
        text[2 * j + 1] = digits[bytes[j] & 15];
    }
    return [[NSString alloc] initWithData:encoded encoding:NSASCIIStringEncoding] ?: @"";
}
#endif

NSDictionary *dh_native_call_execute(NSDictionary *args) {
#if !(defined(__arm64__) || defined(__aarch64__))
    (void)args;
    return tool_err(@"native_call requires ARM64 architecture");
#else
    id mutFlag = args[@"allow_mutation"];
    if (![mutFlag isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)mutFlag) != CFBooleanGetTypeID() ||
        ![mutFlag boolValue]) {
        return tool_err(@"native_call requires explicit allow_mutation:true");
    }

    NSString *module = [args[@"module"] isKindOfClass:NSString.class] ? args[@"module"]
                     : ([args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil);
    NSString *symbol = [args[@"symbol"] isKindOfClass:NSString.class] ? args[@"symbol"] : nil;
    uint64_t targetAddr = 0;
    if (args[@"rva"] != nil || args[@"vmaddr"] != nil) {
        uint64_t relVal = 0;
        BOOL isVm = (args[@"vmaddr"] != nil);
        if (!dh_nc_parse_u64(isVm ? args[@"vmaddr"] : args[@"rva"], &relVal))
            return tool_err(isVm ? @"invalid vmaddr" : @"invalid rva");
        const struct mach_header_64 *hdr = NULL;
        intptr_t slide = 0;
        if (!dh_nc_find_image(module, &hdr, &slide, NULL) || !hdr)
            return tool_err(@"target image not found for rva/vmaddr");
        targetAddr = isVm ? (uint64_t)((int64_t)relVal + slide) : ((uint64_t)(uintptr_t)hdr + relVal);
    } else if (args[@"addr"] != nil) {
        if (!dh_nc_parse_u64(args[@"addr"], &targetAddr) || targetAddr == 0)
            return tool_err(@"invalid addr");
    } else if (symbol.length > 0) {
        void *handle = RTLD_DEFAULT;
        if (module.length > 0) {
            NSString *imgPath = nil;
            if (dh_nc_find_image(module, NULL, NULL, &imgPath) && imgPath.length > 0) {
                void *h = dlopen(imgPath.UTF8String, RTLD_NOLOAD | RTLD_LAZY);
                if (h) handle = h;
            }
        }
        const char *sym = symbol.UTF8String;
        void *resolved = dlsym(handle, sym);
        if (!resolved && sym[0] == '_') resolved = dlsym(handle, sym + 1);
        if (resolved) {
            targetAddr = (uint64_t)(uintptr_t)resolved;
        } else {
            uint64_t symAddr = 0;
            if (analysis_resolve_symbol(sym, &symAddr, NULL, 0) == 0 && symAddr)
                targetAddr = symAddr;
        }
        if (handle != RTLD_DEFAULT) dlclose(handle);
        if (!targetAddr) return tool_err([NSString stringWithFormat:@"symbol not resolved: %@", symbol]);
    } else {
        return tool_err(@"provide symbol, addr, or rva/vmaddr");
    }

    void *rawTarget = ptrauth_strip((void *)(uintptr_t)targetAddr, ptrauth_key_function_pointer);
    uint64_t cleanTarget = (uint64_t)(uintptr_t)rawTarget;
    if (!cleanTarget || (cleanTarget % 4) != 0 || !dh_vm_address_executable(cleanTarget)) {
        return tool_err([NSString stringWithFormat:@"native_call target 0x%llx is not an aligned executable mapping", (unsigned long long)cleanTarget]);
    }

    DHNativeCallFrame frame;
    memset(&frame, 0, sizeof(frame));
    frame.fn = rawTarget;

    id rawArgs = args[@"args"];
    if (rawArgs != nil) {
        if (![rawArgs isKindOfClass:NSArray.class] || [(NSArray *)rawArgs count] > 8)
            return tool_err(@"args must be an array of at most 8 integers/hex strings");
        NSArray *arr = rawArgs;
        for (NSUInteger i = 0; i < arr.count; i++) {
            if (!dh_nc_parse_u64(arr[i], &frame.x[i]))
                return tool_err([NSString stringWithFormat:@"args[%lu] must be a non-negative integer or hex string", (unsigned long)i]);
        }
    }

    id rawFloats = args[@"float_args"];
    if (rawFloats != nil) {
        if (![rawFloats isKindOfClass:NSArray.class] || [(NSArray *)rawFloats count] > 8)
            return tool_err(@"float_args must be an array of at most 8 finite numbers");
        NSArray *farr = rawFloats;
        for (NSUInteger i = 0; i < farr.count; i++) {
            id fv = farr[i];
            if (![fv isKindOfClass:NSNumber.class] ||
                CFGetTypeID((__bridge CFTypeRef)fv) == CFBooleanGetTypeID() ||
                !isfinite([fv doubleValue])) {
                return tool_err([NSString stringWithFormat:@"float_args[%lu] must be a finite number", (unsigned long)i]);
            }
            frame.d[i] = [fv doubleValue];
        }
    }

    NSMutableArray<NSMutableData *> *ownedBuffers = [NSMutableArray array];
    NSMutableArray<NSNumber *> *bufferArgs = [NSMutableArray array];
    NSMutableArray<NSNumber *> *bufferSizes = [NSMutableArray array];
    id rawBuffers = args[@"buffers"];
    if (rawBuffers != nil) {
        if (![rawBuffers isKindOfClass:NSArray.class] || [(NSArray *)rawBuffers count] > 8)
            return tool_err(@"buffers must be an array of at most 8 entries");
        NSMutableSet<NSNumber *> *seen = [NSMutableSet set];
        NSUInteger totalBytes = 0;
        for (id spec in (NSArray *)rawBuffers) {
            if (![spec isKindOfClass:NSDictionary.class])
                return tool_err(@"each buffer entry must be {arg, hex}");
            id idxObj = spec[@"arg"], hexObj = spec[@"hex"];
            if (![idxObj isKindOfClass:NSNumber.class] ||
                CFGetTypeID((__bridge CFTypeRef)idxObj) == CFBooleanGetTypeID() ||
                !isfinite([idxObj doubleValue]) || [idxObj doubleValue] != floor([idxObj doubleValue]) ||
                [idxObj integerValue] < 0 || [idxObj integerValue] > 7 ||
                [seen containsObject:idxObj] ||
                ![hexObj isKindOfClass:NSString.class] ||
                [(NSString *)hexObj length] > DH_NATIVE_CALL_MAX_BUF_SINGLE * 2 ||
                ([(NSString *)hexObj length] % 2) != 0) {
                return tool_err(@"buffers require unique arg in 0..7 and even ASCII hex <= 65536 bytes");
            }
            NSString *hexStr = (NSString *)hexObj;
            const char *text = hexStr.UTF8String;
            NSUInteger byteLen = hexStr.length / 2;
            if (!text || strlen(text) != hexStr.length)
                return tool_err(@"buffer hex must be ASCII");
            totalBytes += byteLen;
            if (totalBytes > DH_NATIVE_CALL_MAX_BUF_TOTAL)
                return tool_err(@"total buffer size exceeds 131072 bytes");
            NSMutableData *data = [NSMutableData dataWithLength:MAX(byteLen, (NSUInteger)1)];
            uint8_t *dst = data.mutableBytes;
            for (NSUInteger i = 0; i < byteLen; i++) {
                unsigned val = 0;
                for (unsigned j = 0; j < 2; j++) {
                    char c = text[2 * i + j];
                    unsigned d = (c >= '0' && c <= '9') ? (unsigned)(c - '0')
                               : (c >= 'a' && c <= 'f') ? (unsigned)(c - 'a' + 10)
                               : (c >= 'A' && c <= 'F') ? (unsigned)(c - 'A' + 10) : 16u;
                    if (d > 15u) return tool_err(@"invalid buffer hex digit");
                    val = (val << 4) | d;
                }
                dst[i] = (uint8_t)val;
            }
            frame.x[[idxObj integerValue]] = (uint64_t)(uintptr_t)data.mutableBytes;
            [seen addObject:idxObj];
            [ownedBuffers addObject:data];
            [bufferArgs addObject:idxObj];
            [bufferSizes addObject:@(byteLen)];
        }
    }

    NSUInteger sretSize = 0;
    if (args[@"sret_size"] != nil) {
        id sv = args[@"sret_size"];
        if (![sv isKindOfClass:NSNumber.class] ||
            CFGetTypeID((__bridge CFTypeRef)sv) == CFBooleanGetTypeID() ||
            !isfinite([sv doubleValue]) || [sv doubleValue] != floor([sv doubleValue]) ||
            [sv doubleValue] < 0 || [sv doubleValue] > (double)DH_NATIVE_CALL_MAX_SRET) {
            return tool_err(@"sret_size must be an integer in 0..65536");
        }
        sretSize = [sv unsignedIntegerValue];
    }
    NSMutableData *sretBuf = sretSize > 0 ? [NSMutableData dataWithLength:sretSize] : nil;
    if (sretBuf) {
        frame.x8 = (uint64_t)(uintptr_t)sretBuf.mutableBytes;
    }

    uint64_t t0 = dh_nc_now_ns();
    dh_native_call_trampoline(&frame);
    uint64_t elapsedNs = dh_nc_now_ns() - t0;

    NSMutableArray *bufferResults = [NSMutableArray arrayWithCapacity:ownedBuffers.count];
    for (NSUInteger i = 0; i < ownedBuffers.count; i++) {
        NSUInteger blen = bufferSizes[i].unsignedIntegerValue;
        [bufferResults addObject:@{
            @"arg": bufferArgs[i],
            @"length": @(blen),
            @"afterHex": dh_nc_encode_hex(ownedBuffers[i].bytes, blen),
        }];
    }

    NSMutableDictionary *targetInfo = [@{
        @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)cleanTarget],
    } mutableCopy];
    if (module.length) targetInfo[@"module"] = module;
    if (symbol.length) targetInfo[@"symbol"] = symbol;

    NSMutableDictionary *out = [@{
        @"backend": @"direct-arm64",
        @"executionMode": @"direct-native-call",
        @"target": targetInfo,
        @"retval": [NSString stringWithFormat:@"0x%llx", (unsigned long long)frame.ret_x0],
        @"retval_dec": @(frame.ret_x0),
        @"ret_x1": [NSString stringWithFormat:@"0x%llx", (unsigned long long)frame.ret_x1],
        @"duration_us": @(elapsedNs / 1000ULL),
        @"duration_ms": @(elapsedNs / 1000000ULL),
        @"buffers": bufferResults,
    } mutableCopy];
    BOOL wantFloat = (args[@"return_float"] == nil) || [args[@"return_float"] boolValue];
    if (wantFloat && isfinite(frame.ret_d0)) {
        out[@"ret_d0"] = @(frame.ret_d0);
    }
    if (sretBuf) {
        out[@"sretSize"] = @(sretSize);
        out[@"sretAddress"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)sretBuf.mutableBytes];
        out[@"sretHex"] = dh_nc_encode_hex(sretBuf.bytes, sretSize);
    }
    return tool_ok(out);
#endif
}
