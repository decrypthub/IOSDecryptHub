#pragma once
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import "../../session/idh_capability_result.h"
#include <TargetConditionals.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#if defined(__arm64e__)
#include <ptrauth.h>
#endif

// Private domain result construction; no transport, client or UI envelope.
static inline NSDictionary *tool_ok(NSDictionary *data) { return IDHCapabilitySuccess(data); }
static inline NSDictionary *tool_err(NSString *message) {
    return IDHCapabilityError(@"operation_failed", @{ @"message": message ?: @"failed" });
}

// Strict unsigned 64-bit integer/address parser (base 0: 0x... hex, decimal otherwise).
// Rejects empty strings, leading '-'/'+', trailing characters, ERANGE overflow, and CFBoolean NSNumber.
static inline BOOL dh_parse_strict_u64(id raw, uint64_t *out) {
    if (!raw || !out) return NO;
    if ([raw isKindOfClass:NSNumber.class]) {
        if (CFGetTypeID((__bridge CFTypeRef)raw) == CFBooleanGetTypeID()) return NO;
        double d = [raw doubleValue];
        if (!isfinite(d) || floor(d) != d || d < 0.0) return NO;
        if (strcmp([(NSNumber *)raw objCType], @encode(unsigned long long)) != 0 &&
            [(NSNumber *)raw longLongValue] < 0) return NO;
        *out = [(NSNumber *)raw unsignedLongLongValue];
        return YES;
    }
    if ([raw isKindOfClass:NSString.class]) {
        NSString *s = [(NSString *)raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!s.length) return NO;
        const char *c = s.UTF8String;
        if (!c || !c[0] || c[0] == '-' || c[0] == '+') return NO;
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(c, &end, 0);
        if (errno == ERANGE || !end || end == c || *end != '\0') return NO;
        *out = (uint64_t)v;
        return YES;
    }
    return NO;
}

// ARM64e PAC stripping for user-space pointers (hardware xpaci on arm64e; 39-bit iOS T0SZ=25 mask on arm64 iOS).
static inline uint64_t dh_strip_pac_u64(uint64_t addr) {
#if defined(__arm64e__)
    return (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)addr, ptrauth_key_asia);
#elif !TARGET_OS_OSX
    if ((addr >> 48) == 0xFFFFULL) return addr;
    return addr & 0x0000007FFFFFFFFFULL;
#else
    if ((addr >> 48) == 0xFFFFULL) return addr;
    return addr & 0x0000FFFFFFFFFFFFULL;
#endif
}


