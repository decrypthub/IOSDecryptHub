#import "idh_oop_observer.h"

#include <TargetConditionals.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach/mach.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/vm_prot.h>
#include <mach/vm_region.h>
#include <mach-o/dyld_images.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <unistd.h>

#if TARGET_OS_IPHONE
// iPhoneOS SDK omits <mach/mach_vm.h> from public headers; declare exact Mach kernel traps.
extern kern_return_t mach_vm_read_overwrite(
    vm_map_t target_task,
    mach_vm_address_t address,
    mach_vm_size_t size,
    mach_vm_address_t data,
    mach_vm_size_t *outsize);

extern kern_return_t mach_vm_region_recurse(
    vm_map_t target_task,
    mach_vm_address_t *address,
    mach_vm_size_t *size,
    natural_t *nesting_depth,
    vm_region_recurse_info_t info,
    mach_msg_type_number_t *infoCnt);
#else
#include <mach/mach_vm.h>
#endif

// ---------------------------------------------------------------------------
// Helpers: PAC strip, PID guard, hex parsing, AES key-schedule + LUT scanners
// ---------------------------------------------------------------------------

static inline uint64_t idh_oop_strip_pac(uint64_t addr) {
#if defined(__arm64e__) || (defined(__has_feature) && __has_feature(ptrauth_calls))
    // Use real Apple ARM64e hardware `xpaci` so all T0SZ PAC signature bits (e.g. [63:39] on iOS) are stripped accurately.
    return (uint64_t)(uintptr_t)__builtin_ptrauth_strip((void *)(uintptr_t)addr, 0);
#elif TARGET_OS_IPHONE
    // Rootless iOS arm64 slice on arm64e hardware (T0SZ=25 -> 39-bit user VA [38:0], PAC in [63:39]).
    if ((addr >> 48) == 0xFFFFULL) return addr;
    return addr & 0x0000007FFFFFFFFFULL;
#else
    if ((addr >> 48) == 0xFFFFULL) return addr;
    return addr & 0x0000FFFFFFFFFFFFULL;
#endif
}

static BOOL idh_oop_parse_u64(id value, uint64_t *out) {
    if (!out) return NO;
    if ([value isKindOfClass:NSNumber.class]) {
        if (CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID()) return NO;
        double d = [value doubleValue];
        if (d < 0 || floor(d) != d) return NO;
        *out = [value unsignedLongLongValue];
        return YES;
    }
    if ([value isKindOfClass:NSString.class]) {
        const char *s = [(NSString *)value UTF8String];
        if (!s || !s[0]) return NO;
        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(s, &end, 0);
        if (errno != 0 || !end || end == s || *end != '\0') return NO;
        *out = (uint64_t)v;
        return YES;
    }
    return NO;
}

static BOOL idh_oop_is_protected_pid(pid_t pid, NSString **procNameOut) {
    if (pid <= 1 || pid == getpid()) return YES;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    struct kinfo_proc kp;
    memset(&kp, 0, sizeof(kp));
    size_t klen = sizeof(kp);
    if (sysctl(mib, 4, &kp, &klen, NULL, 0) != 0 || klen == 0) {
        return NO;
    }
    NSString *name = [NSString stringWithUTF8String:kp.kp_proc.p_comm] ?: @"";
    if (procNameOut) *procNameOut = name;
    static NSSet<NSString *> *protectedNames;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        protectedNames = [NSSet setWithArray:@[
            @"kernel_task", @"launchd", @"SpringBoard", @"backboardd",
            @"securityd", @"trustd", @"amfid", @"idhjd", @"IOSDecryptHubUpdated"
        ]];
    });
    return [protectedNames containsObject:name];
}

static NSDictionary *idh_oop_err(NSString *code, NSString *detail) {
    NSMutableDictionary *d = [@{@"ok": @NO, @"error": code, @"agentContacted": @NO, @"mode": @"oop_mach"} mutableCopy];
    if (detail) d[@"detail"] = detail;
    return d;
}

static kern_return_t idh_oop_acquire_task(pid_t pid, mach_port_t *taskOut, NSDictionary **errOut) {
    if (pid <= 1 || pid == getpid()) {
        if (errOut) *errOut = idh_oop_err(@"protected_pid", @"cannot inspect kernel/launchd/self");
        return KERN_INVALID_ARGUMENT;
    }
    if (kill(pid, 0) == -1 && errno == ESRCH) {
        if (errOut) *errOut = idh_oop_err(@"process_not_found", @"target pid does not exist");
        return KERN_FAILURE;
    }
    NSString *pname = nil;
    if (idh_oop_is_protected_pid(pid, &pname)) {
        if (errOut) *errOut = idh_oop_err(@"protected_process", pname ?: @"system process");
        return KERN_NO_ACCESS;
    }
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS || task == MACH_PORT_NULL) {
        if (errOut) *errOut = idh_oop_err(@"task_for_pid_failed",
                                          [NSString stringWithFormat:@"kr=%d (%s)", (int)kr, mach_error_string(kr)]);
        return kr;
    }
    *taskOut = task;
    return KERN_SUCCESS;
}

static const uint8_t IDH_OOP_AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
static const uint32_t IDH_OOP_AES_RCON[10] = {
    0x01000000u,0x02000000u,0x04000000u,0x08000000u,0x10000000u,
    0x20000000u,0x40000000u,0x80000000u,0x1b000000u,0x36000000u,
};

static inline uint32_t idh_oop_subword(uint32_t w) {
    return ((uint32_t)IDH_OOP_AES_SBOX[(w >> 24) & 0xffu] << 24) |
           ((uint32_t)IDH_OOP_AES_SBOX[(w >> 16) & 0xffu] << 16) |
           ((uint32_t)IDH_OOP_AES_SBOX[(w >> 8) & 0xffu] << 8) |
           (uint32_t)IDH_OOP_AES_SBOX[w & 0xffu];
}

static inline uint32_t idh_oop_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t idh_oop_rd_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static NSString *idh_oop_hex(const uint8_t *buf, size_t len) {
    static const char H[] = "0123456789abcdef";
    char *out = (char *)malloc(len * 2 + 1);
    if (!out) return @"";
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = H[(buf[i] >> 4) & 0xf];
        out[i * 2 + 1] = H[buf[i] & 0xf];
    }
    out[len * 2] = '\0';
    NSString *s = [NSString stringWithUTF8String:out] ?: @"";
    free(out);
    return s;
}

static BOOL idh_oop_check_aes128_at(const uint8_t *p, BOOL bigEndian, uint8_t keyOut[16]) {
    uint32_t w[44];
    for (int i = 0; i < 44; i++) w[i] = bigEndian ? idh_oop_rd_be32(p + i * 4) : idh_oop_rd_le32(p + i * 4);
    if ((w[0] | w[1] | w[2] | w[3]) == 0) return NO;
    for (int i = 4; i < 44; i++) {
        uint32_t t = w[i - 1];
        if ((i & 3) == 0) t = idh_oop_subword((t << 8) | (t >> 24)) ^ IDH_OOP_AES_RCON[i / 4 - 1];
        if ((w[i - 4] ^ t) != w[i]) return NO;
    }
    for (int i = 0; i < 4; i++) {
        keyOut[i * 4 + 0] = (uint8_t)(w[i] >> 24);
        keyOut[i * 4 + 1] = (uint8_t)(w[i] >> 16);
        keyOut[i * 4 + 2] = (uint8_t)(w[i] >> 8);
        keyOut[i * 4 + 3] = (uint8_t)(w[i] & 0xffu);
    }
    return YES;
}

static BOOL idh_oop_check_aes256_at(const uint8_t *p, BOOL bigEndian, uint8_t keyOut[32]) {
    uint32_t w[60];
    for (int i = 0; i < 60; i++) w[i] = bigEndian ? idh_oop_rd_be32(p + i * 4) : idh_oop_rd_le32(p + i * 4);
    if ((w[0] | w[1] | w[2] | w[3] | w[4] | w[5] | w[6] | w[7]) == 0) return NO;
    for (int i = 8; i < 60; i++) {
        uint32_t t = w[i - 1];
        if ((i & 7) == 0) t = idh_oop_subword((t << 8) | (t >> 24)) ^ IDH_OOP_AES_RCON[i / 8 - 1];
        else if ((i & 7) == 4) t = idh_oop_subword(t);
        if ((w[i - 8] ^ t) != w[i]) return NO;
    }
    for (int i = 0; i < 8; i++) {
        keyOut[i * 4 + 0] = (uint8_t)(w[i] >> 24);
        keyOut[i * 4 + 1] = (uint8_t)(w[i] >> 16);
        keyOut[i * 4 + 2] = (uint8_t)(w[i] >> 8);
        keyOut[i * 4 + 3] = (uint8_t)(w[i] & 0xffu);
    }
    return YES;
}

static double idh_oop_entropy(const uint8_t *buf, size_t n) {
    if (!buf || n == 0) return 0.0;
    uint32_t counts[256];
    memset(counts, 0, sizeof(counts));
    for (size_t i = 0; i < n; i++) counts[buf[i]]++;
    double ent = 0.0, dn = (double)n;
    for (int i = 0; i < 256; i++) {
        if (counts[i]) {
            double p = (double)counts[i] / dn;
            ent -= p * log2(p);
        }
    }
    return ent;
}

// ---------------------------------------------------------------------------
// 1. oop_memory_read
// ---------------------------------------------------------------------------
NSDictionary *IDHOopMemoryRead(NSDictionary *arguments) {
    uint64_t pidVal = 0, rawAddr = 0, sizeVal = 0;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (!idh_oop_parse_u64(arguments[@"addr"], &rawAddr))
        return idh_oop_err(@"invalid_arguments", @"valid addr required");
    if (!idh_oop_parse_u64(arguments[@"size"], &sizeVal) || sizeVal < 1 || sizeVal > 262144ULL)
        return idh_oop_err(@"invalid_arguments", @"size must be in 1..262144");

    pid_t pid = (pid_t)pidVal;
    uint64_t cleanAddr = idh_oop_strip_pac(rawAddr);
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    uint8_t *buf = (uint8_t *)calloc(1, (size_t)sizeVal);
    if (!buf) {
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"oom", @"failed to allocate read buffer");
    }
    mach_vm_size_t outSize = 0;
    kern_return_t kr = mach_vm_read_overwrite(
        task, (mach_vm_address_t)cleanAddr, (mach_vm_size_t)sizeVal,
        (mach_vm_address_t)(uintptr_t)buf, &outSize);
    mach_port_deallocate(mach_task_self(), task);
    if (kr != KERN_SUCCESS) {
        free(buf);
        return idh_oop_err(@"memory_unreadable",
                           [NSString stringWithFormat:@"mach_vm_read_overwrite kr=%d (%s)", (int)kr, mach_error_string(kr)]);
    }
    NSData *data = [NSData dataWithBytesNoCopy:buf length:(NSUInteger)outSize freeWhenDone:YES];
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)cleanAddr],
        @"requested": @(sizeVal),
        @"got": @(outSize),
        @"short": @(outSize < sizeVal),
        @"base64": [data base64EncodedStringWithOptions:0],
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
}

// ---------------------------------------------------------------------------
// 1b. oop_memory_read_batch (up to 16 descriptors, <= 64 KiB total)
// ---------------------------------------------------------------------------
NSDictionary *IDHOopMemoryReadBatch(NSDictionary *arguments) {
    uint64_t pidVal = 0;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    id rawRanges = arguments[@"ranges"];
    if (![rawRanges isKindOfClass:NSArray.class])
        return idh_oop_err(@"invalid_arguments", @"ranges must be a non-empty array");
    NSArray *ranges = rawRanges;
    if (ranges.count < 1 || ranges.count > 16)
        return idh_oop_err(@"invalid_arguments", @"ranges must contain 1..16 descriptors");

    const uint64_t kMaxTotal = 65536ULL;
    uint64_t addrs[16] = {0};
    uint64_t sizes[16] = {0};
    uint64_t totalReq = 0;
    for (NSUInteger i = 0; i < ranges.count; i++) {
        id item = ranges[i];
        if (![item isKindOfClass:NSDictionary.class])
            return idh_oop_err(@"invalid_arguments", @"each range must be {addr, size}");
        id addrVal = item[@"addr"] ?: item[@"address"];
        uint64_t a = 0, sz = 0;
        if (!idh_oop_parse_u64(addrVal, &a))
            return idh_oop_err(@"invalid_arguments", @"valid addr required in each range");
        if (!idh_oop_parse_u64(item[@"size"], &sz) || sz < 1 || sz > kMaxTotal)
            return idh_oop_err(@"invalid_arguments", @"size must be in 1..65536");
        if (totalReq + sz > kMaxTotal)
            return idh_oop_err(@"invalid_arguments", @"total batch size exceeds 65536 bytes");
        addrs[i] = idh_oop_strip_pac(a);
        sizes[i] = sz;
        totalReq += sz;
    }

    pid_t pid = (pid_t)pidVal;
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    uint8_t *buf = (uint8_t *)malloc((size_t)kMaxTotal);
    if (!buf) {
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"oom", @"failed to allocate batch read buffer");
    }

    NSMutableArray *results = [NSMutableArray arrayWithCapacity:ranges.count];
    NSUInteger okCount = 0;
    uint64_t totalGot = 0;
    for (NSUInteger i = 0; i < ranges.count; i++) {
        mach_vm_size_t outSize = 0;
        kern_return_t kr = mach_vm_read_overwrite(
            task, (mach_vm_address_t)addrs[i], (mach_vm_size_t)sizes[i],
            (mach_vm_address_t)(uintptr_t)buf, &outSize);
        NSString *addrHex = [NSString stringWithFormat:@"0x%llx", (unsigned long long)addrs[i]];
        if (kr != KERN_SUCCESS) {
            [results addObject:@{
                @"index": @(i),
                @"ok": @NO,
                @"addr": addrHex,
                @"requested": @(sizes[i]),
                @"error": @"memory_unreadable",
                @"kr": @(kr),
            }];
            continue;
        }
        okCount++;
        totalGot += (uint64_t)outSize;
        NSData *data = [NSData dataWithBytes:buf length:(NSUInteger)outSize];
        [results addObject:@{
            @"index": @(i),
            @"ok": @YES,
            @"addr": addrHex,
            @"requested": @(sizes[i]),
            @"got": @(outSize),
            @"short": @(outSize < sizes[i]),
            @"base64": [data base64EncodedStringWithOptions:0] ?: @"",
        }];
    }
    free(buf);
    mach_port_deallocate(mach_task_self(), task);
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"count": @(results.count),
        @"okCount": @(okCount),
        @"totalBytes": @(totalGot),
        @"results": results,
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
}

// ---------------------------------------------------------------------------
// 2. oop_scan_crypto
// ---------------------------------------------------------------------------
NSDictionary *IDHOopScanCrypto(NSDictionary *arguments) {
    uint64_t pidVal = 0, maxRegions = 512, maxHits = 32, maxBytesMb = 64;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (arguments[@"max_regions"] != nil &&
        (!idh_oop_parse_u64(arguments[@"max_regions"], &maxRegions) || maxRegions < 1 || maxRegions > 2048))
        return idh_oop_err(@"invalid_arguments", @"max_regions must be in 1..2048");
    if (arguments[@"max_hits"] != nil &&
        (!idh_oop_parse_u64(arguments[@"max_hits"], &maxHits) || maxHits < 1 || maxHits > 128))
        return idh_oop_err(@"invalid_arguments", @"max_hits must be in 1..128");
    if (arguments[@"max_bytes_mb"] != nil &&
        (!idh_oop_parse_u64(arguments[@"max_bytes_mb"], &maxBytesMb) || maxBytesMb < 1 || maxBytesMb > 256))
        return idh_oop_err(@"invalid_arguments", @"max_bytes_mb must be in 1..256");
    NSString *scanMode = [arguments[@"scan_mode"] isKindOfClass:NSString.class] ? arguments[@"scan_mode"] : @"all";
    if (![@[@"all", @"keys", @"luts"] containsObject:scanMode])
        return idh_oop_err(@"invalid_arguments", @"scan_mode must be all|keys|luts");
    BOOL scanKeys = ![scanMode isEqualToString:@"luts"];
    BOOL scanLuts = ![scanMode isEqualToString:@"keys"];

    pid_t pid = (pid_t)pidVal;
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    NSMutableArray *aesHits = [NSMutableArray array];
    NSMutableArray *constHits = [NSMutableArray array];
    NSMutableArray *wbHits = [NSMutableArray array];
    NSMutableSet<NSString *> *seenKeys = [NSMutableSet set];

    static const uint8_t kAesSboxHead[16] = {
        0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76
    };
    static const uint8_t kAesInvSboxHead[16] = {
        0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb
    };
    static const uint8_t kAesTe0Head[16] = {
        0xa5,0x63,0x63,0xc6,0x84,0x7c,0x7c,0xf8,0x99,0x77,0x77,0xee,0x8d,0x7b,0x7b,0xf6
    };
    static const uint8_t kSha256KLE[16] = {
        0x98,0x2f,0x8a,0x42,0x91,0x44,0x37,0x71,0xcf,0xfb,0xc0,0xb5,0xa5,0xdb,0xb5,0xe9
    };
    static const uint8_t kSm4SboxHead[16] = {
        0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05
    };
    static const uint8_t kChaChaSigma[16] = {
        'e','x','p','a','n','d',' ','3','2','-','b','y','t','e',' ','k'
    };

    const size_t kChunkCap = 65536;
    const size_t kOverlap = 240;
    const uint64_t kMaxTotalBytes = maxBytesMb * 1024ULL * 1024ULL;
    const uint64_t kMaxRoBytes = scanKeys ? (kMaxTotalBytes / 2ULL) : kMaxTotalBytes;
    const uint64_t kPerRegionCap = 32ULL * 1024ULL * 1024ULL;
    uint8_t *buf = (uint8_t *)malloc(kOverlap + kChunkCap);
    if (!buf) {
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"oom", @"failed to allocate scan buffer");
    }
    uint8_t *chunk = buf + kOverlap;

    mach_vm_address_t cur = 0;
    mach_vm_size_t regSize = 0;
    natural_t depth = 0;
    uint64_t regionsScanned = 0;
    uint64_t bytesScanned = 0;
    uint64_t roBytesScanned = 0;

    while (regionsScanned < maxRegions && bytesScanned < kMaxTotalBytes) {
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(
            task, &cur, &regSize, &depth, (vm_region_recurse_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) {
            depth++;
            continue;
        }
        mach_vm_address_t nextAddr = cur + regSize;
        if (nextAddr <= cur) break;

        BOOL readable = (info.protection & VM_PROT_READ) != 0;
        BOOL writable = (info.protection & VM_PROT_WRITE) != 0;
        BOOL executable = (info.protection & VM_PROT_EXECUTE) != 0;
        BOOL wantRegion = readable && regSize >= 4096 && (!executable || cur < 0x180000000ULL);
        if (!writable && (!scanLuts || roBytesScanned >= kMaxRoBytes)) wantRegion = NO;
        if (wantRegion) {
            regionsScanned++;
            mach_vm_address_t highStart = 0;
            uint64_t highSpan = 0;
            double highEntSum = 0.0;
            uint64_t highBlocks = 0;
            size_t tailLen = 0;
            mach_vm_size_t regionLimit = regSize > kPerRegionCap ? kPerRegionCap : regSize;

            for (mach_vm_size_t off = 0; off < regionLimit && bytesScanned < kMaxTotalBytes; off += kChunkCap) {
                if (!writable && roBytesScanned >= kMaxRoBytes) break;
                mach_vm_size_t toRead = regionLimit - off;
                if (toRead > kChunkCap) toRead = kChunkCap;
                mach_vm_size_t got = 0;
                if (mach_vm_read_overwrite(task, cur + off, toRead, (mach_vm_address_t)(uintptr_t)chunk, &got) != KERN_SUCCESS || got < 16) {
                    tailLen = 0;
                    break;
                }
                bytesScanned += got;
                if (!writable) roBytesScanned += got;
                const uint8_t *scanBase = chunk - tailLen;
                size_t scanLen = tailLen + (size_t)got;
                mach_vm_address_t scanAddr = cur + off - tailLen;

                if (scanKeys && writable && aesHits.count < maxHits && scanLen >= 176) {
                    for (size_t i = 0; i + 176 <= scanLen && aesHits.count < maxHits; i += 4) {
                        uint8_t k32[32];
                        if (i + 240 <= scanLen &&
                            (idh_oop_check_aes256_at(scanBase + i, YES, k32) || idh_oop_check_aes256_at(scanBase + i, NO, k32))) {
                            NSString *kh = idh_oop_hex(k32, 32);
                            if (![seenKeys containsObject:kh]) {
                                [seenKeys addObject:kh];
                                [aesHits addObject:@{
                                    @"bits": @256,
                                    @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(scanAddr + i)],
                                    @"keyHex": kh,
                                }];
                            }
                            continue;
                        }
                        if (idh_oop_check_aes128_at(scanBase + i, YES, k32) || idh_oop_check_aes128_at(scanBase + i, NO, k32)) {
                            NSString *kh = idh_oop_hex(k32, 16);
                            if (![seenKeys containsObject:kh]) {
                                [seenKeys addObject:kh];
                                [aesHits addObject:@{
                                    @"bits": @128,
                                    @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(scanAddr + i)],
                                    @"keyHex": kh,
                                }];
                            }
                        }
                    }
                }

                if (scanLuts && constHits.count < maxHits && scanLen >= 16) {
                    size_t constStart = tailLen >= 16 ? (tailLen - 12) : 0;
                    for (size_t i = constStart; i + 16 <= scanLen && constHits.count < maxHits; i += 4) {
                        NSString *kind = nil;
                        if (memcmp(scanBase + i, kAesSboxHead, 16) == 0) kind = @"AES_SBOX";
                        else if (memcmp(scanBase + i, kAesInvSboxHead, 16) == 0) kind = @"AES_INV_SBOX";
                        else if (memcmp(scanBase + i, kAesTe0Head, 16) == 0) kind = @"AES_TE0";
                        else if (memcmp(scanBase + i, kSha256KLE, 16) == 0) kind = @"SHA256_K_LE";
                        else if (memcmp(scanBase + i, kSm4SboxHead, 16) == 0) kind = @"SM4_SBOX";
                        else if (memcmp(scanBase + i, kChaChaSigma, 16) == 0) kind = @"CHACHA20_SIGMA";
                        if (kind) {
                            [constHits addObject:@{
                                @"kind": kind,
                                @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(scanAddr + i)],
                                @"writable": @(writable),
                            }];
                        }
                    }
                }

                if (scanLuts) {
                    for (size_t blk = 0; blk + 4096 <= got; blk += 4096) {
                        double ent = idh_oop_entropy(chunk + blk, 4096);
                        if (ent >= 7.55) {
                            if (highSpan == 0) highStart = cur + off + blk;
                            highSpan += 4096;
                            highEntSum += ent;
                            highBlocks++;
                        } else {
                            if (highSpan >= 16384 && highSpan <= 524288 && wbHits.count < maxHits) {
                                [wbHits addObject:@{
                                    @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)highStart],
                                    @"sizeBytes": @(highSpan),
                                    @"avgEntropy": @(round((highEntSum / (double)highBlocks) * 1000.0) / 1000.0),
                                    @"writable": @(writable),
                                }];
                            }
                            highSpan = 0; highEntSum = 0.0; highBlocks = 0;
                        }
                    }
                }

                if (got >= kOverlap) {
                    memcpy(buf, chunk + got - kOverlap, kOverlap);
                    tailLen = kOverlap;
                } else {
                    tailLen = 0;
                }
            }
            if (scanLuts && highSpan >= 16384 && highSpan <= 524288 && wbHits.count < maxHits) {
                [wbHits addObject:@{
                    @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)highStart],
                    @"sizeBytes": @(highSpan),
                    @"avgEntropy": @(round((highEntSum / (double)highBlocks) * 1000.0) / 1000.0),
                    @"writable": @(writable),
                }];
            }
        }
        cur = nextAddr;
    }

    free(buf);
    mach_port_deallocate(mach_task_self(), task);
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"scanMode": scanMode,
        @"regionsScanned": @(regionsScanned),
        @"bytesScanned": @(bytesScanned),
        @"aesSchedules": aesHits,
        @"cryptoConstants": constHits,
        @"whiteboxLutCandidates": wbHits,
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
}

// ---------------------------------------------------------------------------
// 2b. Mode-0 TASK_DYLD_INFO image helper + oop_list_images + oop_vm_regions (IDH-12)
// ---------------------------------------------------------------------------
static void idh_oop_read_cstring(mach_port_t task, uint64_t addr, char *buf, size_t cap) {
    if (!buf || cap == 0) return;
    buf[0] = '\0';
    if (!addr || cap < 2) return;
    size_t pos = 0;
    size_t maxLen = cap - 1;
    while (pos < maxLen) {
        uint64_t cur = addr + (uint64_t)pos;
        size_t pageRem = 4096u - (size_t)(cur & 0xFFFULL);
        size_t want = maxLen - pos;
        if (want > pageRem) want = pageRem;
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(task, (mach_vm_address_t)cur, (mach_vm_size_t)want,
                                   (mach_vm_address_t)(uintptr_t)(buf + pos), &got) != KERN_SUCCESS || got == 0) {
            break;
        }
        if (memchr(buf + pos, '\0', (size_t)got) != NULL) {
            return;
        }
        pos += (size_t)got;
    }
    buf[pos] = '\0';
}

static NSArray<NSDictionary *> *idh_oop_collect_images(mach_port_t task, NSUInteger cap) {
    NSMutableArray<NSDictionary *> *images = [NSMutableArray array];
    struct task_dyld_info dyldInfo;
    memset(&dyldInfo, 0, sizeof(dyldInfo));
    mach_msg_type_number_t dcnt = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &dcnt) != KERN_SUCCESS || !dyldInfo.all_image_info_addr) {
        return images;
    }
    struct dyld_all_image_infos infos;
    memset(&infos, 0, sizeof(infos));
    mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(task, dyldInfo.all_image_info_addr, sizeof(infos),
                               (mach_vm_address_t)(uintptr_t)&infos, &got) != KERN_SUCCESS || got < 32) {
        return images;
    }
    uint32_t count = infos.infoArrayCount;
    if (count > 2048) count = 2048;
    if (count == 0 || !infos.infoArray) return images;
    size_t arrBytes = (size_t)count * sizeof(struct dyld_image_info);
    struct dyld_image_info *arr = (struct dyld_image_info *)malloc(arrBytes);
    if (!arr) return images;
    mach_vm_size_t arrGot = 0;
    if (mach_vm_read_overwrite(task, (mach_vm_address_t)(uintptr_t)infos.infoArray, arrBytes,
                               (mach_vm_address_t)(uintptr_t)arr, &arrGot) == KERN_SUCCESS) {
        uint32_t gotCnt = (uint32_t)(arrGot / sizeof(struct dyld_image_info));
        for (uint32_t i = 0; i < gotCnt && images.count < cap; i++) {
            uint64_t loadAddr = idh_oop_strip_pac((uint64_t)(uintptr_t)arr[i].imageLoadAddress);
            uint64_t pathPtr = idh_oop_strip_pac((uint64_t)(uintptr_t)arr[i].imageFilePath);
            char pathBuf[512] = {0};
            if (pathPtr) {
                idh_oop_read_cstring(task, pathPtr, pathBuf, sizeof(pathBuf));
            }
            NSString *pathStr = [NSString stringWithUTF8String:pathBuf] ?: @"";
            NSString *name = pathStr.lastPathComponent ?: @"";
            [images addObject:@{
                @"index": @(i),
                @"main": @(i == 0),
                @"name": name,
                @"path": pathStr,
                @"loadAddress": [NSString stringWithFormat:@"0x%llx", (unsigned long long)loadAddr],
                @"_loadU64": @(loadAddr),
            }];
        }
    }
    free(arr);
    return images;
}

static void idh_oop_annotate_pc(uint64_t pc, NSArray<NSDictionary *> *sortedImgs, NSMutableDictionary *entry) {
    NSDictionary *best = nil;
    uint64_t bestBase = 0;
    for (NSDictionary *img in sortedImgs) {
        uint64_t base = [img[@"_loadU64"] unsignedLongLongValue];
        if (base <= pc && base >= bestBase && (pc - base) < (256ULL * 1024ULL * 1024ULL)) {
            bestBase = base;
            best = img;
        }
    }
    if (best) {
        entry[@"image"] = best[@"name"] ?: @"";
        entry[@"rva"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(pc - bestBase)];
    }
}

static void idh_oop_inspect_macho_header(
    mach_port_t task,
    uint64_t loadAddr,
    int64_t *slideOut,
    uint64_t *textSizeOut,
    NSString **uuidOut
) {
    if (slideOut) *slideOut = 0;
    if (textSizeOut) *textSizeOut = 0;
    if (uuidOut) *uuidOut = nil;
    if (!loadAddr) return;

    uint8_t stackBuf[4096];
    uint8_t *buf = stackBuf;
    uint8_t *heapBuf = NULL;
    mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(task, (mach_vm_address_t)loadAddr, sizeof(stackBuf),
                               (mach_vm_address_t)(uintptr_t)stackBuf, &got) != KERN_SUCCESS ||
        got < sizeof(struct mach_header_64)) {
        return;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)buf;
    if (mh->magic != MH_MAGIC_64 || mh->ncmds > 4096) return;
    uint64_t totalHdr = sizeof(struct mach_header_64) + (uint64_t)mh->sizeofcmds;
    if (totalHdr > got && totalHdr <= 131072ULL) {
        heapBuf = (uint8_t *)malloc((size_t)totalHdr);
        if (heapBuf) {
            mach_vm_size_t got2 = 0;
            if (mach_vm_read_overwrite(task, (mach_vm_address_t)loadAddr, (mach_vm_size_t)totalHdr,
                                       (mach_vm_address_t)(uintptr_t)heapBuf, &got2) == KERN_SUCCESS &&
                got2 >= sizeof(struct mach_header_64)) {
                buf = heapBuf;
                got = got2;
                mh = (const struct mach_header_64 *)buf;
            }
        }
    }
    size_t limit = (size_t)got;
    size_t cmdLimit = sizeof(struct mach_header_64) + (size_t)mh->sizeofcmds;
    if (cmdLimit < limit) limit = cmdLimit;
    size_t pos = sizeof(struct mach_header_64);
    for (uint32_t ci = 0; ci < mh->ncmds && pos + sizeof(struct load_command) <= limit; ci++) {
        const struct load_command *lc = (const struct load_command *)(buf + pos);
        if (lc->cmdsize < sizeof(struct load_command) || pos + lc->cmdsize > limit) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                if (slideOut) *slideOut = (int64_t)loadAddr - (int64_t)seg->vmaddr;
                if (textSizeOut) *textSizeOut = seg->vmsize;
            }
        } else if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            if (uuidOut) {
                char ustr[40];
                snprintf(ustr, sizeof(ustr),
                         "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                         uc->uuid[0], uc->uuid[1], uc->uuid[2], uc->uuid[3],
                         uc->uuid[4], uc->uuid[5], uc->uuid[6], uc->uuid[7],
                         uc->uuid[8], uc->uuid[9], uc->uuid[10], uc->uuid[11],
                         uc->uuid[12], uc->uuid[13], uc->uuid[14], uc->uuid[15]);
                *uuidOut = [NSString stringWithUTF8String:ustr];
            }
        }
        pos += lc->cmdsize;
    }
    if (heapBuf) free(heapBuf);
}

NSDictionary *IDHOopListImages(NSDictionary *arguments) {
    uint64_t pidVal = 0, limit = 200, offset = 0;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (arguments[@"limit"] != nil &&
        (!idh_oop_parse_u64(arguments[@"limit"], &limit) || limit < 1 || limit > 512))
        return idh_oop_err(@"invalid_arguments", @"limit must be in 1..512");
    if (arguments[@"offset"] != nil &&
        (!idh_oop_parse_u64(arguments[@"offset"], &offset) || offset > 2048))
        return idh_oop_err(@"invalid_arguments", @"offset must be in 0..2048");
    NSString *query = [arguments[@"query"] isKindOfClass:NSString.class] ? [arguments[@"query"] lowercaseString] : nil;

    pid_t pid = (pid_t)pidVal;
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;
    NSArray<NSDictionary *> *all = idh_oop_collect_images(task, 2048);

    NSMutableArray<NSDictionary *> *matched = [NSMutableArray array];
    for (NSDictionary *img in all) {
        if (query.length) {
            NSString *n = [img[@"name"] lowercaseString] ?: @"";
            NSString *p = [img[@"path"] lowercaseString] ?: @"";
            if (![n containsString:query] && ![p containsString:query]) continue;
        }
        [matched addObject:img];
    }
    NSMutableArray *out = [NSMutableArray array];
    NSUInteger startIdx = (NSUInteger)offset;
    for (NSUInteger i = startIdx; i < matched.count && out.count < limit; i++) {
        NSDictionary *img = matched[i];
        uint64_t loadU64 = [img[@"_loadU64"] unsignedLongLongValue];
        int64_t slide = 0;
        uint64_t textSize = 0;
        NSString *uuidStr = nil;
        idh_oop_inspect_macho_header(task, loadU64, &slide, &textSize, &uuidStr);
        NSString *slideStr = slide >= 0
            ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)slide]
            : [NSString stringWithFormat:@"-0x%llx", (unsigned long long)(-slide)];
        [out addObject:@{
            @"index": img[@"index"],
            @"main": img[@"main"],
            @"name": img[@"name"],
            @"path": img[@"path"],
            @"loadAddress": img[@"loadAddress"],
            @"slide": slideStr,
            @"text_size": @(textSize),
            @"textSize": @(textSize),
            @"uuid": uuidStr ?: (id)[NSNull null],
        }];
    }
    mach_port_deallocate(mach_task_self(), task);
    BOOL hasMore = (startIdx + out.count) < matched.count;
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"total": @(matched.count),
        @"totalImages": @(all.count),
        @"offset": @(offset),
        @"count": @(out.count),
        @"hasMore": @(hasMore),
        @"nextOffset": hasMore ? (id)@(startIdx + out.count) : (id)[NSNull null],
        @"images": out,
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
}

NSDictionary *IDHOopVmRegions(NSDictionary *arguments) {
    uint64_t pidVal = 0, minSize = 0, limit = 256, offset = 0;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (arguments[@"min_size"] != nil && !idh_oop_parse_u64(arguments[@"min_size"], &minSize))
        return idh_oop_err(@"invalid_arguments", @"invalid min_size");
    if (arguments[@"limit"] != nil &&
        (!idh_oop_parse_u64(arguments[@"limit"], &limit) || limit < 1 || limit > 512))
        return idh_oop_err(@"invalid_arguments", @"limit must be in 1..512");
    if (arguments[@"offset"] != nil &&
        (!idh_oop_parse_u64(arguments[@"offset"], &offset) || offset > 8192))
        return idh_oop_err(@"invalid_arguments", @"offset must be in 0..8192");

    pid_t pid = (pid_t)pidVal;
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    NSMutableArray *regions = [NSMutableArray array];
    mach_vm_address_t cur = 0;
    mach_vm_size_t regSize = 0;
    natural_t depth = 0;
    uint64_t totalRegions = 0;
    uint64_t matchedRegions = 0;
    while (totalRegions < 8192) {
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(task, &cur, &regSize, &depth,
                                                  (vm_region_recurse_info_t)&info, &count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) { depth++; continue; }
        mach_vm_address_t nextAddr = cur + regSize;
        if (nextAddr <= cur) break;
        totalRegions++;
        if (regSize >= minSize) {
            if (matchedRegions >= offset && regions.count < limit) {
                char perms[4] = {
                    (info.protection & VM_PROT_READ) ? 'r' : '-',
                    (info.protection & VM_PROT_WRITE) ? 'w' : '-',
                    (info.protection & VM_PROT_EXECUTE) ? 'x' : '-',
                    '\0'
                };
                [regions addObject:@{
                    @"start": [NSString stringWithFormat:@"0x%llx", (unsigned long long)cur],
                    @"end": [NSString stringWithFormat:@"0x%llx", (unsigned long long)nextAddr],
                    @"size": @(regSize),
                    @"perms": @(perms),
                    @"userTag": @(info.user_tag),
                }];
            }
            matchedRegions++;
        }
        cur = nextAddr;
    }
    mach_port_deallocate(mach_task_self(), task);
    BOOL hasMore = (offset + (uint64_t)regions.count) < matchedRegions;
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"total": @(matchedRegions),
        @"totalRegions": @(totalRegions),
        @"offset": @(offset),
        @"count": @(regions.count),
        @"hasMore": @(hasMore),
        @"nextOffset": hasMore ? (id)@(offset + (uint64_t)regions.count) : (id)[NSNull null],
        @"regions": regions,
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
}

// ---------------------------------------------------------------------------
// 3. oop_sample_threads
// ---------------------------------------------------------------------------
NSDictionary *IDHOopSampleThreads(NSDictionary *arguments) {
#if !(defined(__arm64__) || defined(__aarch64__))
    (void)arguments;
    return idh_oop_err(@"arm64_required", @"oop_sample_threads requires ARM64 host architecture");
#else
    uint64_t pidVal = 0, sampleCount = 10, intervalMs = 5;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (arguments[@"samples"] != nil &&
        (!idh_oop_parse_u64(arguments[@"samples"], &sampleCount) || sampleCount < 1 || sampleCount > 100))
        return idh_oop_err(@"invalid_arguments", @"samples must be in 1..100");
    if (arguments[@"interval_ms"] != nil &&
        (!idh_oop_parse_u64(arguments[@"interval_ms"], &intervalMs) || intervalMs < 1 || intervalMs > 100))
        return idh_oop_err(@"invalid_arguments", @"interval_ms must be in 1..100");

    pid_t pid = (pid_t)pidVal;
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    NSMutableDictionary<NSString *, NSNumber *> *pcHist = [NSMutableDictionary dictionary];
    NSMutableArray *lastThreads = [NSMutableArray array];

    for (uint64_t s = 0; s < sampleCount; s++) {
        thread_act_array_t threads = NULL;
        mach_msg_type_number_t tcount = 0;
        if (task_threads(task, &threads, &tcount) != KERN_SUCCESS || !threads) break;
        if (s == sampleCount - 1) [lastThreads removeAllObjects];

        for (mach_msg_type_number_t i = 0; i < tcount; i++) {
            thread_t th = threads[i];
            BOOL suspended = (thread_suspend(th) == KERN_SUCCESS);
            arm_thread_state64_t st;
            memset(&st, 0, sizeof(st));
            mach_msg_type_number_t stCnt = ARM_THREAD_STATE64_COUNT;
            kern_return_t kr = thread_get_state(th, ARM_THREAD_STATE64, (thread_state_t)&st, &stCnt);
            if (suspended) (void)thread_resume(th);
            if (kr == KERN_SUCCESS) {
                uint64_t pc = idh_oop_strip_pac((uint64_t)arm_thread_state64_get_pc(st));
                uint64_t lr = idh_oop_strip_pac((uint64_t)arm_thread_state64_get_lr(st));
                uint64_t sp = (uint64_t)arm_thread_state64_get_sp(st);
                NSString *pcHex = [NSString stringWithFormat:@"0x%llx", (unsigned long long)pc];
                pcHist[pcHex] = @([pcHist[pcHex] unsignedLongLongValue] + 1ULL);
                if (s == sampleCount - 1 && lastThreads.count < 64) {
                    [lastThreads addObject:@{
                        @"threadIndex": @(i),
                        @"pc": pcHex,
                        @"lr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)lr],
                        @"sp": [NSString stringWithFormat:@"0x%llx", (unsigned long long)sp],
                        @"x0": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.__x[0]],
                        @"x1": [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.__x[1]],
                    }];
                }
            }
            mach_port_deallocate(mach_task_self(), th);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)threads, tcount * sizeof(thread_t));
        if (s + 1 < sampleCount) usleep((useconds_t)(intervalMs * 1000ULL));
    }

    NSArray<NSDictionary *> *oopImages = idh_oop_collect_images(task, 1024);
    mach_port_deallocate(mach_task_self(), task);
    NSArray<NSString *> *sortedPcs = [pcHist keysSortedByValueUsingComparator:^NSComparisonResult(NSNumber *a, NSNumber *b) {
        return [b compare:a];
    }];
    NSMutableArray *hotPcs = [NSMutableArray array];
    for (NSUInteger i = 0; i < sortedPcs.count && i < 32; i++) {
        NSString *k = sortedPcs[i];
        uint64_t pcVal = strtoull(k.UTF8String, NULL, 16);
        NSMutableDictionary *entry = [@{@"pc": k, @"hits": pcHist[k]} mutableCopy];
        idh_oop_annotate_pc(pcVal, oopImages, entry);
        [hotPcs addObject:entry];
    }
    NSMutableArray *annotatedThreads = [NSMutableArray arrayWithCapacity:lastThreads.count];
    for (NSDictionary *th in lastThreads) {
        NSMutableDictionary *m = [th mutableCopy];
        uint64_t pcVal = strtoull([th[@"pc"] UTF8String], NULL, 16);
        idh_oop_annotate_pc(pcVal, oopImages, m);
        [annotatedThreads addObject:m];
    }
    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"samplesTaken": @(sampleCount),
        @"hotPcs": hotPcs,
        @"threads": annotatedThreads,
        @"agentContacted": @NO,
        @"mode": @"oop_mach",
    };
#endif
}

static void idh_oop_release_exc_port(mach_port_t port, BOOL hasSendRight) {
    if (port == MACH_PORT_NULL) return;
    if (hasSendRight) (void)mach_port_deallocate(mach_task_self(), port);
    (void)mach_port_mod_refs(mach_task_self(), port, MACH_PORT_RIGHT_RECEIVE, -1);
}

static pthread_mutex_t g_oop_hw_watch_lock = PTHREAD_MUTEX_INITIALIZER;

static uint64_t idh_oop_thread_key(thread_t threadPort) {
    thread_identifier_info_data_t ident;
    memset(&ident, 0, sizeof(ident));
    mach_msg_type_number_t cnt = THREAD_IDENTIFIER_INFO_COUNT;
    if (thread_info(threadPort, THREAD_IDENTIFIER_INFO, (thread_info_t)&ident, &cnt) == KERN_SUCCESS &&
        ident.thread_id != 0) {
        return ident.thread_id;
    }
    return (uint64_t)threadPort;
}

static kern_return_t idh_oop_apply_debug_state(thread_t thread, const arm_debug_state64_t *clearDbg, const arm_debug_state64_t *nextDbg) {
    // On XNU ARM64, mutating thread->machine.DebugData in place leaves cpu_data->cpu_user_debug
    // pointing to the same struct, so returning to the same core skips arm_debug_set()!
    // Setting an all-zero state first frees DebugData (NULL), guaranteeing a hardware reload.
    (void)thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)clearDbg, ARM_DEBUG_STATE64_COUNT);
    if (nextDbg == clearDbg) return KERN_SUCCESS;
    return thread_set_state(thread, ARM_DEBUG_STATE64, (thread_state_t)nextDbg, ARM_DEBUG_STATE64_COUNT);
}

// ---------------------------------------------------------------------------
// 4. oop_hw_watch (Out-of-process ARM64 hardware BP/WP via ARM_DEBUG_STATE64)
// ---------------------------------------------------------------------------
NSDictionary *IDHOopHwWatch(NSDictionary *arguments) {
#if !(defined(__arm64__) || defined(__aarch64__))
    (void)arguments;
    return idh_oop_err(@"arm64_required", @"oop_hw_watch requires ARM64 host architecture");
#else
    uint64_t pidVal = 0, rawAddr = 0, width = 4, maxHits = 8, durationMs = 2000;
    if (!idh_oop_parse_u64(arguments[@"pid"], &pidVal) || pidVal < 2 || pidVal > INT32_MAX)
        return idh_oop_err(@"invalid_arguments", @"valid pid >= 2 required");
    if (!idh_oop_parse_u64(arguments[@"addr"], &rawAddr) || rawAddr == 0)
        return idh_oop_err(@"invalid_arguments", @"valid non-zero addr required");
    NSString *mode = [arguments[@"mode"] isKindOfClass:NSString.class] ? arguments[@"mode"] : @"x";
    if (![@[@"x", @"r", @"w", @"rw"] containsObject:mode])
        return idh_oop_err(@"invalid_arguments", @"mode must be x|r|w|rw");
    if (arguments[@"width"] != nil &&
        (!idh_oop_parse_u64(arguments[@"width"], &width) || !(width == 1 || width == 2 || width == 4 || width == 8)))
        return idh_oop_err(@"invalid_arguments", @"width must be 1|2|4|8");
    if ([mode isEqualToString:@"x"] && width != 4)
        return idh_oop_err(@"invalid_arguments", @"mode=x requires width=4");
    if (arguments[@"max_hits"] != nil &&
        (!idh_oop_parse_u64(arguments[@"max_hits"], &maxHits) || maxHits < 1 || maxHits > 128))
        return idh_oop_err(@"invalid_arguments", @"max_hits must be in 1..128");
    if (arguments[@"duration_ms"] != nil &&
        (!idh_oop_parse_u64(arguments[@"duration_ms"], &durationMs) || durationMs < 50 || durationMs > 10000))
        return idh_oop_err(@"invalid_arguments", @"duration_ms must be in 50..10000");
    BOOL fullRegs = [arguments[@"full_regs"] isKindOfClass:NSNumber.class] && [arguments[@"full_regs"] boolValue];
    BOOL captureSimd = [arguments[@"capture_simd"] isKindOfClass:NSNumber.class] && [arguments[@"capture_simd"] boolValue];
    uint64_t memSize = 0, stackBytes = 0;
    if (arguments[@"mem_size"] != nil &&
        (!idh_oop_parse_u64(arguments[@"mem_size"], &memSize) || memSize > 256))
        return idh_oop_err(@"invalid_arguments", @"mem_size must be in 0..256");
    if (arguments[@"stack_bytes"] != nil &&
        (!idh_oop_parse_u64(arguments[@"stack_bytes"], &stackBytes) || stackBytes > 32768))
        return idh_oop_err(@"invalid_arguments", @"stack_bytes must be in 0..32768");

    pid_t pid = (pid_t)pidVal;
    uint64_t cleanAddr = idh_oop_strip_pac(rawAddr);
    if ((cleanAddr % width) != 0)
        return idh_oop_err(@"invalid_arguments", @"addr must be aligned to width");

    pthread_mutex_lock(&g_oop_hw_watch_lock);
    @try {
    mach_port_t task = MACH_PORT_NULL;
    NSDictionary *err = nil;
    if (idh_oop_acquire_task(pid, &task, &err) != KERN_SUCCESS) return err;

    // Allocate dedicated Mach exception port
    mach_port_t excPort = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &excPort);
    if (kr != KERN_SUCCESS) {
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"exc_port_alloc_failed", [NSString stringWithUTF8String:mach_error_string(kr)]);
    }
    kr = mach_port_insert_right(mach_task_self(), excPort, excPort, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        idh_oop_release_exc_port(excPort, NO);
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"exc_port_right_failed", [NSString stringWithUTF8String:mach_error_string(kr)]);
    }

    // Save old task breakpoint exception ports and install ours
    exception_mask_t oldMasks[EXC_TYPES_COUNT];
    mach_port_t oldPorts[EXC_TYPES_COUNT];
    exception_behavior_t oldBehaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t oldFlavors[EXC_TYPES_COUNT];
    mach_msg_type_number_t oldCount = EXC_TYPES_COUNT;

    kr = task_swap_exception_ports(
        task, EXC_MASK_BREAKPOINT, excPort,
        (exception_behavior_t)(EXCEPTION_DEFAULT | MACH_EXCEPTION_CODES),
        ARM_THREAD_STATE64,
        oldMasks, &oldCount, oldPorts, oldBehaviors, oldFlavors);
    if (kr != KERN_SUCCESS) {
        idh_oop_release_exc_port(excPort, YES);
        mach_port_deallocate(mach_task_self(), task);
        return idh_oop_err(@"swap_exception_ports_failed", [NSString stringWithUTF8String:mach_error_string(kr)]);
    }

    // Configure ARM64 hardware breakpoint (BVR0/BCR0) or watchpoint (WVR0/WCR0) on all target threads
    arm_debug_state64_t armedDbg, stepDbg, clearDbg;
    memset(&armedDbg, 0, sizeof(armedDbg));
    memset(&stepDbg, 0, sizeof(stepDbg));
    memset(&clearDbg, 0, sizeof(clearDbg));
    stepDbg.__mdscr_el1 = 1ULL; // MDSCR_EL1.SS = 1 for single-step re-arm (IDH-04)
    BOOL isExecWatch = [mode isEqualToString:@"x"];
    if (isExecWatch) {
        armedDbg.__bvr[0] = cleanAddr & ~3ULL;
        armedDbg.__bcr[0] = (0xFULL << 5) | (0x2ULL << 1) | 0x1ULL;
    } else {
        uint64_t lsc = [mode isEqualToString:@"r"] ? 1ULL : ([mode isEqualToString:@"w"] ? 2ULL : 3ULL);
        uint64_t bas = ((1ULL << width) - 1ULL) << (cleanAddr & 7ULL);
        armedDbg.__wvr[0] = cleanAddr & ~7ULL;
        armedDbg.__wcr[0] = ((bas & 0xFFULL) << 5) | (lsc << 3) | (0x2ULL << 1) | 0x1ULL;
    }

    thread_act_array_t initThreads = NULL;
    mach_msg_type_number_t initCount = 0;
    NSUInteger armedThreadCount = 0;
    if (task_threads(task, &initThreads, &initCount) == KERN_SUCCESS && initThreads) {
        for (mach_msg_type_number_t i = 0; i < initCount; i++) {
            if (thread_set_state(initThreads[i], ARM_DEBUG_STATE64, (thread_state_t)&armedDbg, ARM_DEBUG_STATE64_COUNT) == KERN_SUCCESS)
                armedThreadCount++;
            mach_port_deallocate(mach_task_self(), initThreads[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)initThreads, initCount * sizeof(thread_t));
    }

    NSMutableArray *hits = [NSMutableArray array];
    NSMutableArray *forwardedSamples = [NSMutableArray array];
    NSMutableSet<NSNumber *> *steppingThreads = [NSMutableSet set];
    uint8_t *stackScratch = stackBytes > 0 ? (uint8_t *)malloc((size_t)stackBytes) : NULL;
    NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + ((double)durationMs / 1000.0);
    NSUInteger forwardedOther = 0;

#pragma pack(push, 4)
    typedef struct {
        mach_msg_header_t head;
        mach_msg_body_t msgh_body;
        mach_msg_port_descriptor_t thread;
        mach_msg_port_descriptor_t task_port;
        NDR_record_t ndr;
        exception_type_t exception;
        mach_msg_type_number_t codeCnt;
        int64_t code[2];
        uint8_t pad[128];
    } idh_exc_req_t;

    typedef struct {
        mach_msg_header_t head;
        NDR_record_t ndr;
        kern_return_t retCode;
    } idh_exc_rep_t;
#pragma pack(pop)
    _Static_assert(offsetof(idh_exc_req_t, code) == 68, "mach_exc MIG layout");

    while (hits.count < maxHits) {
        NSTimeInterval rem = deadline - NSProcessInfo.processInfo.systemUptime;
        if (rem <= 0) break;
        mach_msg_timeout_t waitMs = (mach_msg_timeout_t)fmax(1.0, fmin(rem * 1000.0, 200.0));
        idh_exc_req_t req;
        memset(&req, 0, sizeof(req));
        kern_return_t mr = mach_msg(
            &req.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
            (mach_msg_size_t)sizeof(req), excPort, waitMs, MACH_PORT_NULL);
        if (mr == MACH_RCV_TIMED_OUT) continue;
        if (mr != KERN_SUCCESS) break;

        thread_t hitThread = req.thread.name;
        kern_return_t replyCode = KERN_SUCCESS;
        if (hitThread != MACH_PORT_NULL) {
            NSNumber *thKey = @(idh_oop_thread_key(hitThread));
            BOOL isSwStep = (req.code[0] == EXC_ARM_BREAKPOINT && req.code[1] == 0);
            if ([steppingThreads containsObject:thKey]) {
                if (isSwStep) {
                    [steppingThreads removeObject:thKey];
                    (void)idh_oop_apply_debug_state(hitThread, &clearDbg,
                                                    hits.count < maxHits ? &armedDbg : &clearDbg);
                } else {
                    // Stale HW BP/WP before XNU reloaded hardware debug regs; keep stepping without double-counting.
                    if (idh_oop_apply_debug_state(hitThread, &clearDbg, &stepDbg) != KERN_SUCCESS) {
                        [steppingThreads removeObject:thKey];
                        (void)idh_oop_apply_debug_state(hitThread, &clearDbg, &clearDbg);
                    }
                }
            } else if (isSwStep) {
                // Defensive: never crash target app with KERN_FAILURE on a stray SW single-step exception.
                (void)idh_oop_apply_debug_state(hitThread, &clearDbg,
                                                hits.count < maxHits ? &armedDbg : &clearDbg);
            } else {
                arm_thread_state64_t st;
                memset(&st, 0, sizeof(st));
                mach_msg_type_number_t stCnt = ARM_THREAD_STATE64_COUNT;
                BOOL gotState = (thread_get_state(hitThread, ARM_THREAD_STATE64, (thread_state_t)&st, &stCnt) == KERN_SUCCESS);
                uint64_t pc = gotState ? idh_oop_strip_pac((uint64_t)arm_thread_state64_get_pc(st)) : 0;
                uint64_t faultAddr = idh_oop_strip_pac((uint64_t)req.code[1]);
                BOOL isOurHit = NO;
                if (isExecWatch) {
                    isOurHit = (pc == (cleanAddr & ~3ULL)) || (faultAddr == (cleanAddr & ~3ULL));
                } else {
                    uint64_t lo = cleanAddr & ~7ULL;
                    isOurHit = (faultAddr >= lo && faultAddr < lo + 8ULL) || (req.code[0] == EXC_ARM_DA_DEBUG);
                }
                if (!isOurHit) {
                    forwardedOther++;
                    if (forwardedSamples.count < 4) {
                        [forwardedSamples addObject:@{
                            @"threadId": thKey,
                            @"threadPort": @(hitThread),
                            @"pc": [NSString stringWithFormat:@"0x%llx", (unsigned long long)pc],
                            @"cpsr": [NSString stringWithFormat:@"0x%x", (unsigned)(gotState ? st.__cpsr : 0)],
                            @"excCode0": @(req.code[0]),
                            @"excCode1": [NSString stringWithFormat:@"0x%llx", (unsigned long long)req.code[1]],
                            @"gotState": @(gotState),
                        }];
                    }
                    replyCode = KERN_FAILURE;
                } else {
                    if (gotState) {
                        uint64_t lr = idh_oop_strip_pac((uint64_t)arm_thread_state64_get_lr(st));
                        uint64_t sp = (uint64_t)arm_thread_state64_get_sp(st);
                        uint64_t fp = (uint64_t)arm_thread_state64_get_fp(st);
                        NSMutableDictionary *rec = [@{
                            @"threadPort": @(hitThread),
                            @"threadId": thKey,
                            @"pc": [NSString stringWithFormat:@"0x%llx", (unsigned long long)pc],
                            @"lr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)lr],
                            @"sp": [NSString stringWithFormat:@"0x%llx", (unsigned long long)sp],
                            @"fp": [NSString stringWithFormat:@"0x%llx", (unsigned long long)fp],
                            @"cpsr": [NSString stringWithFormat:@"0x%x", (unsigned)st.__cpsr],
                            @"excCode0": @(req.code[0]),
                            @"excCode1": [NSString stringWithFormat:@"0x%llx", (unsigned long long)req.code[1]],
                        } mutableCopy];
                        int maxReg = fullRegs ? 29 : 9;
                        for (int ri = 0; ri < maxReg; ri++) {
                            rec[[NSString stringWithFormat:@"x%d", ri]] =
                                [NSString stringWithFormat:@"0x%llx", (unsigned long long)st.__x[ri]];
                        }
                        if (memSize > 0) {
                            uint8_t mbuf[256];
                            mach_vm_size_t mgot = 0;
                            if (mach_vm_read_overwrite(task, cleanAddr, memSize,
                                                       (mach_vm_address_t)(uintptr_t)mbuf, &mgot) == KERN_SUCCESS && mgot > 0) {
                                rec[@"memHex"] = idh_oop_hex(mbuf, (size_t)mgot);
                            }
                        }
                        if (stackBytes > 0 && stackScratch && sp >= 0x10000ULL) {
                            mach_vm_size_t sgot = 0;
                            if (mach_vm_read_overwrite(task, (mach_vm_address_t)sp, (mach_vm_size_t)stackBytes,
                                                       (mach_vm_address_t)(uintptr_t)stackScratch, &sgot) == KERN_SUCCESS && sgot > 0) {
                                NSData *sdata = [NSData dataWithBytes:stackScratch length:(NSUInteger)sgot];
                                rec[@"stack"] = @{
                                    @"address": [NSString stringWithFormat:@"0x%llx", (unsigned long long)sp],
                                    @"requested": @(stackBytes),
                                    @"got": @(sgot),
                                    @"base64": [sdata base64EncodedStringWithOptions:0] ?: @"",
                                };
                            }
                        }
                        if (captureSimd) {
                            arm_neon_state64_t neon;
                            memset(&neon, 0, sizeof(neon));
                            mach_msg_type_number_t neonCnt = ARM_NEON_STATE64_COUNT;
                            if (thread_get_state(hitThread, ARM_NEON_STATE64, (thread_state_t)&neon, &neonCnt) == KERN_SUCCESS) {
                                NSMutableArray *qArr = [NSMutableArray arrayWithCapacity:32];
                                for (int qi = 0; qi < 32; qi++) {
                                    uint64_t hi = (uint64_t)(neon.__v[qi] >> 64);
                                    uint64_t lo = (uint64_t)(neon.__v[qi]);
                                    [qArr addObject:[NSString stringWithFormat:@"%016llx%016llx",
                                                     (unsigned long long)hi, (unsigned long long)lo]];
                                }
                                rec[@"simd"] = @{
                                    @"q0_q31": qArr,
                                    @"fpcr": [NSString stringWithFormat:@"0x%x", (unsigned)neon.__fpcr],
                                    @"fpsr": [NSString stringWithFormat:@"0x%x", (unsigned)neon.__fpsr],
                                };
                            }
                        }
                        [hits addObject:rec];
                    }
                    if (hits.count < maxHits) {
                        if (idh_oop_apply_debug_state(hitThread, &clearDbg, &stepDbg) == KERN_SUCCESS) {
                            [steppingThreads addObject:thKey];
                        } else {
                            (void)idh_oop_apply_debug_state(hitThread, &clearDbg, &clearDbg);
                        }
                    } else {
                        (void)idh_oop_apply_debug_state(hitThread, &clearDbg, &clearDbg);
                    }
                }
            }
        }

        idh_exc_rep_t rep;
        memset(&rep, 0, sizeof(rep));
        rep.head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(req.head.msgh_bits), 0);
        rep.head.msgh_size = (mach_msg_size_t)sizeof(rep);
        rep.head.msgh_remote_port = req.head.msgh_remote_port;
        rep.head.msgh_local_port = MACH_PORT_NULL;
        rep.head.msgh_id = req.head.msgh_id + 100;
        rep.ndr = NDR_record;
        rep.retCode = replyCode;
        (void)mach_msg(&rep.head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, rep.head.msgh_size, 0, MACH_PORT_NULL, 50, MACH_PORT_NULL);

        if (req.thread.name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), req.thread.name);
        if (req.task_port.name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), req.task_port.name);
    }

    // 1) Clear ARM_DEBUG_STATE64 on all live threads and restore old exception ports FIRST.
    thread_act_array_t endThreads = NULL;
    mach_msg_type_number_t endCount = 0;
    if (task_threads(task, &endThreads, &endCount) == KERN_SUCCESS && endThreads) {
        for (mach_msg_type_number_t i = 0; i < endCount; i++) {
            (void)thread_set_state(endThreads[i], ARM_DEBUG_STATE64, (thread_state_t)&clearDbg, ARM_DEBUG_STATE64_COUNT);
            mach_port_deallocate(mach_task_self(), endThreads[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)endThreads, endCount * sizeof(thread_t));
    }
    if (oldCount == 0) {
        (void)task_set_exception_ports(task, EXC_MASK_BREAKPOINT, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
    } else {
        for (mach_msg_type_number_t i = 0; i < oldCount; i++) {
            if (oldMasks[i] != 0) {
                (void)task_set_exception_ports(task, oldMasks[i], oldPorts[i], oldBehaviors[i], oldFlavors[i]);
            }
            if (oldPorts[i] != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), oldPorts[i]);
        }
    }
    // 2) Non-blocking drain of all queued exception messages BEFORE releasing excPort (prevents EXC_CRASH).
    for (int drain = 0; drain < 256; drain++) {
        idh_exc_req_t dreq;
        memset(&dreq, 0, sizeof(dreq));
        kern_return_t dmr = mach_msg(
            &dreq.head, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0,
            (mach_msg_size_t)sizeof(dreq), excPort, 0, MACH_PORT_NULL);
        if (dmr != KERN_SUCCESS) break;
        if (dreq.thread.name != MACH_PORT_NULL) {
            (void)thread_set_state(dreq.thread.name, ARM_DEBUG_STATE64, (thread_state_t)&clearDbg, ARM_DEBUG_STATE64_COUNT);
        }
        idh_exc_rep_t drep;
        memset(&drep, 0, sizeof(drep));
        drep.head.msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REMOTE(dreq.head.msgh_bits), 0);
        drep.head.msgh_size = (mach_msg_size_t)sizeof(drep);
        drep.head.msgh_remote_port = dreq.head.msgh_remote_port;
        drep.head.msgh_local_port = MACH_PORT_NULL;
        drep.head.msgh_id = dreq.head.msgh_id + 100;
        drep.ndr = NDR_record;
        drep.retCode = KERN_SUCCESS;
        (void)mach_msg(&drep.head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, drep.head.msgh_size, 0, MACH_PORT_NULL, 50, MACH_PORT_NULL);
        if (dreq.thread.name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), dreq.thread.name);
        if (dreq.task_port.name != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), dreq.task_port.name);
    }
    if (stackScratch) free(stackScratch);
    idh_oop_release_exc_port(excPort, YES);
    mach_port_deallocate(mach_task_self(), task);

    return @{
        @"ok": @YES,
        @"pid": @(pid),
        @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)cleanAddr],
        @"mode": mode,
        @"width": @(width),
        @"armedThreads": @(armedThreadCount),
        @"hitCount": @(hits.count),
        @"forwardedOther": @(forwardedOther),
        @"forwardedSamples": forwardedSamples,
        @"hits": hits,
        @"agentContacted": @NO,
        @"backend": @"oop_mach_hw_debug",
    };
    } @finally {
        pthread_mutex_unlock(&g_oop_hw_watch_lock);
    }
#endif
}

// ---------------------------------------------------------------------------
// 5. Zero-invasion passive offline-bundle injection diagnosis
//    (Read-only KERN_PROCARGS2 + on-disk Mach-O __RESTRICT + Choicy prefs;
//     never calls task_for_pid, never mutates target process or breaks JB hiding.)
// ---------------------------------------------------------------------------

static NSString *idh_diag_bootstrap_root(void) {
    Dl_info info = {0};
    if (dladdr((const void *)&idh_diag_bootstrap_root, &info) == 0 || !info.dli_fname) return nil;
    NSString *path = [NSString stringWithUTF8String:info.dli_fname];
    if (!path.length) return nil;
    NSRange marker = [path rangeOfString:@"/usr/lib/IOSDecryptHub/"];
    if (marker.location == NSNotFound) return nil;
    NSString *root = [path substringToIndex:marker.location];
    return root.length ? root : @"/";
}

NSDictionary *IDHOopParseProcArgs2Env(const uint8_t *buf, size_t len) {
    if (!buf || len < sizeof(int32_t) + 2) return nil;
    int32_t argc = 0;
    memcpy(&argc, buf, sizeof(argc));
    if (argc < 0 || argc > 4096) return nil;

    const char *cur = (const char *)(buf + sizeof(int32_t));
    const char *end = (const char *)(buf + len);

    // 1. exec_path (NUL-terminated)
    const char *execStart = cur;
    while (cur < end && *cur != '\0') cur++;
    if (cur >= end || cur == execStart) return nil;
    NSString *execPath = [[NSString alloc] initWithBytes:execStart
                                                  length:(NSUInteger)(cur - execStart)
                                                encoding:NSUTF8StringEncoding];
    if (!execPath.length) {
        execPath = [[NSString alloc] initWithBytes:execStart
                                            length:(NSUInteger)(cur - execStart)
                                          encoding:NSISOLatin1StringEncoding];
    }
    if (!execPath.length) return nil;

    // 2. Skip NUL padding between exec_path and argv[0]
    while (cur < end && *cur == '\0') cur++;

    // 3. Skip argc argv strings
    for (int32_t i = 0; i < argc && cur < end; i++) {
        while (cur < end && *cur != '\0') cur++;
        if (cur < end) cur++;
    }

    // 4. Scan envp strings (extract only injection/prewarm flags & dylib basenames; never expose secrets)
    BOOL dyldInsertPresent = NO;
    BOOL systemhookEnvPresent = NO;
    BOOL safeModeEnv = NO;
    BOOL activePrewarm = NO;
    NSMutableArray<NSString *> *insertBasenames = [NSMutableArray array];

    while (cur < end) {
        while (cur < end && *cur == '\0') cur++;
        if (cur >= end) break;
        const char *entry = cur;
        while (cur < end && *cur != '\0') cur++;
        size_t entryLen = (size_t)(cur - entry);
        if (entryLen == 0) continue;

        if (entryLen >= 22 && memcmp(entry, "DYLD_INSERT_LIBRARIES=", 22) == 0) {
            dyldInsertPresent = YES;
            NSString *val = [[NSString alloc] initWithBytes:(entry + 22)
                                                     length:(NSUInteger)(entryLen - 22)
                                                   encoding:NSUTF8StringEncoding];
            if (val.length) {
                NSString *lower = val.lowercaseString;
                if ([lower containsString:@"systemhook"] ||
                    [lower containsString:@"tweakinject"] ||
                    [lower containsString:@"ellekit"] ||
                    [lower containsString:@"mobilesubstrate"] ||
                    [lower containsString:@"substitute"] ||
                    [lower containsString:@"iosdecrypthub"]) {
                    systemhookEnvPresent = YES;
                }
                for (NSString *part in [val componentsSeparatedByString:@":"]) {
                    NSString *base = part.lastPathComponent;
                    if (base.length && insertBasenames.count < 8 && ![insertBasenames containsObject:base]) {
                        [insertBasenames addObject:base];
                    }
                }
            }
        } else if ((entryLen == 11 && memcmp(entry, "_SafeMode=1", 11) == 0) ||
                   (entryLen == 13 && memcmp(entry, "_MSSafeMode=1", 13) == 0)) {
            safeModeEnv = YES;
        } else if (entryLen == 15 && memcmp(entry, "ActivePrewarm=1", 15) == 0) {
            activePrewarm = YES;
        }
    }

    return @{
        @"execPath": execPath,
        @"dyldInsertPresent": @(dyldInsertPresent),
        @"systemhookEnvPresent": @(systemhookEnvPresent),
        @"dyldInsertBasenames": insertBasenames,
        @"safeModeEnv": @(safeModeEnv),
        @"activePrewarm": @(activePrewarm),
    };
}

static BOOL idh_diag_macho_buf_has_restrict(const uint8_t *buf, size_t len) {
    if (!buf || len < sizeof(struct mach_header_64)) return NO;
    struct mach_header_64 mh;
    memcpy(&mh, buf, sizeof(mh));
    if (mh.magic != MH_MAGIC_64) return NO;

    size_t pos = sizeof(struct mach_header_64);
    size_t end = pos + (size_t)mh.sizeofcmds;
    if (end > len) end = len;

    uint32_t maxCmds = mh.ncmds < 2048u ? mh.ncmds : 2048u;
    for (uint32_t i = 0; i < maxCmds && pos + sizeof(struct load_command) <= end; i++) {
        struct load_command lc;
        memcpy(&lc, buf + pos, sizeof(lc));
        if (lc.cmdsize < sizeof(struct load_command) || lc.cmdsize > end - pos) break;
        if (lc.cmd == LC_SEGMENT_64 && lc.cmdsize >= sizeof(struct segment_command_64)) {
            struct segment_command_64 seg;
            memcpy(&seg, buf + pos, sizeof(seg));
            if (strncmp(seg.segname, "__RESTRICT", 16) == 0) return YES;
        }
        pos += lc.cmdsize;
    }
    return NO;
}

BOOL IDHOopBinaryHasRestrictSegment(NSString *execPath) {
    if (![execPath isKindOfClass:NSString.class] || !execPath.length) return NO;
    int fd = open(execPath.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) fd = open(execPath.fileSystemRepresentation, O_RDONLY);
    if (fd < 0) return NO;

    uint8_t head[4096];
    ssize_t n = pread(fd, head, sizeof(head), 0);
    if (n < (ssize_t)sizeof(uint32_t)) {
        close(fd);
        return NO;
    }

    uint32_t magic = 0;
    memcpy(&magic, head, sizeof(magic));
    off_t sliceOffset = 0;

    if (magic == FAT_MAGIC || magic == FAT_CIGAM) {
        BOOL swap = (magic == FAT_CIGAM);
        if ((size_t)n >= sizeof(struct fat_header)) {
            struct fat_header fh;
            memcpy(&fh, head, sizeof(fh));
            uint32_t nfat = swap ? OSSwapBigToHostInt32(fh.nfat_arch) : fh.nfat_arch;
            if (nfat > 16u) nfat = 16u;
            BOOL foundArm64 = NO;
            for (uint32_t i = 0; i < nfat; i++) {
                size_t off = sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch);
                if (off + sizeof(struct fat_arch) > (size_t)n) break;
                struct fat_arch fa;
                memcpy(&fa, head + off, sizeof(fa));
                cpu_type_t ct = (cpu_type_t)(swap ? OSSwapBigToHostInt32((uint32_t)fa.cputype) : (uint32_t)fa.cputype);
                uint32_t foff = swap ? OSSwapBigToHostInt32(fa.offset) : fa.offset;
                if (i == 0) sliceOffset = (off_t)foff;
                if (ct == CPU_TYPE_ARM64) {
                    sliceOffset = (off_t)foff;
                    foundArm64 = YES;
                    break;
                }
            }
            (void)foundArm64;
        }
    } else if (magic == FAT_MAGIC_64 || magic == FAT_CIGAM_64) {
        BOOL swap = (magic == FAT_CIGAM_64);
        if ((size_t)n >= sizeof(struct fat_header)) {
            struct fat_header fh;
            memcpy(&fh, head, sizeof(fh));
            uint32_t nfat = swap ? OSSwapBigToHostInt32(fh.nfat_arch) : fh.nfat_arch;
            if (nfat > 16u) nfat = 16u;
            for (uint32_t i = 0; i < nfat; i++) {
                size_t off = sizeof(struct fat_header) + (size_t)i * sizeof(struct fat_arch_64);
                if (off + sizeof(struct fat_arch_64) > (size_t)n) break;
                struct fat_arch_64 fa;
                memcpy(&fa, head + off, sizeof(fa));
                cpu_type_t ct = (cpu_type_t)(swap ? OSSwapBigToHostInt32((uint32_t)fa.cputype) : (uint32_t)fa.cputype);
                uint64_t foff = swap ? OSSwapBigToHostInt64(fa.offset) : fa.offset;
                if (i == 0) sliceOffset = (off_t)foff;
                if (ct == CPU_TYPE_ARM64) {
                    sliceOffset = (off_t)foff;
                    break;
                }
            }
        }
    } else if (magic != MH_MAGIC_64) {
        close(fd);
        return NO;
    }

    uint8_t *cmdBuf = (uint8_t *)malloc(65536);
    if (!cmdBuf) {
        close(fd);
        return NO;
    }
    ssize_t got = pread(fd, cmdBuf, 65536, sliceOffset);
    close(fd);

    BOOL restricted = (got > 0) ? idh_diag_macho_buf_has_restrict(cmdBuf, (size_t)got) : NO;
    free(cmdBuf);
    return restricted;
}

NSDictionary *IDHOopCheckChoicyPrefs(NSString *bundle, NSString *prefsPath) {
    if (![bundle isKindOfClass:NSString.class] || !bundle.length) {
        return @{@"choicyTweakDisabled": @NO, @"choicyLoaderBlocked": @NO};
    }
    NSDictionary *prefs = nil;
    if (prefsPath.length) {
        prefs = [NSDictionary dictionaryWithContentsOfFile:prefsPath];
    } else {
        NSMutableArray<NSString *> *candidates = [NSMutableArray array];
#if IDH_ROOT_HIDE
        NSString *jbRoot = idh_diag_bootstrap_root();
        if (jbRoot.length > 1) {
            [candidates addObject:[jbRoot stringByAppendingPathComponent:@"var/mobile/Library/Preferences/com.opa334.choicyprefs.plist"]];
        }
#else
        [candidates addObject:@"/var/jb/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist"];
#endif
        [candidates addObject:@"/var/mobile/Library/Preferences/com.opa334.choicyprefs.plist"];
        for (NSString *cand in candidates) {
            NSDictionary *loaded = [NSDictionary dictionaryWithContentsOfFile:cand];
            if ([loaded isKindOfClass:NSDictionary.class]) {
                prefs = loaded;
                break;
            }
        }
    }
    if (![prefs isKindOfClass:NSDictionary.class]) {
        return @{@"choicyTweakDisabled": @NO, @"choicyLoaderBlocked": @NO};
    }
    NSDictionary *appSettings = [prefs[@"appSettings"] isKindOfClass:NSDictionary.class] ? prefs[@"appSettings"] : nil;
    NSDictionary *entry = [appSettings[bundle] isKindOfClass:NSDictionary.class] ? appSettings[bundle] : nil;
    if (!entry) {
        return @{@"choicyTweakDisabled": @NO, @"choicyLoaderBlocked": @NO};
    }
    BOOL tweakDisabled = [entry[@"tweakInjectionDisabled"] isKindOfClass:NSNumber.class] && [entry[@"tweakInjectionDisabled"] boolValue];
    BOOL loaderBlocked = NO;
    if (!tweakDisabled &&
        [entry[@"customTweakConfigurationEnabled"] isKindOfClass:NSNumber.class] &&
        [entry[@"customTweakConfigurationEnabled"] boolValue]) {
        NSInteger allowDeny = [entry[@"allowDeny"] isKindOfClass:NSNumber.class] ? [entry[@"allowDeny"] integerValue] : 0;
        NSArray *wl = [entry[@"customTweakWhitelist"] isKindOfClass:NSArray.class] ? entry[@"customTweakWhitelist"] : nil;
        NSArray *bl = [entry[@"customTweakBlacklist"] isKindOfClass:NSArray.class] ? entry[@"customTweakBlacklist"] : nil;
        if (allowDeny == 1) {
            BOOL found = NO;
            for (id item in wl) {
                if ([item isKindOfClass:NSString.class] && [[(NSString *)item lowercaseString] containsString:@"iosdecrypthubloader"]) {
                    found = YES;
                    break;
                }
            }
            if (!found) loaderBlocked = YES;
        } else if (allowDeny == 2) {
            for (id item in bl) {
                if ([item isKindOfClass:NSString.class] && [[(NSString *)item lowercaseString] containsString:@"iosdecrypthubloader"]) {
                    loaderBlocked = YES;
                    break;
                }
            }
        }
    }
    return @{@"choicyTweakDisabled": @(tweakDisabled), @"choicyLoaderBlocked": @(loaderBlocked)};
}

static NSArray<NSString *> *idh_diag_detect_hiding_tweaks(void) {
    NSMutableArray<NSString *> *found = [NSMutableArray array];
    NSMutableArray<NSString *> *dirs = [NSMutableArray array];
    NSString *root = idh_diag_bootstrap_root();
    if (root.length > 1) {
        [dirs addObject:[root stringByAppendingPathComponent:@"Library/MobileSubstrate/DynamicLibraries"]];
        [dirs addObject:[root stringByAppendingPathComponent:@"usr/lib/TweakInject"]];
    }
    [dirs addObject:@"/var/jb/Library/MobileSubstrate/DynamicLibraries"];
    [dirs addObject:@"/var/jb/usr/lib/TweakInject"];
    [dirs addObject:@"/Library/MobileSubstrate/DynamicLibraries"];

    static NSArray<NSArray<NSString *> *> *patterns;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        patterns = @[
            @[@"choicy", @"Choicy"],
            @[@"shadow", @"Shadow"],
            @[@"abypass", @"A-Bypass"],
            @[@"a-bypass", @"A-Bypass"],
            @[@"flyjb", @"FlyJB"],
            @[@"vnodebypass", @"vnodebypass"],
            @[@"hefestus", @"Hefestus"],
            @[@"liberty", @"Liberty"],
            @[@"kernbypass", @"KernBypass"],
            @[@"hidejb", @"HideJB"],
            @[@"tweaksmanager", @"TweakManager"],
        ];
    });

    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableSet<NSString *> *seenDirs = [NSMutableSet set];
    for (NSString *dir in dirs) {
        NSString *real = [dir stringByResolvingSymlinksInPath];
        if (!real.length || [seenDirs containsObject:real]) continue;
        [seenDirs addObject:real];
        NSArray<NSString *> *files = [fm contentsOfDirectoryAtPath:real error:nil];
        for (NSString *name in files) {
            if (![name.pathExtension.lowercaseString isEqualToString:@"dylib"]) continue;
            NSString *lower = name.lowercaseString;
            for (NSArray<NSString *> *pair in patterns) {
                if ([lower containsString:pair[0]] && ![found containsObject:pair[1]]) {
                    [found addObject:pair[1]];
                }
            }
        }
    }
    return found;
}

static NSString *idh_diag_find_exec_for_bundle(NSString *bundle) {
    if (![bundle isKindOfClass:NSString.class] || !bundle.length) return nil;
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray<NSString *> *bases = [NSMutableArray arrayWithObject:@"/var/containers/Bundle/Application"];
    NSString *root = idh_diag_bootstrap_root();
    if (root.length > 1) [bases addObject:[root stringByAppendingPathComponent:@"Applications"]];
    [bases addObject:@"/Applications"];

    for (NSString *basePath in bases) {
        NSArray<NSString *> *containers = [fm contentsOfDirectoryAtPath:basePath error:nil];
        for (NSString *container in containers) {
            NSString *containerPath = [basePath stringByAppendingPathComponent:container];
            BOOL isApp = [container.pathExtension.lowercaseString isEqualToString:@"app"];
            NSArray<NSString *> *entries = isApp ? @[@""] : [fm contentsOfDirectoryAtPath:containerPath error:nil];
            for (NSString *entry in entries) {
                if (!isApp && ![entry.pathExtension.lowercaseString isEqualToString:@"app"]) continue;
                NSString *appPath = isApp ? containerPath : [containerPath stringByAppendingPathComponent:entry];
                NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:
                    [appPath stringByAppendingPathComponent:@"Info.plist"]];
                if (![info[@"CFBundleIdentifier"] isEqual:bundle]) continue;
                NSString *exec = info[@"CFBundleExecutable"];
                if ([exec isKindOfClass:NSString.class] && exec.length) {
                    return [[appPath stringByAppendingPathComponent:exec] stringByResolvingSymlinksInPath];
                }
            }
        }
    }
    return nil;
}

static NSDictionary *idh_diag_read_procargs2(pid_t pid) {
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    size_t size = 0;
    if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size < sizeof(int32_t) + 2 || size > 262144) return nil;
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) return nil;
    NSDictionary *parsed = nil;
    if (sysctl(mib, 3, buf, &size, NULL, 0) == 0 && size >= sizeof(int32_t) + 2) {
        parsed = IDHOopParseProcArgs2Env(buf, size);
    }
    free(buf);
    return parsed;
}

NSDictionary *IDHOopDiagnoseOfflineBundle(NSString *bundle, BOOL scopeEnabled, BOOL modeEnabled, BOOL protectedCore) {
    NSString *bid = [bundle isKindOfClass:NSString.class] ? bundle : @"";
    if (protectedCore) {
        return @{
            @"bundleId": bid,
            @"reason": @"protected_core_bundle",
            @"modeEnabled": @(modeEnabled),
            @"scopeEnabled": @(scopeEnabled),
            @"protectedCore": @YES,
            @"installed": @YES,
            @"osRunning": @NO,
            @"osPids": @[],
            @"likelyNotIdhBug": @YES,
            @"hint": @"Target bundle is a protected iOS core/system process or IDH Manager itself; IDH intentionally refuses to inject into it.",
            @"hintZh": @"目标属于受保护的 iOS 系统核心进程或管理器自身，IDH 主动禁止注入。",
            @"nextSteps": @[@"Select a regular user or non-core app instead."],
            @"agentContacted": @NO,
            @"mode": @"passive_os",
        };
    }
    if (!modeEnabled) {
        return @{
            @"bundleId": bid,
            @"reason": @"mode_disabled",
            @"modeEnabled": @NO,
            @"scopeEnabled": @(scopeEnabled),
            @"protectedCore": @NO,
            @"installed": @YES,
            @"osRunning": @NO,
            @"osPids": @[],
            @"likelyNotIdhBug": @YES,
            @"hint": @"IDH global capture mode is disabled. Enable it in IOSDecryptHub Manager and cold-relaunch the target app.",
            @"hintZh": @"IDH 全局采集模式当前已关闭，请在管理器开启后冷重启目标应用。",
            @"nextSteps": @[@"Enable global mode in IOSDecryptHub Manager, then relaunch_app."],
            @"agentContacted": @NO,
            @"mode": @"passive_os",
        };
    }
    if (!scopeEnabled) {
        return @{
            @"bundleId": bid,
            @"reason": @"scope_disabled",
            @"modeEnabled": @YES,
            @"scopeEnabled": @NO,
            @"protectedCore": @NO,
            @"installed": @YES,
            @"osRunning": @NO,
            @"osPids": @[],
            @"likelyNotIdhBug": @YES,
            @"hint": @"Target bundle is not in enabledBundles injection scope. Add it via set_injection_scope (or Manager) and cold-relaunch the app.",
            @"hintZh": @"目标应用未加入注入名单（enabledBundles），请先开启注入开关并冷重启应用。",
            @"nextSteps": @[@"Call set_injection_scope(add=[bundleId]) or toggle ON in Manager, then call relaunch_app."],
            @"agentContacted": @NO,
            @"mode": @"passive_os",
        };
    }

    NSString *wantedExec = idh_diag_find_exec_for_bundle(bid);
    BOOL installed = wantedExec.length > 0;
    NSMutableArray<NSNumber *> *osPids = [NSMutableArray array];
    BOOL dyldInsertPresent = NO;
    BOOL systemhookEnvPresent = NO;
    BOOL safeModeEnv = NO;
    BOOL activePrewarm = NO;
    NSMutableArray<NSString *> *insertBasenames = [NSMutableArray array];

    if (installed) {
        int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
        size_t len = 0;
        if (sysctl(mib, 4, NULL, &len, NULL, 0) == 0 && len > 0) {
            struct kinfo_proc *procs = (struct kinfo_proc *)malloc(len);
            if (procs) {
                if (sysctl(mib, 4, procs, &len, NULL, 0) == 0) {
                    size_t count = len / sizeof(struct kinfo_proc);
                    pid_t selfPid = getpid();
                    size_t scanned = 0;
                    for (size_t i = 0; i < count && scanned < 512 && osPids.count < 8; i++) {
                        pid_t cand = procs[i].kp_proc.p_pid;
                        if (cand <= 1 || cand == selfPid) continue;
                        scanned++;
                        NSDictionary *pa = idh_diag_read_procargs2(cand);
                        NSString *candExec = [pa[@"execPath"] isKindOfClass:NSString.class]
                            ? [(NSString *)pa[@"execPath"] stringByResolvingSymlinksInPath] : nil;
                        if (!candExec.length || ![candExec isEqualToString:wantedExec]) continue;
                        [osPids addObject:@(cand)];
                        if ([pa[@"dyldInsertPresent"] boolValue]) dyldInsertPresent = YES;
                        if ([pa[@"systemhookEnvPresent"] boolValue]) systemhookEnvPresent = YES;
                        if ([pa[@"safeModeEnv"] boolValue]) safeModeEnv = YES;
                        if ([pa[@"activePrewarm"] boolValue]) activePrewarm = YES;
                        for (NSString *b in pa[@"dyldInsertBasenames"]) {
                            if (insertBasenames.count < 8 && ![insertBasenames containsObject:b]) {
                                [insertBasenames addObject:b];
                            }
                        }
                    }
                }
                free(procs);
            }
        }
    }

    if (!osPids.count) {
        return @{
            @"bundleId": bid,
            @"reason": installed ? @"app_not_running" : @"app_not_installed_or_unknown",
            @"modeEnabled": @YES,
            @"scopeEnabled": @YES,
            @"protectedCore": @NO,
            @"installed": @(installed),
            @"osRunning": @NO,
            @"osPids": @[],
            @"likelyNotIdhBug": @YES,
            @"hint": installed
                ? @"Target app is enabled in scope but is not currently running on iOS. Launch it from SpringBoard or call relaunch_app."
                : @"No running process matched this bundle ID on iOS. Verify the bundleId via list_installed_apps and launch the app.",
            @"hintZh": installed
                ? @"目标应用已开启注入，但当前未在运行。请从桌面启动或点击「重启应用」。"
                : @"未找到该 Bundle ID 的运行进程，请核对应用是否已安装并启动。",
            @"nextSteps": installed
                ? @[@"Launch the app or call relaunch_app(bundleId)."]
                : @[@"Verify bundleId with list_installed_apps."],
            @"agentContacted": @NO,
            @"mode": @"passive_os",
        };
    }

    BOOL hasRestrict = IDHOopBinaryHasRestrictSegment(wantedExec);
    NSDictionary *choicy = IDHOopCheckChoicyPrefs(bid, nil);
    BOOL choicyTweakDisabled = [choicy[@"choicyTweakDisabled"] boolValue];
    BOOL choicyLoaderBlocked = [choicy[@"choicyLoaderBlocked"] boolValue];
    NSArray<NSString *> *hidingTweaks = (!dyldInsertPresent || safeModeEnv || choicyTweakDisabled || choicyLoaderBlocked)
        ? idh_diag_detect_hiding_tweaks() : @[];

    NSString *pidSummary = [[osPids valueForKey:@"stringValue"] componentsJoinedByString:@","];
    NSString *reason = @"jailbreak_injection_missing";
    BOOL likelyNotIdhBug = YES;
    NSString *hint = nil;
    NSString *hintZh = nil;
    NSArray<NSString *> *nextSteps = nil;

    if (choicyTweakDisabled || safeModeEnv) {
        reason = @"safe_mode_or_tweak_disabled";
        hint = [NSString stringWithFormat:
            @"App is running (PID %@) and enabled in IDH scope, but tweak injection is disabled for this process (%@). "
             "Upstream jailbreak loader did not inject IOSDecryptHubLoader (not an IDH bug). "
             "Disable Choicy/safe-mode tweak blocking for this app and relaunch, or use Mode-0 zero-injection oop_* operations to keep jailbreak hiding intact.",
            pidSummary,
            choicyTweakDisabled ? @"Choicy tweakInjectionDisabled=true" : @"_SafeMode=1 in process env"];
        hintZh = [NSString stringWithFormat:
            @"应用已运行（PID %@）且在注入名单中，但该进程被关闭了插件注入（%@），越狱框架未加载 IDH Loader（非 IDH 故障）。如需完整注入请取消该应用的插件屏蔽并重启；若需保留越狱隐藏，请改用 Mode-0 零注入接口（oop_*）。",
            pidSummary,
            choicyTweakDisabled ? @"Choicy 已禁用插件注入" : @"进程带 _SafeMode=1"];
        nextSteps = @[
            @"If you want full in-process Agent hooks: uncheck 'Disable Tweak Injection' in Choicy/hiding tweak for this app and cold-relaunch.",
            @"If you want to keep jailbreak hiding intact: use Mode-0 read-only tools with this PID (oop_list_images, oop_memory_read, oop_scan_crypto, oop_sample_threads, oop_hw_watch).",
        ];
    } else if (choicyLoaderBlocked) {
        reason = @"choicy_loader_blocked";
        hint = [NSString stringWithFormat:
            @"App is running (PID %@) and enabled in IDH scope, but Choicy custom tweak configuration excludes IOSDecryptHubLoader (not an IDH bug). "
             "Allow IOSDecryptHubLoader in Choicy and relaunch, or use Mode-0 oop_* operations.",
            pidSummary];
        hintZh = [NSString stringWithFormat:
            @"应用已运行（PID %@），但 Choicy 自定义插件配置屏蔽了 IOSDecryptHubLoader（非 IDH 故障）。请在 Choicy 中放行后重启应用，或使用 Mode-0 零注入接口（oop_*）。",
            pidSummary];
        nextSteps = @[
            @"Allow IOSDecryptHubLoader in Choicy custom tweak settings for this app, then relaunch_app.",
            @"Or use Mode-0 out-of-process tools (oop_list_images / oop_memory_read / oop_scan_crypto / oop_hw_watch).",
        ];
    } else if (!dyldInsertPresent) {
        if (activePrewarm) {
            reason = @"app_prewarm_or_not_injected";
            hint = [NSString stringWithFormat:
                @"App is running in iOS prewarm state (PID %@, ActivePrewarm=1) without DYLD_INSERT_LIBRARIES. "
                 "Cold-relaunch the app in foreground (relaunch_app); if it still lacks systemhook.dylib, check jailbreak hiding/palera1n spawn hook.",
                pidSummary];
            hintZh = [NSString stringWithFormat:
                @"应用当前处于 iOS 后台预热态（PID %@，ActivePrewarm=1）且未带越狱注入环境变量，请前台冷重启（relaunch_app）；若重启后仍无注入，请排查越狱隐藏插件或 palera1n spawn hook。",
                pidSummary];
        } else {
            reason = @"jailbreak_injection_missing";
            NSMutableArray<NSString *> *causes = [NSMutableArray array];
            if (hasRestrict) [causes addObject:@"binary has __RESTRICT segment"];
            if (hidingTweaks.count) {
                [causes addObject:[NSString stringWithFormat:@"hiding/tweak-filter installed (%@)",
                                   [hidingTweaks componentsJoinedByString:@", "]]];
            }
            [causes addObject:@"jailbreak spawn hook (e.g. palera1n/RootHide blacklist/jailbreak-hiding) did not inject DYLD_INSERT_LIBRARIES=systemhook.dylib"];
            hint = [NSString stringWithFormat:
                @"App is running (PID %@) and enabled in IDH scope, but process env has NO DYLD_INSERT_LIBRARIES (systemhook/ElleKit did not enter this process; NOT an IDH bug). "
                 "Likely cause: %@. Check jailbreak hiding / tweak-filter settings (or RootHide blacklist / palera1n spawn hook), or use Mode-0 zero-injection oop_* operations to inspect PID %@ without breaking jailbreak hiding.",
                pidSummary, [causes componentsJoinedByString:@"; "], pidSummary];
            hintZh = [NSString stringWithFormat:
                @"应用已运行（PID %@）且在注入名单中，但进程未携带越狱注入环境变量（DYLD_INSERT_LIBRARIES 缺失，systemhook/ElleKit 未注入该 App，非 IDH 故障）。常见原因：%@%@越狱隐藏/黑名单（如 RootHide/Choicy/Shadow）或 palera1n spawn hook 跳过该进程。请检查隐藏设置后冷重启，或使用 Mode-0 零注入接口（oop_*）只读分析。",
                pidSummary,
                hasRestrict ? @"主二进制含 __RESTRICT 段、" : @"",
                hidingTweaks.count ? [NSString stringWithFormat:@"已装屏蔽插件(%@)、", [hidingTweaks componentsJoinedByString:@"/"]] : @""];
        }
        nextSteps = @[
            @"Inspect loaded images read-only via oop_list_images(pid) to confirm whether systemhook.dylib / IOSDecryptHubLoader.dylib is absent.",
            @"Check jailbreak-hiding / tweak-blacklist settings (RootHide blacklist, Choicy, Shadow, etc.) and cold-relaunch via relaunch_app.",
            @"To preserve jailbreak hiding without injecting dylibs, use Mode-0 operations: oop_list_images, oop_vm_regions, oop_memory_read, oop_scan_crypto, oop_sample_threads, oop_hw_watch.",
        ];
    } else {
        reason = @"injected_env_present_agent_unregistered";
        likelyNotIdhBug = NO;
        hint = [NSString stringWithFormat:
            @"App is running (PID %@) with DYLD_INSERT_LIBRARIES (%@), but IDH Agent has not registered yet. "
             "Possible causes: (1) app was already running before enabling scope (cold-relaunch via relaunch_app), "
             "(2) binary __RESTRICT or delayed UIKit/framework loading (e.g. UnityFramework dlopen on older Loader) skipped the tweak filter%@, "
             "or (3) app is still initializing / IPC blocked (check device syslog for [IOSDecryptHub] and ensure IDH is up to date).",
            pidSummary,
            insertBasenames.count ? [insertBasenames componentsJoinedByString:@","] : @"present",
            hasRestrict ? @" [NOTE: binary has __RESTRICT segment]" : @""];
        hintZh = [NSString stringWithFormat:
            @"应用已运行（PID %@）且检测到越狱注入环境变量，但 IDH 引擎尚未登记：可能是开启注入前应用已在运行（请点击「重启应用」冷启动）、%@主壳动态延迟加载 UIKit/UnityFramework 导致旧版 Loader Filter 漏匹配，或 Loader/IPC 初始化受阻（请核对系统日志 [IOSDecryptHub] 并升级 IDH）。",
            pidSummary,
            hasRestrict ? @"主二进制含 __RESTRICT 段导致 dyld 忽略注入、" : @""];
        nextSteps = @[
            @"Cold-relaunch the app via relaunch_app(bundleId) so Loader re-checks enabledBundles at launch.",
            @"Check oop_list_images(pid, query='IOSDecryptHub') to see whether IOSDecryptHubLoader.dylib / decrypt_helper.dylib loaded.",
            @"If Loader is loaded but Agent stays offline, inspect iOS syslog for '[IOSDecryptHub]' and confirm IDH package is up to date.",
        ];
    }

    return @{
        @"bundleId": bid,
        @"reason": reason,
        @"modeEnabled": @YES,
        @"scopeEnabled": @YES,
        @"protectedCore": @NO,
        @"installed": @YES,
        @"osRunning": @YES,
        @"osPids": osPids,
        @"dyldInsertPresent": @(dyldInsertPresent),
        @"systemhookEnvPresent": @(systemhookEnvPresent),
        @"dyldInsertBasenames": insertBasenames,
        @"safeModeEnv": @(safeModeEnv),
        @"activePrewarm": @(activePrewarm),
        @"hasRestrictSegment": @(hasRestrict),
        @"choicyTweakDisabled": @(choicyTweakDisabled),
        @"choicyLoaderBlocked": @(choicyLoaderBlocked),
        @"detectedHidingTweaks": hidingTweaks,
        @"likelyNotIdhBug": @(likelyNotIdhBug),
        @"hint": hint,
        @"hintZh": hintZh,
        @"nextSteps": nextSteps,
        @"agentContacted": @NO,
        @"mode": @"passive_os",
    };
}
