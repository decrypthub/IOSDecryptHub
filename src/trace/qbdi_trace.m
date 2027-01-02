// qbdi_trace.m — 见 qbdi_trace.h
//
// 设计边界（第一切片）：
//   * 一次性 VM + 显式函数调用：replay 语义，目标函数会被真实执行一次；有副作用。
//   * 只按 x0-x7 传整数/指针参数；栈参数、浮点参数、结构体返回不做保证。
//   * 指令/时间双预算，回调里达到预算返回 QBDI_STOP（不因为预算而伪装成"执行完成"）。
//   * 不常驻、不跨线程：记录完立即 terminateVM；调用线程阻塞到函数返回或预算触发。

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <time.h>
#include <string.h>
#include <ptrauth.h>
#include <mach/mach.h>
#include <math.h>

#import "qbdi_trace.h"
#import "dh_thunk.h"
#include "dh_vm_map.h"

#ifndef DH_HAVE_QBDI
#define DH_HAVE_QBDI 0
#endif

#if DH_HAVE_QBDI
#include "QBDI/VM_C.h"
#include "QBDI/Callback.h"
#include "QBDI/InstAnalysis.h"
#include "QBDI/Memory.h"
#endif

static uint64_t dh_trace_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

enum { DH_TRACE_MODE_FULL = 0, DH_TRACE_MODE_COMPACT = 1, DH_TRACE_MODE_EDGES = 2 };
#define DH_TRACE_MAX_MEM 8

typedef struct {
    int traceMode;
    char extraModules[16][128];
    unsigned extraModuleCount;
    DHTracePcRange extraRanges[16];
    unsigned extraRangeCount;
} DHTracePendingExtras;
static __thread DHTracePendingExtras g_trace_pending_extras;

static BOOL trace_parse_addr(id raw, uint64_t *out) {
    if (!raw || !out) return NO;
    if ([raw isKindOfClass:NSNumber.class]) { *out = [raw unsignedLongLongValue]; return YES; }
    if ([raw isKindOfClass:NSString.class]) {
        NSString *s = [(NSString *)raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (!s.length) return NO;
        const char *c = s.UTF8String; char *end = NULL;
        unsigned long long v = strtoull(c, &end, 0);
        if (end == c || (end && *end != '\0')) return NO;
        *out = (uint64_t)v;
        return YES;
    }
    return NO;
}

BOOL DHQBDITraceSetPendingOptions(NSDictionary *args, NSString **error) {
    memset(&g_trace_pending_extras, 0, sizeof(g_trace_pending_extras));
    if (!args) return YES;
    id modeObj = args[@"trace_mode"];
    if (modeObj != nil) {
        if (![modeObj isKindOfClass:NSString.class]) {
            if (error) *error = @"trace_mode must be 'full', 'compact', or 'edges'";
            return NO;
        }
        NSString *m = [(NSString *)modeObj lowercaseString];
        if ([m isEqualToString:@"full"]) g_trace_pending_extras.traceMode = DH_TRACE_MODE_FULL;
        else if ([m isEqualToString:@"compact"]) g_trace_pending_extras.traceMode = DH_TRACE_MODE_COMPACT;
        else if ([m isEqualToString:@"edges"]) g_trace_pending_extras.traceMode = DH_TRACE_MODE_EDGES;
        else {
            if (error) *error = @"trace_mode must be 'full', 'compact', or 'edges'";
            return NO;
        }
    }
    id emObj = args[@"extra_modules"];
    if (emObj != nil) {
        if (![emObj isKindOfClass:NSArray.class] || [(NSArray *)emObj count] > 16) {
            if (error) *error = @"extra_modules must be an array of at most 16 image names";
            return NO;
        }
        NSArray *arr = emObj;
        for (NSUInteger i = 0; i < arr.count; i++) {
            if (![arr[i] isKindOfClass:NSString.class] || ![(NSString *)arr[i] length]) {
                if (error) *error = @"extra_modules entries must be non-empty strings";
                return NO;
            }
            strlcpy(g_trace_pending_extras.extraModules[i], [(NSString *)arr[i] UTF8String], 128);
        }
        g_trace_pending_extras.extraModuleCount = (unsigned)arr.count;
    }
    id erObj = args[@"extra_ranges"];
    if (erObj != nil) {
        if (![erObj isKindOfClass:NSArray.class] || [(NSArray *)erObj count] > 16) {
            if (error) *error = @"extra_ranges must be an array of at most 16 {start, end} objects";
            return NO;
        }
        NSArray *arr = erObj;
        for (NSUInteger i = 0; i < arr.count; i++) {
            id item = arr[i]; uint64_t lo = 0, hi = 0;
            if (![item isKindOfClass:NSDictionary.class] || !trace_parse_addr(item[@"start"], &lo) ||
                !trace_parse_addr(item[@"end"], &hi) || lo >= hi) {
                if (error) *error = @"each extra_ranges entry requires valid start < end addresses";
                return NO;
            }
            g_trace_pending_extras.extraRanges[i].start = lo;
            g_trace_pending_extras.extraRanges[i].end = hi;
        }
        g_trace_pending_extras.extraRangeCount = (unsigned)arr.count;
    }
    return YES;
}

BOOL DHQBDITracePendingIsCompact(void) {
    return g_trace_pending_extras.traceMode != DH_TRACE_MODE_FULL;
}

#if DH_HAVE_QBDI

typedef struct {
    NSMutableArray *insns;
    int             max;
    int             count;
    int             traceMode;
    uint64_t        skipRemaining;
    uint64_t        skipped;
    uint64_t        filtered;
    uint64_t        startPc;
    BOOL            startedRecording;
    DHTracePcRange  pcRanges[16];
    unsigned        pcRangeCount;
    uint64_t        onlyPcs[16];
    unsigned        onlyPcCount;
    BOOL            recordRegs;
    BOOL            recordMem;
    NSMutableDictionary *lastRow;
    uint64_t        lastRowPc;
    size_t          estJsonBytes;
    uint64_t        deadline;
    BOOL            truncated;
    const char     *stop;
} DHTraceCtx;

// Keep serialized JSON safely below IDH_SESSION_MAX_TOOL_RESULT_BYTES (~4 MiB) so
// large max_insns requests return a usable truncated page instead of failing too_large.
#define DH_TRACE_MAX_JSON_BYTES (3500u * 1024u)

static VMAction dh_trace_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)fpr;
    DHTraceCtx *c = (DHTraceCtx *)data;
    c->lastRow = nil;
    c->lastRowPc = 0;
    if (c->count >= c->max) {
        c->truncated = YES;
        c->stop = "instruction-limit";
        return QBDI_STOP;
    }
    uint64_t curPc = gpr ? (uint64_t)gpr->pc : 0;
    if (c->startPc && !c->startedRecording) {
        if (curPc == c->startPc) {
            c->startedRecording = YES;
        } else {
            c->filtered++;
            if ((c->filtered & 0x3FFULL) == 0 && dh_trace_now_ns() > c->deadline) {
                c->truncated = YES;
                c->stop = "time-limit";
                return QBDI_STOP;
            }
            return QBDI_CONTINUE;
        }
    }
    if (c->onlyPcCount > 0) {
        BOOL hit = NO;
        for (unsigned pi = 0; pi < c->onlyPcCount; pi++) {
            if (curPc == c->onlyPcs[pi]) { hit = YES; break; }
        }
        if (!hit) {
            c->filtered++;
            if ((c->filtered & 0x3FFULL) == 0 && dh_trace_now_ns() > c->deadline) {
                c->truncated = YES;
                c->stop = "time-limit";
                return QBDI_STOP;
            }
            return QBDI_CONTINUE;
        }
    }
    if (c->pcRangeCount > 0) {
        BOOL inRange = NO;
        for (unsigned ri = 0; ri < c->pcRangeCount; ri++) {
            if (curPc >= c->pcRanges[ri].start && curPc < c->pcRanges[ri].end) {
                inRange = YES;
                break;
            }
        }
        if (!inRange) {
            c->filtered++;
            if ((c->filtered & 0x3FFULL) == 0 && dh_trace_now_ns() > c->deadline) {
                c->truncated = YES;
                c->stop = "time-limit";
                return QBDI_STOP;
            }
            return QBDI_CONTINUE;
        }
    }
    if (c->skipRemaining > 0) {
        c->skipRemaining--;
        c->skipped++;
        if ((c->skipped & 0x3FFULL) == 0 && dh_trace_now_ns() > c->deadline) {
            c->truncated = YES;
            c->stop = "time-limit";
            return QBDI_STOP;
        }
        return QBDI_CONTINUE;
    }
    if (dh_trace_now_ns() > c->deadline) {
        c->truncated = YES;
        c->stop = "time-limit";
        return QBDI_STOP;
    }
    if (c->traceMode != DH_TRACE_MODE_FULL) {
        uint32_t cflags = 0;
        if (c->traceMode == DH_TRACE_MODE_EDGES) {
            const InstAnalysis *a = qbdi_getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION);
            if (a) {
                if (a->isBranch) cflags |= 1u;
                if (a->isCall) cflags |= 2u;
                if (a->isReturn) cflags |= 4u;
                if (a->affectControlFlow) cflags |= 8u;
            }
            if (c->count > 0 && cflags == 0) {
                c->filtered++;
                return QBDI_CONTINUE;
            }
        }
        size_t est = (c->recordRegs && gpr ? 1360u : 48u) + (c->recordMem ? 240u : 0u);
        if (c->count > 0 && c->estJsonBytes + est > DH_TRACE_MAX_JSON_BYTES) {
            c->truncated = YES;
            c->stop = "response-budget";
            return QBDI_STOP;
        }
        c->estJsonBytes += est;
        NSMutableDictionary *row = [@{@"pc": @(curPc)} mutableCopy];
        if (cflags) row[@"flags"] = @(cflags);
        if (c->recordRegs && gpr) {
            uint64_t rv[16] = {
                gpr->x0, gpr->x1, gpr->x2, gpr->x3, gpr->x4, gpr->x5, gpr->x6, gpr->x7,
                gpr->x8, gpr->x9, gpr->x10, gpr->x11, gpr->x12, gpr->x13, gpr->x14, gpr->x15
            };
            uint64_t rvHi[15] = {
                gpr->x16, gpr->x17, gpr->x18, gpr->x19, gpr->x20, gpr->x21, gpr->x22, gpr->x23,
                gpr->x24, gpr->x25, gpr->x26, gpr->x27, gpr->x28, gpr->x29, gpr->lr
            };
            NSMutableArray *regs = [NSMutableArray arrayWithCapacity:16];
            for (int ri = 0; ri < 16; ri++) [regs addObject:[NSString stringWithFormat:@"0x%llx", (unsigned long long)rv[ri]]];
            NSMutableArray *regsHi = [NSMutableArray arrayWithCapacity:15];
            for (int ri = 0; ri < 15; ri++) [regsHi addObject:[NSString stringWithFormat:@"0x%llx", (unsigned long long)rvHi[ri]]];
            NSMutableArray *regsAll = [NSMutableArray arrayWithCapacity:31];
            [regsAll addObjectsFromArray:regs];
            [regsAll addObjectsFromArray:regsHi];
            row[@"sp"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)gpr->sp];
            row[@"nzcv"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)gpr->nzcv];
            row[@"x0_x15"] = regs;
            row[@"x16_x30"] = regsHi;
            row[@"x0_x30"] = regsAll;
        }
        [c->insns addObject:row];
        if (c->recordMem) {
            c->lastRow = row;
            c->lastRowPc = curPc;
        }
        c->count++;
        return QBDI_CONTINUE;
    }
    const InstAnalysis *a = qbdi_getInstAnalysis(
        vm, (AnalysisType)(QBDI_ANALYSIS_INSTRUCTION | QBDI_ANALYSIS_DISASSEMBLY));
    if (a) {
        size_t est = (c->recordRegs && gpr ? 820u : 112u)
                   + (c->recordRegs && gpr ? 520u : 0u)
                   + (c->recordMem ? 240u : 0u)
                   + (a->mnemonic ? strlen(a->mnemonic) : 0u)
                   + (a->disassembly ? strlen(a->disassembly) : 0u);
        if (c->count > 0 && c->estJsonBytes + est > DH_TRACE_MAX_JSON_BYTES) {
            c->truncated = YES;
            c->stop = "response-budget";
            return QBDI_STOP;
        }
        c->estJsonBytes += est;
        NSMutableDictionary *row = [@{
            @"pc":       @(a->address),
            @"size":     @(a->instSize),
            @"mnemonic": a->mnemonic ? @(a->mnemonic) : @"",
            @"disasm":   a->disassembly ? @(a->disassembly) : @"",
        } mutableCopy];
        if (c->recordRegs && gpr) {
            uint64_t rv[16] = {
                gpr->x0, gpr->x1, gpr->x2, gpr->x3, gpr->x4, gpr->x5, gpr->x6, gpr->x7,
                gpr->x8, gpr->x9, gpr->x10, gpr->x11, gpr->x12, gpr->x13, gpr->x14, gpr->x15
            };
            uint64_t rvHi[15] = {
                gpr->x16, gpr->x17, gpr->x18, gpr->x19, gpr->x20, gpr->x21, gpr->x22, gpr->x23,
                gpr->x24, gpr->x25, gpr->x26, gpr->x27, gpr->x28, gpr->x29, gpr->lr
            };
            NSMutableArray *regs = [NSMutableArray arrayWithCapacity:16];
            for (int ri = 0; ri < 16; ri++) {
                [regs addObject:[NSString stringWithFormat:@"0x%llx", (unsigned long long)rv[ri]]];
            }
            NSMutableArray *regsHi = [NSMutableArray arrayWithCapacity:15];
            for (int ri = 0; ri < 15; ri++) {
                [regsHi addObject:[NSString stringWithFormat:@"0x%llx", (unsigned long long)rvHi[ri]]];
            }
            NSMutableArray *regsAll = [NSMutableArray arrayWithCapacity:31];
            [regsAll addObjectsFromArray:regs];
            [regsAll addObjectsFromArray:regsHi];
            row[@"sp"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)gpr->sp];
            row[@"nzcv"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)gpr->nzcv];
            row[@"x0_x15"] = regs;
            row[@"x16_x30"] = regsHi;
            row[@"x0_x30"] = regsAll;
        }
        [c->insns addObject:row];
        if (c->recordMem) {
            c->lastRow = row;
            c->lastRowPc = (uint64_t)a->address;
        }
    }
    c->count++;
    return QBDI_CONTINUE;
}

static VMAction dh_trace_post_cb(VMInstanceRef vm, GPRState *gpr, FPRState *fpr, void *data) {
    (void)gpr; (void)fpr;
    DHTraceCtx *c = (DHTraceCtx *)data;
    if (!c || !c->lastRow || !c->recordMem) return QBDI_CONTINUE;
    NSMutableDictionary *row = c->lastRow;
    uint64_t expectedPc = c->lastRowPc;
    c->lastRow = nil;
    c->lastRowPc = 0;
    size_t n = 0;
    MemoryAccess *ma = qbdi_getInstMemoryAccess(vm, &n);
    if (!ma || !n) {
        if (ma) free(ma);
        return QBDI_CONTINUE;
    }
    NSMutableArray *marr = [NSMutableArray arrayWithCapacity:MIN(n, (size_t)DH_TRACE_MAX_MEM)];
    for (size_t i = 0; i < n && marr.count < DH_TRACE_MAX_MEM; i++) {
        if ((uint64_t)ma[i].instAddress != expectedPc) continue;
        NSString *opStr = (ma[i].type == QBDI_MEMORY_READ_WRITE) ? @"rw"
                        : ((ma[i].type & QBDI_MEMORY_WRITE) ? @"w" : @"r");
        [marr addObject:@{
            @"op":   opStr,
            @"addr": [NSString stringWithFormat:@"0x%llx", (unsigned long long)ma[i].accessAddress],
            @"size": @(ma[i].size),
            @"val":  [NSString stringWithFormat:@"0x%llx", (unsigned long long)ma[i].value],
        }];
    }
    free(ma);
    if (marr.count > 0) row[@"mem"] = marr;
    return QBDI_CONTINUE;
}

static void *dh_trace_resolve(NSString *module, NSString *symbol, uint64_t addr, NSString **err) {
    if (addr) return (void *)(uintptr_t)addr;
    if (symbol.length == 0) {
        if (err) *err = @"symbol or addr required";
        return NULL;
    }
    void *handle = NULL;
    if (module.length) {
        const char *prefixes[3] = { "", "/var/jb/usr/lib/", "/usr/lib/" };
        for (int i = 0; i < 3 && !handle; i++) {
            NSString *path = [NSString stringWithFormat:@"%s%@", prefixes[i], module];
            handle = dlopen(path.fileSystemRepresentation, RTLD_LAZY | RTLD_NOLOAD);
            if (!handle) handle = dlopen(path.fileSystemRepresentation, RTLD_LAZY);
        }
        if (!handle && err) {
            *err = [NSString stringWithFormat:@"dlopen(%@) failed: %s", module,
                    dlerror() ?: "unknown"];
        }
    } else {
        handle = dlopen(NULL, RTLD_LAZY);
    }
    void *target = handle ? dlsym(handle, symbol.UTF8String) : NULL;
    if (!target) target = dlsym(RTLD_DEFAULT, symbol.UTF8String);
    if (!target && ![symbol hasPrefix:@"_"]) {
        NSString *u = [@"_" stringByAppendingString:symbol];
        target = dlsym(RTLD_DEFAULT, u.UTF8String);
    }
    if (!target && err) {
        *err = [NSString stringWithFormat:@"symbol %@ not found%@%@", symbol,
                module.length ? @" in " : @"", module.length ? module : @""];
    }
    return target;
}

static BOOL dh_trace_executable(uint64_t address) {return dh_vm_address_executable(address);}

static BOOL dh_trace_call(VMInstanceRef vm, rword target, const uint64_t *a, int argc, rword *ret) {
    switch (argc) {
        case 0: return qbdi_call(vm, ret, target, 0);
        case 1: return qbdi_call(vm, ret, target, 1, (rword)a[0]);
        case 2: return qbdi_call(vm, ret, target, 2, (rword)a[0], (rword)a[1]);
        case 3: return qbdi_call(vm, ret, target, 3, (rword)a[0], (rword)a[1], (rword)a[2]);
        case 4: return qbdi_call(vm, ret, target, 4, (rword)a[0], (rword)a[1], (rword)a[2], (rword)a[3]);
        case 5: return qbdi_call(vm, ret, target, 5, (rword)a[0], (rword)a[1], (rword)a[2], (rword)a[3], (rword)a[4]);
        case 6: return qbdi_call(vm, ret, target, 6, (rword)a[0], (rword)a[1], (rword)a[2], (rword)a[3], (rword)a[4], (rword)a[5]);
        case 7: return qbdi_call(vm, ret, target, 7, (rword)a[0], (rword)a[1], (rword)a[2], (rword)a[3], (rword)a[4], (rword)a[5], (rword)a[6]);
        case 8: return qbdi_call(vm, ret, target, 8, (rword)a[0], (rword)a[1], (rword)a[2], (rword)a[3], (rword)a[4], (rword)a[5], (rword)a[6], (rword)a[7]);
        default: return false;
    }
}

#endif // DH_HAVE_QBDI

BOOL DHQBDIAvailable(void) {
#if DH_HAVE_QBDI
    return YES;
#else
    return NO;
#endif
}

NSDictionary *DHQBDITraceFunction(NSString *module, NSString *symbol, uint64_t addr,
                                  const uint64_t *args, int argc,
                                  int maxInsns, int maxMs) {
    return DHQBDITraceFunctionWithBuffers(module,symbol,addr,args,argc,maxInsns,maxMs,nil);
}

NSDictionary *DHQBDITraceFunctionWithBuffers(NSString *module, NSString *symbol, uint64_t addr,
    const uint64_t *args, int argc, int maxInsns, int maxMs, NSArray *buffers) {
    return DHQBDITraceFunctionEx(module, symbol, addr, args, argc, maxInsns, maxMs, buffers, 0, 0, NO, 0, NULL, 0);
}

NSDictionary *DHQBDITraceFunctionEx(NSString *module, NSString *symbol, uint64_t addr,
    const uint64_t *args, int argc, int maxInsns, int maxMs, NSArray *buffers,
    NSUInteger sretSize, uint64_t skipInsns, BOOL recordRegs,
    uint64_t startPc, const DHTracePcRange *pcRanges, unsigned pcRangeCount) {
    return DHQBDITraceFunctionVmp(module, symbol, addr, args, argc, maxInsns, maxMs, buffers,
                                  sretSize, skipInsns, recordRegs, NO, startPc, pcRanges, pcRangeCount, NULL, 0);
}

NSDictionary *DHQBDITraceFunctionVmp(NSString *module, NSString *symbol, uint64_t addr,
    const uint64_t *args, int argc, int maxInsns, int maxMs, NSArray *buffers,
    NSUInteger sretSize, uint64_t skipInsns, BOOL recordRegs, BOOL recordMem,
    uint64_t startPc, const DHTracePcRange *pcRanges, unsigned pcRangeCount,
    const uint64_t *onlyPcs, unsigned onlyPcCount) {
    DHTracePendingExtras extras = g_trace_pending_extras;
    memset(&g_trace_pending_extras, 0, sizeof(g_trace_pending_extras));
#if !DH_HAVE_QBDI
    (void)extras;
    (void)module; (void)symbol; (void)addr; (void)args; (void)argc; (void)maxInsns; (void)maxMs;
    (void)buffers; (void)sretSize; (void)skipInsns; (void)recordRegs; (void)recordMem;
    (void)startPc; (void)pcRanges; (void)pcRangeCount; (void)onlyPcs; (void)onlyPcCount;
    return @{@"ok": @NO,
             @"error": @"QBDI is not linked in this build",
             @"backend": @"unavailable"};
#else
    if (sretSize > 65536)
        return @{@"ok": @NO, @"error": @"sret_size must be within 0..65536"};
    if (skipInsns > 5000000ULL)
        return @{@"ok": @NO, @"error": @"skip_insns must be within 0..5000000"};
    if (pcRangeCount > 16)
        return @{@"ok": @NO, @"error": @"pc_ranges supports at most 16 ranges"};
    if (onlyPcCount > 16)
        return @{@"ok": @NO, @"error": @"only_at_pcs supports at most 16 PCs"};
    if (argc < 0 || argc > 8 || (argc && !args))
        return @{@"ok": @NO, @"error": @"trace supports at most eight fixed GPR arguments"};
    if (buffers && (![buffers isKindOfClass:NSArray.class] || buffers.count > 8))
        return @{@"ok": @NO, @"error": @"buffers must be an array of at most eight entries"};
    uint64_t ownedArgs[8]={0}; if (argc) memcpy(ownedArgs,args,argc*sizeof(uint64_t));
    NSMutableArray<NSMutableData *> *ownedBuffers=[NSMutableArray array];
    NSMutableArray<NSNumber *> *bufferArgs=[NSMutableArray array],*bufferSizes=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set]; NSUInteger total=0;
    for (id spec in buffers) {
        if (![spec isKindOfClass:NSDictionary.class]) return @{@"ok": @NO, @"error": @"invalid buffer descriptor"};
        id index=spec[@"arg"],hex=spec[@"hex"];
        if (![index isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)index)==CFBooleanGetTypeID() ||
            !isfinite([index doubleValue]) || [index doubleValue]!=floor([index doubleValue]) ||
            [index integerValue]<0 || [index integerValue]>=8 || [seen containsObject:index] ||
            ![hex isKindOfClass:NSString.class] || [hex length]>16384 || [hex length]%2)
            return @{@"ok": @NO, @"error": @"buffers require unique argument indices (0..7), even hex and at most 8192 bytes each"};
        const char *text=[hex UTF8String]; NSUInteger length=[hex length]/2;
        if (!text || strlen(text)!=[hex length]) return @{@"ok": @NO, @"error": @"buffer hex must be ASCII"};
        total+=length;
        if (total>32768) return @{@"ok": @NO, @"error": @"buffer total exceeds 32768 bytes"};
        NSMutableData *data=[NSMutableData dataWithLength:MAX(length,1)]; uint8_t *bytes=data.mutableBytes;
        for (NSUInteger i=0;i<length;i++) {
            unsigned value=0;
            for (unsigned j=0;j<2;j++) {
                char c=text[2*i+j]; unsigned digit=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:16;
                if (digit>15) return @{@"ok": @NO, @"error": @"invalid buffer hex digit"};
                value=(value<<4)|digit;
            }
            bytes[i]=(uint8_t)value;
        }
        NSInteger argIdx = [index integerValue];
        ownedArgs[argIdx]=(uint64_t)(uintptr_t)data.mutableBytes;
        if ((int)(argIdx + 1) > argc) argc = (int)(argIdx + 1);
        [seen addObject:index];[ownedBuffers addObject:data];[bufferArgs addObject:index];[bufferSizes addObject:@(length)];
    }
    if (maxInsns < 1) maxInsns = 1;
    if (extras.traceMode != DH_TRACE_MODE_FULL) {
        if (maxInsns > 524288) maxInsns = 524288;
    } else {
        if (maxInsns > 65536) maxInsns = 65536;
    }
    if (maxMs < 50) maxMs = 50;
    if (maxMs > 30000) maxMs = 30000;

    NSString *err = nil;
    void *target = dh_trace_resolve(module, symbol, addr, &err);
    target = ptrauth_strip(target, ptrauth_key_function_pointer);
    if (!target) {
        return @{@"ok": @NO, @"error": err ?: @"target not resolved",
                 @"backend": @"qbdi-ios"};
    }
    if (!dh_trace_executable((uint64_t)(uintptr_t)target))
        return @{@"ok": @NO, @"error": @"trace target is not an executable mapping", @"backend": @"qbdi-ios"};
    if (dh_thunk_is_inline_patched((uint64_t)(uintptr_t)target))
        return @{@"ok": @NO, @"error": @"trace target has a retained Inline patch; restart the target and re-resolve its original code first", @"backend": @"qbdi-ios"};

    VMInstanceRef vm = NULL;
    Options opts;
    memset(&opts, 0, sizeof(opts));
    qbdi_initVM(&vm, NULL, NULL, opts);
    if (!vm) {
        return @{@"ok": @NO, @"error": @"qbdi_initVM failed", @"backend": @"qbdi-ios"};
    }

    GPRState *gpr = qbdi_getGPRState(vm);
    uint8_t *stack = NULL;
    if (!gpr || !qbdi_allocateVirtualStack(gpr, 1 << 20, &stack)) {
        qbdi_terminateVM(vm);
        return @{@"ok": @NO, @"error": @"qbdi_allocateVirtualStack failed", @"backend": @"qbdi-ios"};
    }

    NSMutableData *sretBuf = sretSize > 0 ? [NSMutableData dataWithLength:sretSize] : nil;
    if (sretBuf) {
        gpr->x8 = (rword)(uintptr_t)sretBuf.mutableBytes;
    }

    NSMutableArray *insns = [NSMutableArray arrayWithCapacity:(NSUInteger)MIN(maxInsns, 512)];
    DHTraceCtx ctx = {0};
    ctx.insns = insns;
    ctx.max = maxInsns;
    ctx.traceMode = extras.traceMode;
    ctx.skipRemaining = skipInsns;
    ctx.startPc = startPc;
    ctx.startedRecording = (startPc == 0);
    if (pcRanges && pcRangeCount > 0) {
        memcpy(ctx.pcRanges, pcRanges, pcRangeCount * sizeof(DHTracePcRange));
        ctx.pcRangeCount = pcRangeCount;
    }
    if (onlyPcs && onlyPcCount > 0) {
        memcpy(ctx.onlyPcs, onlyPcs, onlyPcCount * sizeof(uint64_t));
        ctx.onlyPcCount = onlyPcCount;
    }
    ctx.recordRegs = recordRegs;
    ctx.recordMem = recordMem;
    ctx.deadline = dh_trace_now_ns() + (uint64_t)maxMs * 1000000ULL;
    ctx.stop = "completed";

    BOOL instrumented = qbdi_addInstrumentedModuleFromAddr(vm, (rword)(uintptr_t)target);
    unsigned extraModulesAdded = 0, extraRangesAdded = 0;
    uint32_t cbId = QBDI_INVALID_EVENTID;
    BOOL memOk = YES;
    if (instrumented) {
        if (extras.extraModuleCount > 0) {
            uint32_t imgCount = _dyld_image_count();
            for (unsigned mi = 0; mi < extras.extraModuleCount; mi++) {
                NSString *needle = [@(extras.extraModules[mi]) lowercaseString];
                for (uint32_t ii = 0; ii < imgCount; ii++) {
                    const char *iname = _dyld_get_image_name(ii);
                    if (!iname) continue;
                    NSString *ip = @(iname);
                    if ([ip.lastPathComponent.lowercaseString isEqualToString:needle] ||
                        [ip.lowercaseString rangeOfString:needle].location != NSNotFound) {
                        const struct mach_header *ih = _dyld_get_image_header(ii);
                        if (ih && qbdi_addInstrumentedModuleFromAddr(vm, (rword)(uintptr_t)ih)) {
                            extraModulesAdded++;
                        }
                        break;
                    }
                }
            }
        }
        for (unsigned ri = 0; ri < extras.extraRangeCount; ri++) {
            qbdi_addInstrumentedRange(vm, (rword)extras.extraRanges[ri].start, (rword)extras.extraRanges[ri].end);
            extraRangesAdded++;
        }
        cbId = qbdi_addCodeCB(vm, QBDI_PREINST, dh_trace_cb, &ctx, 0);
        if (cbId != QBDI_INVALID_EVENTID && recordMem) {
            memOk = qbdi_recordMemoryAccess(vm, QBDI_MEMORY_READ_WRITE) &&
                    qbdi_addCodeCB(vm, QBDI_POSTINST, dh_trace_post_cb, &ctx, 0) != QBDI_INVALID_EVENTID;
        }
    }

    rword retval = 0;
    BOOL callOk = NO;
    uint64_t started = dh_trace_now_ns();
    if (instrumented && cbId != QBDI_INVALID_EVENTID && memOk) {
        callOk = dh_trace_call(vm, (rword)(uintptr_t)target, ownedArgs, argc, &retval);
    }
    uint64_t elapsedMs = (dh_trace_now_ns() - started) / 1000000ULL;

    qbdi_terminateVM(vm);
    qbdi_alignedFree(stack);
    NSMutableArray *bufferResults=[NSMutableArray array];
    static const char digits[]="0123456789abcdef";
    for (NSUInteger i=0;i<ownedBuffers.count;i++) {
        NSUInteger length=bufferSizes[i].unsignedIntegerValue;
        NSMutableData *encoded=[NSMutableData dataWithLength:length*2];char *text=encoded.mutableBytes;
        const uint8_t *bytes=ownedBuffers[i].bytes;
        for (NSUInteger j=0;j<length;j++) { text[2*j]=digits[bytes[j]>>4];text[2*j+1]=digits[bytes[j]&15]; }
        NSString *hex=[[NSString alloc] initWithData:encoded encoding:NSASCIIStringEncoding] ?: @"";
        [bufferResults addObject:@{@"arg":bufferArgs[i],@"length":@(length),@"afterHex":hex}];
    }

    if (!instrumented) {
        return @{@"ok": @NO,
                 @"error": @"qbdi_addInstrumentedModuleFromAddr failed (target not in an instrumentable module)",
                 @"backend": @"qbdi-ios"};
    }
    if (cbId == QBDI_INVALID_EVENTID) {
        return @{@"ok": @NO, @"error": @"qbdi_addCodeCB failed", @"backend": @"qbdi-ios"};
    }
    if (!memOk) {
        return @{@"ok": @NO, @"error": @"qbdi_recordMemoryAccess/POSTINST setup failed", @"backend": @"qbdi-ios"};
    }

    NSMutableArray *warnings = [NSMutableArray array];
    [warnings addObject:@"replay: the target function is executed once under QBDI on this thread; its side effects are real."];
    [warnings addObject:@"arguments: only x0-x7 integer/pointer values are seeded; stack arguments and float/vector arguments are not reconstructed."];
    if (ctx.stop && strcmp(ctx.stop, "completed") != 0) {
        [warnings addObject:[NSString stringWithFormat:@"execution stopped early (%s); retval is not the function's return value.", ctx.stop]];
        if (strcmp(ctx.stop, "time-limit") == 0 && ctx.count <= 3) {
            [warnings addObject:@"QBDI cold start / JIT warmup likely: the first trace in a process can exceed a small budget. Retry with max_ms >= 3000 (the engine's default is 3000)."];
        }
    }

    NSMutableDictionary *targetInfo = [NSMutableDictionary dictionary];
    targetInfo[@"addr"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)target];
    if (module.length) targetInfo[@"module"] = module;
    if (symbol.length) targetInfo[@"symbol"] = symbol;

    NSMutableDictionary *result = [@{
        @"ok": @YES,
        @"backend": @"qbdi-ios",
        @"executionMode": @"replay", @"contextComplete": @NO,
        @"pointerAuthentication": @(
#if defined(QBDI_PTRAUTH)
            YES
#else
            NO
#endif
        ),
        @"target": targetInfo,
        @"call_ok": callOk ? @YES : @NO,
        @"retval_valid": @(callOk && ctx.count>0 && ctx.stop && strcmp(ctx.stop,"completed")==0),
        @"retval": [NSString stringWithFormat:@"0x%llx", (unsigned long long)retval],
        @"retval_dec": @(retval),
        @"count": @(ctx.count),
        @"skipped": @(ctx.skipped),
        @"filtered": @(ctx.filtered),
        @"start_pc": startPc ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)startPc] : (id)[NSNull null],
        @"pc_range_count": @(pcRangeCount),
        @"only_pc_count": @(onlyPcCount),
        @"record_regs": @(recordRegs ? YES : NO),
        @"record_mem": @(recordMem ? YES : NO),
        @"trace_mode": extras.traceMode == DH_TRACE_MODE_EDGES ? @"edges" : (extras.traceMode == DH_TRACE_MODE_COMPACT ? @"compact" : @"full"),
        @"extra_modules_added": @(extraModulesAdded),
        @"extra_ranges_added": @(extraRangesAdded),
        @"truncated": ctx.truncated ? @YES : @NO,
        @"stop_reason": ctx.stop ? @(ctx.stop) : @"completed",
        @"next_skip_insns": ctx.truncated ? @(ctx.skipped + ctx.count) : (id)[NSNull null],
        @"duration_ms": @(elapsedMs),
        @"instructions": insns,
        @"buffers": bufferResults,
        @"warnings": warnings,
    } mutableCopy];
    if (sretBuf) {
        NSMutableData *sretEnc = [NSMutableData dataWithLength:sretSize * 2];
        char *sretText = sretEnc.mutableBytes;
        const uint8_t *sb = sretBuf.bytes;
        for (NSUInteger j = 0; j < sretSize; j++) {
            sretText[2 * j] = digits[sb[j] >> 4];
            sretText[2 * j + 1] = digits[sb[j] & 15];
        }
        result[@"sretSize"] = @(sretSize);
        result[@"sretAddress"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)sretBuf.mutableBytes];
        result[@"sretHex"] = [[NSString alloc] initWithData:sretEnc encoding:NSASCIIStringEncoding] ?: @"";
    }
    return result;
#endif
}
