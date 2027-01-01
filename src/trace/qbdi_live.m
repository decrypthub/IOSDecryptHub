#import "qbdi_live.h"
#import "qbdi_control.h"
#import "dh_thunk.h"
#import "dh_unwind.h"
#import "dh_event.h"
#import "log_store.h"
#include "dh_health.h"
#include <stdatomic.h>
#include <pthread.h>
#include <sys/mman.h>
#include <mach/mach.h>
#include <errno.h>
#include <math.h>
#include <unistd.h>
#include <string.h>
#include <ptrauth.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#ifndef DH_HAVE_QBDI
#define DH_HAVE_QBDI 0
#endif
#if DH_HAVE_QBDI
#include "QBDI/VM_C.h"
#include "QBDI/InstAnalysis.h"
#endif

enum { LIVE_ARMED=1,LIVE_RUNNING,LIVE_DONE,LIVE_CANCELLED,LIVE_FAILED,LIVE_ESCAPED };
enum { DH_LIVE_MODE_FULL=0, DH_LIVE_MODE_COMPACT=1, DH_LIVE_MODE_EDGES=2 };
#define DH_LIVE_MAX_INSNS 65536u
#define DH_LIVE_COMPACT_MAX_INSNS 524288u
#define DH_LIVE_SIMD_MAX_INSNS 16384u
#define DH_LIVE_MAX_MS 30000u
#define DH_LIVE_STACK_DEFAULT 256u
#define DH_LIVE_STACK_MAX 32768u
typedef struct {
    uint64_t pc,sp,nzcv,x[31];
    uint64_t fpcr,fpsr;
    char mnemonic[32],disassembly[128];
} DHLiveInstruction;
typedef struct {
    uint64_t pc;
    uint64_t sp;
    uint32_t nzcv;
    uint32_t flags; // bit0=branch, bit1=call, bit2=ret, bit3=affectControlFlow
    uint64_t x0;
} DHLiveCompactRecord;
typedef struct {
    __uint128_t q[32];
} DHLiveSimd;
#define DH_LIVE_MAX_MEM 8
typedef struct {
    uint8_t n;
    struct {
        uint64_t addr;
        uint64_t val;
        uint8_t op;    // 1=r, 2=w, 3=rw
        uint8_t size;
    } acc[DH_LIVE_MAX_MEM];
} DHLiveMemRecord;
typedef struct {
    int traceMode;
    char extraModules[16][128];
    unsigned extraModuleCount;
    DHLivePcRange extraRanges[16];
    unsigned extraRangeCount;
    unsigned stackBytes;
    int hasStackBytes;
    int snapshotOnly;
} DHLivePendingExtras;
static __thread DHLivePendingExtras g_live_pending_extras;

static BOOL live_parse_addr(id raw, uint64_t *out) {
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

BOOL DHLiveSetPendingOptions(NSDictionary *args, NSString **error) {
    memset(&g_live_pending_extras, 0, sizeof(g_live_pending_extras));
    if (!args) return YES;
    id modeObj = args[@"trace_mode"];
    if (modeObj != nil) {
        if (![modeObj isKindOfClass:NSString.class]) {
            if (error) *error = @"trace_mode must be 'full', 'compact', or 'edges'";
            return NO;
        }
        NSString *m = [(NSString *)modeObj lowercaseString];
        if ([m isEqualToString:@"full"]) g_live_pending_extras.traceMode = DH_LIVE_MODE_FULL;
        else if ([m isEqualToString:@"compact"]) g_live_pending_extras.traceMode = DH_LIVE_MODE_COMPACT;
        else if ([m isEqualToString:@"edges"]) g_live_pending_extras.traceMode = DH_LIVE_MODE_EDGES;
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
            strlcpy(g_live_pending_extras.extraModules[i], [(NSString *)arr[i] UTF8String], 128);
        }
        g_live_pending_extras.extraModuleCount = (unsigned)arr.count;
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
            if (![item isKindOfClass:NSDictionary.class] || !live_parse_addr(item[@"start"], &lo) ||
                !live_parse_addr(item[@"end"], &hi) || lo >= hi) {
                if (error) *error = @"each extra_ranges entry requires valid start < end addresses";
                return NO;
            }
            g_live_pending_extras.extraRanges[i].start = lo;
            g_live_pending_extras.extraRanges[i].end = hi;
        }
        g_live_pending_extras.extraRangeCount = (unsigned)arr.count;
    }
    id sbObj = args[@"stack_bytes"];
    if (sbObj != nil) {
        if (![sbObj isKindOfClass:NSNumber.class] ||
            CFGetTypeID((__bridge CFTypeRef)sbObj) == CFBooleanGetTypeID() ||
            !isfinite([sbObj doubleValue]) || [sbObj doubleValue] != floor([sbObj doubleValue]) ||
            [sbObj doubleValue] < 0 || [sbObj doubleValue] > (double)DH_LIVE_STACK_MAX) {
            if (error) *error = @"stack_bytes must be an integer in 0..32768";
            return NO;
        }
        g_live_pending_extras.stackBytes = [sbObj unsignedIntValue];
        g_live_pending_extras.hasStackBytes = 1;
    }
    id snapObj = args[@"snapshot_only"];
    if (snapObj != nil) {
        if (![snapObj isKindOfClass:NSNumber.class] ||
            CFGetTypeID((__bridge CFTypeRef)snapObj) != CFBooleanGetTypeID()) {
            if (error) *error = @"snapshot_only must be a boolean";
            return NO;
        }
        g_live_pending_extras.snapshotOnly = [snapObj boolValue] ? 1 : 0;
    }
    return YES;
}

BOOL DHLivePendingIsCompact(void) {
    return g_live_pending_extras.traceMode != DH_LIVE_MODE_FULL;
}

BOOL DHLivePendingIsSnapshotOnly(void) {
    return g_live_pending_extras.snapshotOnly != 0;
}

typedef struct {
    DHLiveTransfer transfer;
    DHCPUContext entry,exit;
    DHRawStack stack;
    _Atomic int state;
    _Atomic unsigned readers;
    uint64_t id;
    int slot,savedErrno,guestErrno,callOK,truncated,originalInternal;
    uint64_t target,original,threadFilter,threadID,token,started,finished;
    unsigned capacity,count,timeBudget,transfers;
    void *mapping; size_t mappingSize;
    char stop[40];
    int traceMode;
    unsigned extraModulesAdded, extraRangesAdded;
    DHLiveInstruction *records;
    DHLiveCompactRecord *compactRecords;
    DHLiveSimd *simdRecords;
    DHLiveMemRecord *memRecords;
    uint64_t skipInsns, skipped, filtered;
    uint64_t startPc;
    int startedRecording;
    DHLivePcRange pcRanges[16];
    unsigned pcRangeCount;
    uint64_t onlyPcs[16];
    unsigned onlyPcCount;
    int recordSimd, recordMem, captureCallstack;
    int lastRecIdx;
    int snapshotOnly;
    uint8_t *stackBuf; unsigned stackCap; vm_size_t stackLength;
    DHControlSession control;
    DHCallContext entryCall;
    unsigned resumed,nativeRequested,nativeRestore,exitObservation;
    _Atomic unsigned abortEmission;
#if DH_HAVE_QBDI
    VMInstanceRef vm;
    uint32_t preCbId;
    uint32_t postCbId;
#endif
} DHLiveSession;
_Static_assert(offsetof(DHLiveSession,entry)==16,"assembly fallback entry layout");
static pthread_mutex_t sessionLock=PTHREAD_MUTEX_INITIALIZER;
static DHLiveSession *sessions[8];
static unsigned sessionCount;
static uint64_t nextSessionId;
static DHLiveSession *retiredSessions[64];
static unsigned retiredCursor;
static _Atomic(DHLiveSession *) armedSession;
static void disarm_if_matches(DHLiveSession *s) {
    DHLiveSession *expected = s;
    atomic_compare_exchange_strong_explicit(&armedSession, &expected, NULL, memory_order_acq_rel, memory_order_relaxed);
}
static __thread int inLive;
int dh_live_current(void) {return inLive || dh_control_is_owner();}
extern int dh_thunk_in_handler(void);
extern uint64_t dh_thunk_handler(uint64_t,uint64_t *,uint64_t,uint64_t,const DHCPUContext *);
extern DHCallContext dh_thunk_detach_control(unsigned,uint64_t,const DHCallContext *);
extern DHCallContext dh_thunk_control_entry_context(uint64_t);
extern void dh_thunk_emit_control_abort(const DHFlowDetachedGuard *,const char *,uint64_t,uint64_t,unsigned);
extern void dh_thunk_live_post(unsigned slot, const DHCPUContext *result,
    const DHCPUContext *entry, uint64_t token, uint64_t original);

BOOL DHLiveAvailable(void) { return DH_HAVE_QBDI!=0; }
static uint64_t rawcode(uint64_t p) {
    return (uint64_t)ptrauth_strip((void *)(uintptr_t)p,ptrauth_key_function_pointer);
}
#if DH_HAVE_QBDI
static VMAction live_instruction(VMInstanceRef vm,GPRState *g,FPRState *f,void *opaque) {
    DHLiveSession *s=opaque;
    s->lastRecIdx = -1;
    if(s->control.enabled) {
        const InstAnalysis *a=qbdi_getInstAnalysis(vm,QBDI_ANALYSIS_INSTRUCTION);
        dh_control_instruction(&s->control,a?a->address:g->pc,g->sp,a && a->isReturn);
    }
    if (s->truncated) {
        // Control mode keeps preCbId for dh_control_instruction; avoid DHMonotonicNS spinning.
        return QBDI_CONTINUE;
    }
    if (s->count>=s->capacity || ((s->count & 63u) == 0 && DHMonotonicNS()-s->started>(uint64_t)s->timeBudget*1000000ULL)) {
        if (!s->truncated) strlcpy(s->stop,s->count>=s->capacity?"record-limit":"record-time-limit",sizeof(s->stop));
        s->truncated=1;
        // IDH-08: Immediately uninstall PREINST/POSTINST callbacks in non-control mode so the
        // rest of the target call finishes without 50-100x per-instruction callback overhead.
        if (!s->control.enabled) {
            if (s->postCbId != QBDI_INVALID_EVENTID) {
                qbdi_deleteInstrumentation(vm, s->postCbId);
                s->postCbId = QBDI_INVALID_EVENTID;
            }
            if (s->preCbId != QBDI_INVALID_EVENTID) {
                qbdi_deleteInstrumentation(vm, s->preCbId);
                s->preCbId = QBDI_INVALID_EVENTID;
            }
            return QBDI_BREAK_TO_VM;
        }
        return QBDI_CONTINUE;
    }
    uint64_t curPc = g ? g->pc : 0;
    if (s->startPc && !s->startedRecording) {
        if (curPc == s->startPc) s->startedRecording = 1;
        else { s->filtered++; return QBDI_CONTINUE; }
    }
    if (s->onlyPcCount > 0) {
        int hit = 0;
        for (unsigned pi = 0; pi < s->onlyPcCount; pi++) {
            if (curPc == s->onlyPcs[pi]) { hit = 1; break; }
        }
        if (!hit) { s->filtered++; return QBDI_CONTINUE; }
    }
    if (s->pcRangeCount > 0) {
        int inRange = 0;
        for (unsigned ri = 0; ri < s->pcRangeCount; ri++) {
            if (curPc >= s->pcRanges[ri].start && curPc < s->pcRanges[ri].end) {
                inRange = 1;
                break;
            }
        }
        if (!inRange) { s->filtered++; return QBDI_CONTINUE; }
    }
    if (s->skipped < s->skipInsns) {
        s->skipped++;
        return QBDI_CONTINUE;
    }
    if (s->traceMode != DH_LIVE_MODE_FULL && s->compactRecords) {
        uint32_t cflags = 0;
        if (s->traceMode == DH_LIVE_MODE_EDGES) {
            const InstAnalysis *a = qbdi_getInstAnalysis(vm, QBDI_ANALYSIS_INSTRUCTION);
            if (a) {
                if (a->isBranch) cflags |= 1u;
                if (a->isCall) cflags |= 2u;
                if (a->isReturn) cflags |= 4u;
                if (a->affectControlFlow) cflags |= 8u;
            }
            if (s->count > 0 && cflags == 0) {
                s->filtered++;
                return QBDI_CONTINUE;
            }
        }
        unsigned idx = s->count++;
        DHLiveCompactRecord *cr = &s->compactRecords[idx];
        cr->pc = curPc;
        cr->sp = g ? g->sp : 0;
        cr->nzcv = g ? (uint32_t)g->nzcv : 0;
        cr->flags = cflags;
        cr->x0 = g ? g->x0 : 0;
        if (s->memRecords) {
            s->memRecords[idx].n = 0;
            s->lastRecIdx = (int)idx;
        }
        return QBDI_CONTINUE;
    }
    const InstAnalysis *a=qbdi_getInstAnalysis(vm,(AnalysisType)(QBDI_ANALYSIS_INSTRUCTION|QBDI_ANALYSIS_DISASSEMBLY));
    unsigned idx = s->count++;
    DHLiveInstruction *r=&s->records[idx];
    r->pc=a?a->address:g->pc;r->sp=g->sp;r->nzcv=g->nzcv;memcpy(r->x,&g->x0,sizeof(r->x));
    r->fpcr=f->fpcr;r->fpsr=f->fpsr;
    if (s->simdRecords) memcpy(s->simdRecords[idx].q,&f->v0,sizeof(s->simdRecords[idx].q));
    if (a) {strlcpy(r->mnemonic,a->mnemonic?:"",sizeof(r->mnemonic));strlcpy(r->disassembly,a->disassembly?:"",sizeof(r->disassembly));}
    if (s->memRecords) {
        s->memRecords[idx].n = 0;
        s->lastRecIdx = (int)idx;
    }
    return QBDI_CONTINUE;
}
static VMAction live_instruction_post(VMInstanceRef vm,GPRState *g,FPRState *f,void *opaque) {
    (void)g;(void)f;
    DHLiveSession *s=opaque;
    if (!s || s->lastRecIdx < 0 || !s->memRecords) return QBDI_CONTINUE;
    unsigned idx = (unsigned)s->lastRecIdx;
    s->lastRecIdx = -1;
    uint64_t expectedPc = s->compactRecords ? s->compactRecords[idx].pc : s->records[idx].pc;
    size_t n = 0;
    MemoryAccess *ma = qbdi_getInstMemoryAccess(vm, &n);
    if (!ma || !n) {
        if (ma) free(ma);
        return QBDI_CONTINUE;
    }
    DHLiveMemRecord *mr = &s->memRecords[idx];
    uint8_t outN = 0;
    for (size_t i = 0; i < n && outN < DH_LIVE_MAX_MEM; i++) {
        if ((uint64_t)ma[i].instAddress != expectedPc) continue;
        uint8_t op = 0;
        if (ma[i].type & QBDI_MEMORY_READ) op |= 1;
        if (ma[i].type & QBDI_MEMORY_WRITE) op |= 2;
        mr->acc[outN].addr = (uint64_t)ma[i].accessAddress;
        mr->acc[outN].val = (uint64_t)ma[i].value;
        mr->acc[outN].op = op ? op : 1;
        mr->acc[outN].size = ma[i].size > 255 ? 255 : (uint8_t)ma[i].size;
        outN++;
    }
    mr->n = outN;
    free(ma);
    return QBDI_CONTINUE;
}
static VMAction live_transfer(VMInstanceRef vm,const VMState *state,GPRState *g,FPRState *f,void *opaque) {
    (void)vm;(void)g;(void)f;DHLiveSession *s=opaque;s->transfers++;
    if(s->control.enabled && (state->event&QBDI_EXEC_TRANSFER_CALL)){s->nativeRequested=1;return QBDI_STOP;}
    return QBDI_CONTINUE;
}
#endif
static NSString *trace_id(uint64_t index) {return [NSString stringWithFormat:@"%@:trace:%llu",DHProcessGeneration(),(unsigned long long)index];}
static DHLiveSession *find_session(NSString *identifier) {
    for (unsigned i=0;i<sessionCount;i++) if ([identifier isEqual:trace_id(sessions[i]->id)]) return sessions[i];
    return NULL;
}
static void free_session_buffers(DHLiveSession *s) {
    if (!s) return;
#if DH_HAVE_QBDI
    if (s->vm && !s->control.vmAbandoned) { qbdi_terminateVM(s->vm); s->vm = NULL; }
#endif
    if (s->mapping && s->mapping != MAP_FAILED && !s->control.vmAbandoned) {
        munmap(s->mapping, s->mappingSize);
        s->mapping = NULL;
        s->mappingSize = 0;
    }
    free(s->memRecords);     s->memRecords = NULL;
    free(s->simdRecords);    s->simdRecords = NULL;
    free(s->compactRecords); s->compactRecords = NULL;
    free(s->records);        s->records = NULL;
    free(s->stackBuf);       s->stackBuf = NULL;
    s->stackCap = 0;         s->stackLength = 0;
    s->count = 0;
}
static NSString *hex64(uint64_t value) {return [NSString stringWithFormat:@"0x%llx",value];}
static NSDictionary *cpu_dictionary(const DHCPUContext *cpu) {
    NSMutableDictionary *g=[NSMutableDictionary dictionary];
    for (unsigned i=0;i<31;i++) g[[NSString stringWithFormat:@"x%u",i]]=hex64(cpu->x[i]);
    g[@"sp"]=hex64(cpu->sp);g[@"pc"]=hex64(cpu->pc);g[@"nzcv"]=hex64(cpu->nzcv);
    g[@"fpcr"]=hex64(cpu->fpcr);g[@"fpsr"]=hex64(cpu->fpsr);
    g[@"tpidr_el0"]=hex64(cpu->tpidr_el0);g[@"tpidrro_el0"]=hex64(cpu->tpidrro_el0);
    NSMutableArray *simd=[NSMutableArray array];
    for (unsigned i=0;i<32;i++) [simd addObject:[NSString stringWithFormat:@"%016llx%016llx",(uint64_t)(cpu->q[i]>>64),(uint64_t)cpu->q[i]]];
    return @{@"gpr":g,@"q0_q31":simd};
}
static NSDictionary *live_arm(int slot,uint64_t target,uint64_t original,unsigned count,unsigned milliseconds,uint64_t threadID,int control,uint64_t skipInsns,BOOL recordSimd,BOOL recordMem,BOOL captureCallstack,uint64_t startPc,const DHLivePcRange *pcRanges,unsigned pcRangeCount,const uint64_t *onlyPcs,unsigned onlyPcCount) {
    DHLivePendingExtras extras = g_live_pending_extras;
    memset(&g_live_pending_extras, 0, sizeof(g_live_pending_extras));
    unsigned stackCap = extras.hasStackBytes ? extras.stackBytes : DH_LIVE_STACK_DEFAULT;
    if (stackCap > DH_LIVE_STACK_MAX) stackCap = DH_LIVE_STACK_MAX;
    if (extras.snapshotOnly && control) {
        return @{@"ok":@NO,@"error":@"snapshot_only is only supported on trace_live_arm, not trace_control_arm"};
    }
#if !DH_HAVE_QBDI
    if (!extras.snapshotOnly) {
        (void)slot;(void)target;(void)original;(void)count;(void)milliseconds;(void)threadID;(void)control;(void)skipInsns;(void)recordSimd;(void)recordMem;(void)captureCallstack;(void)startPc;(void)pcRanges;(void)pcRangeCount;(void)onlyPcs;(void)onlyPcCount;
        return @{@"ok":@NO,@"error":@"QBDI live backend is unavailable"};
    }
#endif
    if((dh_control_boundary_kind((unsigned)slot)==DH_CONTROL_ROOT)!=!!control)
        return @{@"ok":@NO,@"error":@"normal-return and native-control roots use separate arm modes"};
    char controlError[256]={0};if(control && !dh_control_prepare(controlError,sizeof(controlError)))return @{@"ok":@NO,@"error":@(controlError)};
    if (!extras.snapshotOnly) {
        unsigned maxAllowed = (extras.traceMode != DH_LIVE_MODE_FULL) ? DH_LIVE_COMPACT_MAX_INSNS : DH_LIVE_MAX_INSNS;
        if (!count || count>maxAllowed || milliseconds<1 || milliseconds>DH_LIVE_MAX_MS)
            return @{@"ok":@NO,@"error":extras.traceMode != DH_LIVE_MODE_FULL
                ? @"compact/edges live budget requires 1..524288 instructions / 1..30000 milliseconds"
                : @"live record budget requires 1..65536 instructions / 1..30000 milliseconds"};
        if (extras.traceMode != DH_LIVE_MODE_FULL && recordSimd)
            return @{@"ok":@NO,@"error":@"record_simd is only supported in full trace_mode"};
        if (skipInsns > 5000000ULL)
            return @{@"ok":@NO,@"error":@"skip_insns must be within 0..5000000"};
        if (pcRangeCount > 16)
            return @{@"ok":@NO,@"error":@"pc_ranges supports at most 16 ranges"};
        if (onlyPcCount > 16)
            return @{@"ok":@NO,@"error":@"only_at_pcs supports at most 16 PCs"};
        if (recordSimd && count > DH_LIVE_SIMD_MAX_INSNS)
            return @{@"ok":@NO,@"error":@"record_simd:true supports at most 16384 instructions to prevent device OOM; pass record_simd:false for up to 65536"};
    }
    if ([DHLogStore shared].paused || [[DHLogStore shared] isPausedForCategory:DHCategoryOther])
        return @{@"ok":@NO,@"error":@"resume global/other capture before arming a live trace"};
    pthread_mutex_lock(&sessionLock);
    DHLiveSession *active=atomic_load(&armedSession);
    if (active && atomic_load(&active->state)<=LIVE_RUNNING) {
        pthread_mutex_unlock(&sessionLock);return @{@"ok":@NO,@"error":@"live session busy; cancel pending capture or wait for completion"};
    }
    if (sessionCount>=8) {
        int evictIdx=-1;
        for (unsigned pass=0; pass<2 && evictIdx<0; pass++) {
            for (unsigned i=0; i<sessionCount; i++) {
                DHLiveSession *cand=sessions[i];
                int st=atomic_load_explicit(&cand->state,memory_order_acquire);
                if (st<=LIVE_RUNNING || cand->control.vmAbandoned) continue;
                if (atomic_load_explicit(&cand->readers,memory_order_acquire)!=0) continue;
                if (pass==0 && st!=LIVE_CANCELLED && st!=LIVE_FAILED) continue;
                evictIdx=(int)i;
                break;
            }
        }
        if (evictIdx<0) {
            pthread_mutex_unlock(&sessionLock);return @{@"ok":@NO,@"error":@"live session busy or eight retained sessions in use; retry after pending read finishes or restart target"};
        }
        DHLiveSession *evicted=sessions[evictIdx];
        disarm_if_matches(evicted);
        free_session_buffers(evicted);
        DHLiveSession *oldestRetired = retiredSessions[retiredCursor];
        if (oldestRetired) free(oldestRetired);
        retiredSessions[retiredCursor] = evicted;
        retiredCursor = (retiredCursor + 1u) % 64u;
        for (unsigned i=(unsigned)evictIdx; i+1<sessionCount; i++) sessions[i]=sessions[i+1];
        sessions[--sessionCount]=NULL;
    }
    DHLiveSession *s=calloc(1,sizeof(*s));
    if (!s) {pthread_mutex_unlock(&sessionLock);return @{@"ok":@NO,@"error":@"live allocation failed"};}
    s->capacity=extras.snapshotOnly?0:count;s->timeBudget=milliseconds;s->target=target;s->original=original;s->slot=slot;s->threadFilter=threadID;
    s->skipInsns=skipInsns;s->skipped=0;s->filtered=0;s->recordSimd=(!extras.snapshotOnly && recordSimd)?1:0;s->recordMem=(!extras.snapshotOnly && recordMem)?1:0;s->captureCallstack=captureCallstack?1:0;
    s->snapshotOnly=extras.snapshotOnly?1:0;
    s->stackCap=stackCap;
    if (stackCap > 0) s->stackBuf = calloc(1, stackCap);
    s->traceMode=extras.traceMode;
#if DH_HAVE_QBDI
    s->preCbId=QBDI_INVALID_EVENTID;
    s->postCbId=QBDI_INVALID_EVENTID;
#endif
    s->lastRecIdx=-1;
    s->startPc=startPc;s->startedRecording=(startPc==0)?1:0;
    if (pcRanges && pcRangeCount > 0) {
        memcpy(s->pcRanges, pcRanges, pcRangeCount * sizeof(DHLivePcRange));
        s->pcRangeCount = pcRangeCount;
    }
    if (onlyPcs && onlyPcCount > 0) {
        memcpy(s->onlyPcs, onlyPcs, onlyPcCount * sizeof(uint64_t));
        s->onlyPcCount = onlyPcCount;
    }
    BOOL ready = (!stackCap || s->stackBuf != NULL);
    if (!extras.snapshotOnly) {
#if DH_HAVE_QBDI
        if (s->traceMode != DH_LIVE_MODE_FULL) {
            s->compactRecords = calloc(count, sizeof(DHLiveCompactRecord));
        } else {
            s->records = calloc(count, sizeof(DHLiveInstruction));
            if (recordSimd) s->simdRecords = calloc(count, sizeof(DHLiveSimd));
        }
        if (recordMem) s->memRecords=calloc(count,sizeof(DHLiveMemRecord));
        size_t page=(size_t)getpagesize(),usable=2*1024*1024;s->mappingSize=usable+2*page;
        s->mapping=mmap(NULL,s->mappingSize,PROT_NONE,MAP_PRIVATE|MAP_ANON,-1,0);
        BOOL hasRecBuf = (s->traceMode != DH_LIVE_MODE_FULL) ? (s->compactRecords != NULL) : (s->records != NULL);
        ready = ready && hasRecBuf && (!recordSimd || s->simdRecords) && (!recordMem || s->memRecords) && s->mapping!=MAP_FAILED && !mprotect((char *)s->mapping+page,usable,PROT_READ|PROT_WRITE);
        if (ready) {
            s->transfer.analysisTop=(char *)s->mapping+page+usable;
            Options options=(Options)(control?dh_control_option():0);qbdi_initVM(&s->vm,NULL,NULL,options);
            ready=s->vm && qbdi_addInstrumentedModuleFromAddr(s->vm,target);
            if (ready) {
                if(control)ready=dh_control_initialize(&s->control,s->vm,&s->transfer,target,controlError,sizeof(controlError));
                qbdi_addInstrumentedRange(s->vm,original,original+128);
                // IDH-08: Instrument optional extra companion frameworks and anonymous/unpacked code ranges.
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
                                if (ih && qbdi_addInstrumentedModuleFromAddr(s->vm, (rword)(uintptr_t)ih)) {
                                    s->extraModulesAdded++;
                                }
                                break;
                            }
                        }
                    }
                }
                for (unsigned ri = 0; ri < extras.extraRangeCount; ri++) {
                    qbdi_addInstrumentedRange(s->vm, (rword)extras.extraRanges[ri].start, (rword)extras.extraRanges[ri].end);
                    s->extraRangesAdded++;
                }
                s->preCbId = qbdi_addCodeCB(s->vm,QBDI_PREINST,live_instruction,s,0);
                ready=ready && s->preCbId != QBDI_INVALID_EVENTID &&
                    qbdi_addVMEventCB(s->vm,(VMEvent)(QBDI_EXEC_TRANSFER_CALL|QBDI_EXEC_TRANSFER_RETURN),live_transfer,s)!=QBDI_INVALID_EVENTID;
                if (ready && recordMem) {
                    s->postCbId = qbdi_addCodeCB(s->vm, QBDI_POSTINST, live_instruction_post, s, 0);
                    ready = qbdi_recordMemoryAccess(s->vm, QBDI_MEMORY_READ_WRITE) && s->postCbId != QBDI_INVALID_EVENTID;
                }
            }
        }
#endif
    }
    if (!ready) {
#if DH_HAVE_QBDI
        if (s->vm) qbdi_terminateVM(s->vm);
#endif
        if (s->mapping && s->mapping!=MAP_FAILED) munmap(s->mapping,s->mappingSize);
        free(s->stackBuf);free(s->memRecords);free(s->simdRecords);free(s->compactRecords);free(s->records);free(s);pthread_mutex_unlock(&sessionLock);
        return @{@"ok":@NO,@"error":@"live VM/range/callback preparation failed before arming; target not executed"};
    }
    uint64_t sid=nextSessionId++;s->id=sid;sessions[sessionCount++]=s;strlcpy(s->stop,"awaiting-real-call",sizeof(s->stop));
    atomic_store(&s->state,LIVE_ARMED);atomic_store_explicit(&armedSession,s,memory_order_release);
    pthread_mutex_unlock(&sessionLock);
    NSString *modeName = s->snapshotOnly ? @"snapshot" : (s->traceMode == DH_LIVE_MODE_EDGES ? @"edges" : (s->traceMode == DH_LIVE_MODE_COMPACT ? @"compact" : @"full"));
    return @{@"ok":@YES,@"traceId":trace_id(sid),@"executionMode":s->snapshotOnly?@"live-snapshot-only":@"live-next-call",@"state":@"armed",
        @"snapshotOnly":@(s->snapshotOnly!=0),@"stackBytes":@(s->stackCap),
        @"traceMode":modeName,@"extraModulesAdded":@(s->extraModulesAdded),@"extraRangesAdded":@(s->extraRangesAdded),
        @"slot":@(slot),@"target":hex64(target),@"recordBudget":@(s->capacity),@"skipInsns":@(skipInsns),
        @"startPc":startPc?hex64(startPc):(id)[NSNull null],@"pcRangeCount":@(pcRangeCount),
        @"onlyPcCount":@(onlyPcCount),@"recordSimd":@(s->recordSimd!=0),@"recordMem":@(s->recordMem!=0),
        @"captureCallstack":@(captureCallstack?YES:NO),
        @"normalReturnRequired":@(!control),@"nativeControl":@(control!=0)};
}
NSDictionary *DHLiveArm(int slot,uint64_t target,uint64_t original,unsigned count,unsigned milliseconds,uint64_t threadID) {
    return live_arm(slot,target,original,count,milliseconds,threadID,0,0,count<=DH_LIVE_SIMD_MAX_INSNS,NO,YES,0,NULL,0,NULL,0);
}
NSDictionary *DHLiveArmEx(int slot,uint64_t target,uint64_t original,unsigned count,unsigned milliseconds,uint64_t threadID,uint64_t skipInsns,BOOL recordSimd,BOOL captureCallstack,uint64_t startPc,const DHLivePcRange *pcRanges,unsigned pcRangeCount) {
    return live_arm(slot,target,original,count,milliseconds,threadID,0,skipInsns,recordSimd,NO,captureCallstack,startPc,pcRanges,pcRangeCount,NULL,0);
}
NSDictionary *DHLiveArmVmp(int slot,uint64_t target,uint64_t original,unsigned count,unsigned milliseconds,uint64_t threadID,uint64_t skipInsns,BOOL recordSimd,BOOL recordMem,BOOL captureCallstack,uint64_t startPc,const DHLivePcRange *pcRanges,unsigned pcRangeCount,const uint64_t *onlyPcs,unsigned onlyPcCount) {
    return live_arm(slot,target,original,count,milliseconds,threadID,0,skipInsns,recordSimd,recordMem,captureCallstack,startPc,pcRanges,pcRangeCount,onlyPcs,onlyPcCount);
}
NSDictionary *DHLiveControlPrepare(uint64_t address,const dh_hook_options *options) {
    if(!options || !address)return @{@"ok":@NO,@"error":@"native control address and fixed GPR ABI required"};
    char validation[256]={0};if(dh_thunk_validate_options(options,validation,sizeof(validation)) || !options->abi_declared || !options->capture_return)return @{@"ok":@NO,@"error":validation[0]?@(validation):@"control root requires fixed GPR ABI and return capture"};
    int savedInternal=dh_in_hook;dh_in_hook=1;
    Dl_info target={0},agent={0};dladdr((void *)rawcode(address),&target);dladdr((void *)rawcode((uint64_t)DHLiveControlPrepare),&agent);
    dh_in_hook=savedInternal;
    NSString *path=target.dli_fname?@(target.dli_fname):@"",*bundle=NSBundle.mainBundle.bundlePath?:@"";
    NSString *owned=[[@(agent.dli_fname?:"") stringByDeletingLastPathComponent] stringByAppendingPathComponent:@"IDHControlFixtures.dylib"];
    BOOL appCode=target.dli_fbase==(const void *)_dyld_get_image_header(0) ||
        (bundle.length && [path hasPrefix:[bundle stringByAppendingString:@"/"]]) || [path hasPrefix:[NSHomeDirectory() stringByAppendingString:@"/"]] || [path isEqual:owned];
    if(!appCode || (target.dli_fbase==agent.dli_fbase && target.dli_fbase!=(const void *)_dyld_get_image_header(0)))
        return @{@"ok":@NO,@"error":@"native-control root must be App/owned fixture code; system runtimes and Agent helpers stay opaque"};
    DHLiveSession *active=atomic_load_explicit(&armedSession,memory_order_acquire);
    if(active && atomic_load(&active->state)<=LIVE_RUNNING)return @{@"ok":@NO,@"error":@"a live session is already armed or running"};
    char error[512]={0};if(!dh_control_prepare(error,sizeof(error)))return @{@"ok":@NO,@"error":@(error)};
    int slot=dh_thunk_install_native_boundary(address,DH_CONTROL_ROOT,options,"QBDI native control root",error,sizeof(error));
    return slot<0?@{@"ok":@NO,@"error":@(error)}:@{@"ok":@YES,@"slot":@(slot),@"target":hex64(address),@"inactiveBehavior":@"silent native forwarding on original SP/LR",@"patchRetainedUntilRestart":@YES};
}
NSDictionary *DHLiveControlArm(int slot,unsigned count,unsigned milliseconds,uint64_t thread) {
    return DHLiveControlArmEx(slot, count, milliseconds, thread, 0, count<=DH_LIVE_SIMD_MAX_INSNS, YES, 0, NULL, 0);
}
NSDictionary *DHLiveControlArmEx(int slot,unsigned count,unsigned milliseconds,uint64_t thread,uint64_t skipInsns,BOOL recordSimd,BOOL captureCallstack,uint64_t startPc,const DHLivePcRange *pcRanges,unsigned pcRangeCount) {
    return DHLiveControlArmVmp(slot, count, milliseconds, thread, skipInsns, recordSimd, NO, captureCallstack, startPc, pcRanges, pcRangeCount, NULL, 0);
}
NSDictionary *DHLiveControlArmVmp(int slot,unsigned count,unsigned milliseconds,uint64_t thread,uint64_t skipInsns,BOOL recordSimd,BOOL recordMem,BOOL captureCallstack,uint64_t startPc,const DHLivePcRange *pcRanges,unsigned pcRangeCount,const uint64_t *onlyPcs,unsigned onlyPcCount) {
    NSDictionary *breakpoint=DHControlState()[@"breakpointBackend"];
    if([breakpoint[@"ready"] boolValue] && ![breakpoint[@"ownsTaskBreakpointPort"] boolValue])return @{@"ok":@NO,@"error":@"Mach checkpoint port ownership changed; restart the target before arming"};
    uint64_t target=0,original=0;if(!dh_thunk_control_enabled((unsigned)slot) || !dh_thunk_live_target(slot,&target,&original))return @{@"ok":@NO,@"error":@"slot must be an enabled native-control root"};
    return live_arm(slot,target,original,count,milliseconds,thread,1,skipInsns,recordSimd,recordMem,captureCallstack,startPc,pcRanges,pcRangeCount,onlyPcs,onlyPcCount);
}
static void capture_entry(DHLiveSession *s,const DHCPUContext *entry,uint64_t token,uint64_t thread,int savedErrno) {
    s->entry=*entry;s->entry.pc=s->target;s->token=token;s->threadID=thread;s->savedErrno=savedErrno;
    s->transfer.thunkSP=(uintptr_t)entry-0x130;
    uintptr_t top=(uintptr_t)pthread_get_stackaddr_np(pthread_self());size_t length=pthread_get_stacksize_np(pthread_self());
    s->stackLength = 0;
    if(s->stackBuf && s->stackCap > 0 && entry->sp>=top-length && entry->sp<top)
        vm_read_overwrite(mach_task_self(),entry->sp,MIN((size_t)s->stackCap,top-entry->sp),(vm_address_t)s->stackBuf,&s->stackLength);
    if (s->captureCallstack) {
        dh_unwind_capture(&s->entry,s->target,&s->stack);
    } else {
        memset(&s->stack, 0, sizeof(s->stack));
        s->stack.pc[0] = rawcode(s->target);
        s->stack.sp[0] = s->entry.sp;
        s->stack.count = 1;
        s->stack.stopReason = DH_UNWIND_SKIPPED;
    }
}
static void detach_control(DHLiveSession *s,unsigned observation,const char *reason,int state) {
    s->exitObservation=observation;s->control.abortCount=DHFlowGuardDetach(s->token,s->control.aborted,DH_CALL_DEPTH_MAX);
    if(!s->control.abortCount) {
        DHCallContext call=dh_thunk_detach_control((unsigned)s->slot,s->token,&s->entryCall);
        s->control.aborted[s->control.abortCount++]=(DHControlAbortedCall){.slot=(unsigned)s->slot,.token=s->token,.call=call};
    }
    strlcpy(s->stop,reason,sizeof(s->stop));s->finished=DHMonotonicNS();atomic_store_explicit(&s->state,state,memory_order_release);disarm_if_matches(s);
}
void dh_live_control_escape(void *transfer,const char *reason,unsigned observation) {
    DHLiveSession *s=transfer;inLive=0;dh_in_hook=s->originalInternal;detach_control(s,observation,reason,LIVE_ESCAPED);
}
void *dh_live_control_claim(uint64_t slot,const DHCPUContext *cpu) {
#if DH_HAVE_QBDI
    DHLiveSession *s=atomic_load_explicit(&armedSession,memory_order_acquire);
    if(!s || !s->control.enabled || s->slot!=slot || inLive || dh_control_is_owner() || dh_in_hook || dh_thunk_in_handler() || !dh_thunk_control_enabled((unsigned)slot))return NULL;
    int saved=errno;uint64_t thread=0;pthread_threadid_np(NULL,&thread);
    if(s->threadFilter && s->threadFilter!=thread){errno=saved;return NULL;}
    int expected=LIVE_ARMED;if(!atomic_compare_exchange_strong(&s->state,&expected,LIVE_RUNNING)){errno=saved;return NULL;}
    s->originalInternal=dh_in_hook;
    dh_in_hook=1;
    uint64_t token=dh_thunk_handler(slot,(uint64_t *)cpu->x,cpu->sp,cpu->x[30],cpu);
    s->entryCall=dh_thunk_control_entry_context(token);
    capture_entry(s,cpu,token,thread,saved);
    dh_in_hook=s->originalInternal;
    if(!token || token>>63 || !s->entryCall.tracked){s->started=DHMonotonicNS();detach_control(s,4,"capture-context-unavailable",LIVE_FAILED);errno=saved;return NULL;}
    errno=saved;return &s->transfer;
#else
    (void)slot;(void)cpu;return NULL;
#endif
}
void *dh_live_control_resume(void *transfer,const DHCPUContext *cpu,uint64_t pc,unsigned reason) {
    DHLiveSession *s=transfer;int saved=errno;s->exit=*cpu;s->exit.pc=pc;s->guestErrno=saved;s->resumed=reason;s->nativeRestore=0;errno=saved;return transfer;
}
int dh_live_native_handoff(DHLiveTransfer *transfer) {return ((DHLiveSession *)transfer)->nativeRestore!=0;}
DHLiveTransfer *dh_live_claim(uint64_t slot,uint64_t original,const DHCPUContext *entry,uint64_t token) {
    int savedErrno=errno;
    DHLiveSession *s=atomic_load_explicit(&armedSession,memory_order_acquire);
    if (!s || s->control.enabled || inLive || !token || (token>>63) || s->slot!=slot || original!=s->original) return NULL;
#if !DH_HAVE_QBDI
    if (!s->snapshotOnly) return NULL;
#endif
    uint64_t threadID=0;pthread_threadid_np(NULL,&threadID);
    if (s->threadFilter && s->threadFilter!=threadID) return NULL;
    int expected=LIVE_ARMED;
    if (!atomic_compare_exchange_strong(&s->state,&expected,LIVE_RUNNING)) return NULL;
    capture_entry(s,entry,token,threadID,savedErrno);
    if (s->snapshotOnly) {
        // Atomic entry snapshot without entering QBDI: return NULL so the thunk restores
        // all entry registers and forwards natively to the original target.
        uint64_t now = DHMonotonicNS();
        s->started = now;
        s->finished = now;
        s->exit = s->entry;
        s->guestErrno = savedErrno;
        s->callOK = 1;
        strlcpy(s->stop, "snapshot-only", sizeof(s->stop));
        atomic_store_explicit(&s->state, LIVE_DONE, memory_order_release);
        disarm_if_matches(s);
        errno = savedErrno;
        return NULL;
    }
    return &s->transfer;
}
DHCPUContext *dh_live_run(DHLiveTransfer *transfer) {
#if DH_HAVE_QBDI
    DHLiveSession *s=(DHLiveSession *)transfer;
    unsigned resumed=s->resumed;s->resumed=0;
    int internal=dh_in_hook;dh_in_hook=1;inLive=1;
    if(!resumed) {
        s->started=DHMonotonicNS();s->guestErrno=s->savedErrno;
        if(s->control.enabled && !dh_control_begin(&s->control,&s->entry,s->threadID)) {
            s->exit=s->entry;s->exit.pc=s->original;s->nativeRestore=1;
            dh_control_finish(&s->control);detach_control(s,4,"native-continuation-unavailable",LIVE_FAILED);
            inLive=0;dh_in_hook=internal;errno=s->savedErrno;return &s->exit;
        }
    }
    DHCPUContext current=resumed?s->exit:s->entry;uint64_t start=resumed?current.pc:s->original;
    GPRState *g=qbdi_getGPRState(s->vm);FPRState *f=qbdi_getFPRState(s->vm);
    memset(g,0,sizeof(*g));memcpy(&g->x0,current.x,sizeof(current.x));
    g->sp=current.sp;g->pc=start;g->nzcv=current.nzcv;
    memcpy(&f->v0,current.q,sizeof(current.q));f->fpcr=current.fpcr;f->fpsr=current.fpsr;
    errno=s->guestErrno;s->nativeRequested=0;s->nativeRestore=0;
    // QBDI 按执行块备份 guest errno；仅设置宿主 TLS 不会初始化它。
    qbdi_setErrno(s->vm,(uint32_t)s->guestErrno);
    s->callOK=resumed==2?1:qbdi_run(s->vm,start,rawcode(s->entry.x[30]));
    s->guestErrno=(int)qbdi_getErrno(s->vm);
    int returnedErrno=s->guestErrno;s->finished=DHMonotonicNS();
    s->exit=s->entry;memcpy(s->exit.x,&g->x0,sizeof(s->exit.x));s->exit.sp=g->sp;s->exit.pc=rawcode(g->pc);s->exit.nzcv=g->nzcv;
    memcpy(s->exit.q,&f->v0,sizeof(s->exit.q));s->exit.fpcr=f->fpcr;s->exit.fpsr=f->fpsr;
    if(s->control.enabled && s->nativeRequested) {
        dh_control_handoff(&s->control,&s->exit);s->nativeRestore=1;
        inLive=0;dh_in_hook=internal;errno=returnedErrno;return &s->exit;
    }
    dh_control_finish(&s->control);
    qbdi_terminateVM(s->vm);s->vm=NULL;inLive=0;
    if(s->control.enabled && (!s->callOK || s->exit.pc!=rawcode(s->entry.x[30]) || s->exit.sp!=s->entry.sp)) {
        if(!s->callOK && !s->count){s->exit=s->entry;s->exit.pc=s->original;}
        s->nativeRestore=1;detach_control(s,4,"control-run-unfinished-native-forward",LIVE_FAILED);
        dh_in_hook=internal;errno=returnedErrno;return &s->exit;
    }
    if (!s->callOK && !s->count) {
        strlcpy(s->stop,"not-executed-native-forward",sizeof(s->stop));atomic_store(&s->state,LIVE_FAILED);disarm_if_matches(s);
        dh_in_hook=internal;errno=s->savedErrno;return NULL;
    }
    if (!s->truncated) strlcpy(s->stop,"normal-return",sizeof(s->stop));
    dh_thunk_live_post(s->slot,&s->exit,&s->entry,s->token,s->original);
    s->nativeRestore=s->control.enabled;
    atomic_store_explicit(&s->state,LIVE_DONE,memory_order_release);disarm_if_matches(s);
    dh_in_hook=internal;errno=returnedErrno;return &s->exit;
#else
    (void)transfer;return NULL;
#endif
}
static NSDictionary *live_read_session(DHLiveSession *s,NSString *identifier,unsigned offset,unsigned limit) {
    int state=atomic_load_explicit(&s->state,memory_order_acquire);
    NSString *name=state==LIVE_ARMED?@"armed":state==LIVE_RUNNING?@"running":state==LIVE_DONE?@"completed":state==LIVE_CANCELLED?@"cancelled":state==LIVE_ESCAPED?@"nonlocal-exit":@"failed";
    NSMutableDictionary *r=[@{@"ok":@YES,@"traceId":identifier,@"state":name,@"executionMode":s->snapshotOnly?@"live-snapshot-only":(s->control.enabled?@"live-native-control":@"live"),
        @"snapshotOnly":@(s->snapshotOnly!=0),@"stackBytesRequested":@(s->stackCap),
        @"processGeneration":DHProcessGeneration(),@"slot":@(s->slot),@"syntheticCall":@NO,@"inputPointerSubstitution":@NO} mutableCopy];
    if (state==LIVE_ARMED || state==LIVE_RUNNING) return r; // 不读取正在写的快照。
    r[@"stopReason"]=state==LIVE_CANCELLED?@"cancelled-before-call":@(s->stop);r[@"recordingTruncated"]=@(s->truncated!=0);r[@"count"]=@(s->count);
    if(s->control.enabled) {
#if DH_HAVE_QBDI
        pthread_mutex_lock(&sessionLock);
        if(s->vm && !s->control.vmAbandoned){qbdi_terminateVM(s->vm);s->vm=NULL;}
        pthread_mutex_unlock(&sessionLock);
#endif
        unsigned expected=0;
        if(atomic_compare_exchange_strong_explicit(&s->abortEmission,&expected,1,memory_order_acq_rel,memory_order_relaxed))
            for(unsigned i=0;i<s->control.abortCount;i++)dh_thunk_emit_control_abort(&s->control.aborted[i],s->stop,s->threadID,s->finished,s->exitObservation);
        r[@"controlFlow"]=DHControlSnapshot(&s->control);r[@"normalReturnRequired"]=@NO;
    }
    if(state==LIVE_CANCELLED || (state!=LIVE_DONE && !s->control.enabled))return r;
    BOOL returned=s->snapshotOnly ? (state==LIVE_DONE && s->callOK) : (state==LIVE_DONE && s->callOK && s->exit.pc==rawcode(s->entry.x[30]) && s->exit.sp==s->entry.sp);
    r[@"callCompleted"]=@(returned);r[@"threadId"]=@(s->threadID);r[@"callId"]=DHCallID(s->token>>63?0:s->token);
    r[@"target"]=hex64(s->target);r[@"originalTrampoline"]=hex64(s->original);
    r[@"durationNs"]=hex64(s->finished-s->started);r[@"nativeTransferEvents"]=@(s->transfers);
    r[@"coverage"]=s->control.enabled?@"target module plus original trampoline; native boundaries preserve original SP/LR; exact return/landing/jump continuation; native helper instructions unexpanded":@"target module plus original trampoline; native transfers counted, not expanded";
    r[@"contextCoverage"]=s->control.enabled?@"x0-x30/SIMD/flags snapshots, original SP/stack/thread/TLS; standard native call boundaries use IP0/IP1 scratch; no synthetic argument call":@"x0-x30, original SP/stack, q0-q31, NZCV/FPCR/FPSR, original thread/TLS; no synthetic argument call";
    r[@"entry"]=cpu_dictionary(&s->entry);r[!s->control.enabled || returned?@"exit":@"lastBoundaryCPU"]=cpu_dictionary(&s->exit);
    r[@"entryErrno"]=@(s->savedErrno);if(!s->control.enabled || returned)r[@"exitErrno"]=@(s->guestErrno);
#if DH_HAVE_QBDI && defined(QBDI_PTRAUTH)
    r[@"pointerAuthentication"]=@YES;
#else
    r[@"pointerAuthentication"]=@NO;
#endif
    NSString *stackHex = (s->stackBuf && s->stackLength > 0)
        ? DHHexFromData([NSData dataWithBytes:s->stackBuf length:s->stackLength])
        : @"";
    r[@"entryStack"]=@{@"address":hex64(s->entry.sp),@"hex":stackHex,@"capturedBytes":@(s->stackLength),@"requestedBytes":@(s->stackCap)};
    r[@"stack"]=DHResolveStack(DHStackDictionary(&s->stack),YES);
    r[@"skipped"]=@(s->skipped);r[@"filtered"]=@(s->filtered);r[@"recordSimd"]=@(s->simdRecords!=NULL);r[@"recordMem"]=@(s->memRecords!=NULL);
    r[@"traceMode"]=s->snapshotOnly?@"snapshot":(s->traceMode==DH_LIVE_MODE_EDGES?@"edges":(s->traceMode==DH_LIVE_MODE_COMPACT?@"compact":@"full"));
    r[@"extraModulesAdded"]=@(s->extraModulesAdded);r[@"extraRangesAdded"]=@(s->extraRangesAdded);
    NSMutableArray *records=[NSMutableArray array];limit=MIN(MAX(limit,1),1024);unsigned end=MIN(s->count,offset+limit);
    for (unsigned i=offset;i<end;i++) {
        NSMutableDictionary *row = nil;
        if (s->compactRecords) {
            DHLiveCompactRecord *cr = &s->compactRecords[i];
            row = [@{@"index":@(i),@"pc":hex64(cr->pc),@"sp":hex64(cr->sp),@"nzcv":hex64(cr->nzcv),
                     @"x0":hex64(cr->x0),@"flags":@(cr->flags)} mutableCopy];
        } else {
            DHLiveInstruction *p=&s->records[i];NSMutableArray *registers=[NSMutableArray array];
            for (unsigned j=0;j<31;j++) [registers addObject:hex64(p->x[j])];
            row=[@{@"index":@(i),@"pc":hex64(p->pc),@"sp":hex64(p->sp),@"nzcv":hex64(p->nzcv),
                @"x0_x30":registers,@"fpcr":hex64(p->fpcr),@"fpsr":hex64(p->fpsr),@"mnemonic":@(p->mnemonic),@"disassembly":@(p->disassembly)} mutableCopy];
        }
        if (s->memRecords && s->memRecords[i].n > 0) {
            DHLiveMemRecord *mr = &s->memRecords[i];
            NSMutableArray *marr = [NSMutableArray arrayWithCapacity:mr->n];
            for (uint8_t m = 0; m < mr->n && m < DH_LIVE_MAX_MEM; m++) {
                NSString *opStr = mr->acc[m].op == 3 ? @"rw" : (mr->acc[m].op == 2 ? @"w" : @"r");
                [marr addObject:@{
                    @"op": opStr,
                    @"addr": hex64(mr->acc[m].addr),
                    @"size": @(mr->acc[m].size),
                    @"val": hex64(mr->acc[m].val),
                }];
            }
            row[@"mem"] = marr;
        }
        if (s->simdRecords) {
            NSMutableArray *simd=[NSMutableArray arrayWithCapacity:32];
            for (unsigned j=0;j<32;j++) [simd addObject:[NSString stringWithFormat:@"%016llx%016llx",(uint64_t)(s->simdRecords[i].q[j]>>64),(uint64_t)s->simdRecords[i].q[j]]];
            row[@"q0_q31"]=simd;
        }
        [records addObject:row];
    }
    r[@"instructions"]=records;r[@"offset"]=@(offset);r[@"nextOffset"]=end<s->count?@(end):[NSNull null];return r;
}
NSDictionary *DHLiveRead(NSString *identifier,unsigned offset,unsigned limit) {
    pthread_mutex_lock(&sessionLock);
    DHLiveSession *s=find_session(identifier);
    if (s) atomic_fetch_add_explicit(&s->readers,1,memory_order_acq_rel);
    pthread_mutex_unlock(&sessionLock);
    if (!s) return @{@"ok":@NO,@"error":@"traceId not retained in this process generation"};
    NSDictionary *res=live_read_session(s,identifier,offset,limit);
    atomic_fetch_sub_explicit(&s->readers,1,memory_order_release);
    return res;
}
NSDictionary *DHLiveCancel(NSString *identifier) {
    pthread_mutex_lock(&sessionLock);DHLiveSession *s=find_session(identifier);
    if (!s) {pthread_mutex_unlock(&sessionLock);return @{@"ok":@NO,@"error":@"unknown traceId"};}
    int expected=LIVE_ARMED;BOOL cancelled=atomic_compare_exchange_strong(&s->state,&expected,LIVE_CANCELLED);
    if (cancelled) {
        disarm_if_matches(s);
        if (atomic_load_explicit(&s->readers,memory_order_acquire)==0) {
            free_session_buffers(s);
        }
#if DH_HAVE_QBDI
        else if (s->vm) {qbdi_terminateVM(s->vm);s->vm=NULL;}
#endif
    }
    pthread_mutex_unlock(&sessionLock);
    return @{@"ok":@(cancelled),@"error":cancelled?@"":@"only pending capture can be cancelled; an executing native call is never aborted"};
}
NSDictionary *DHLiveState(void) {
    pthread_mutex_lock(&sessionLock);unsigned count=sessionCount;DHLiveSession *s=atomic_load(&armedSession);int state=s?atomic_load(&s->state):0;
    pthread_mutex_unlock(&sessionLock);return @{@"retainedSessions":@(count),@"maxSessions":@8,@"armedOrRunning":@(state==LIVE_ARMED || state==LIVE_RUNNING)};
}
