// dh_thunk.m — 见 dh_thunk.h
//
// 仅 arm64 / arm64e。其它架构下 thunk 表与安装 API 退化为空实现(编译期屏蔽)。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <pthread.h>
#import <stdatomic.h>
#include <mach/mach.h>
#include <mach/vm_region.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <dlfcn.h>
#include <string.h>
#include <strings.h>
#include <ptrauth.h>
#import "dh_thunk.h"
#import "log_store.h"
#import "dh_health.h"
#import "fishhook.h"
#include "dh_method_arg_type.h"
#include "dh_vm_map.h"
#import "dh_event.h"
#include "dh_call_context.h"
#import "dh_unwind.h"
#import "dh_flow.h"
#include "../trace/dh_control_breakpoint.h"
#import "dh_flow_swift.h"
#import "../trace/qbdi_live.h"
#import "../trace/qbdi_control.h"
#include <errno.h>

// 内联后端按实际链接切片决定；arm64e Dobby 输出已签名函数指针，而 thunk 使用原始 br/blr。
#ifndef DH_HAVE_INLINE
#define DH_HAVE_INLINE 1
#endif

#if DH_HAVE_INLINE
#include "dobby.h"
extern int DobbyHookWithContext(void *,void *,void **);
extern int DobbyHookWithContextNear(void *,void *,void **);
extern const char *DobbyNearContextLastError(void);
extern int DobbyHookWithContextBreakpoint(void *,void *,void **);
#endif

int dh_thunk_inline_available(void) {
#if DH_HAVE_INLINE && (defined(__arm64__) || defined(__aarch64__))
    return 1;
#else
    return 0;
#endif
}

// asm 尾调用要用的「原函数指针表」—— thunk 用 slot 索引它跳转。必须是全局符号(asm 引用)。
void *g_dh_thunk_orig[DH_THUNK_TOTAL_COUNT];

// 需要记录返回值的槽位标记 (1 = 走 post 路径: 先调原函数, 抓到返回值再返回)。
// 必须是全局符号, 汇编里按 slot 索引读。
uint8_t g_dh_thunk_post[DH_THUNK_TOTAL_COUNT];
uint16_t g_dh_thunk_stack_bytes[DH_THUNK_TOTAL_COUNT];

// 槽位注册表 (单调分配; 软停不回收, 硬停后退休)。
typedef struct {
    char             name[160];
    _Atomic uint64_t hits;
    _Atomic uint64_t hits_baseline;
    _Atomic uint64_t filtered_hits;
    _Atomic int      enabled;
    _Atomic int      auto_paused;     // 达到 max_hits 自动软停 (partial=true)
    _Atomic int      retired;         // 已硬卸载: 原代码已恢复, 槽位不再复用
    int              risky_target;    // inline 非符号/非函数起点/外部镜像标记
    _Atomic int      describe_args;   // method hook: 记录时反引用前几个参数内容
    _Atomic int      describe_max_bytes;
    _Atomic int      disable_callstack; // 1 = 跳过 libunwind 栈回溯（VMP/无 CFI 帧防崩）
    _Atomic uint64_t max_hits;
    _Atomic unsigned int sample_every;
    unsigned int     method_arg_count; // 不含 self/_cmd 的真实声明参数数
    int              method_simple_gpr; // 只对单 GPR 标量/指针签名解释参数位置
    uint8_t          method_object_gprs; // 允许作为 ObjC 对象反引用的 x2..x7 位
    unsigned int     method_stack_bytes;
    struct { uint16_t offset; uint8_t size, object; } method_stack_args[26]; // arg6..arg31
    char             argument_types[32][64];
    char             return_type[64];
    _Atomic int      capture_ptr_arg;   // >=0: 抓该寄存器位置的指针参数
    _Atomic int      capture_len_arg;   // >=0: 从该寄存器取长度; -1: 固定长度
    _Atomic int      capture_max_bytes;
    _Atomic int      capture_return;   // 1 = post 路径, 记录返回值
    _Atomic int      capture_after;    // 1 = capture_ptr_arg 指向「调用后才写好的输出缓冲」
    char             capture_multi[96];        // 多窗口: "x0:64,x3:32,x5:128" (空=关闭)
    _Atomic int      capture_multi_ready;      // 1 = capture_multi 内容完整可读
    char             capture_ret_multi[96];  // 同上, 但作用于「返回值寄存器」(post 路径)
    _Atomic int      capture_ret_multi_ready;
    _Atomic unsigned thread_filter_seq;        // even = stable snapshot, odd = hot-update writer active
    _Atomic int      exclude_main_thread;
    char             thread_name[64];
    char             exclude_thread_name[64];
    dh_hook_kind     kind;
    char             import_symbol[256]; // fishhook keeps this pointer for future images
    int              used;
    void            *target;          // inline: DobbyHook 的目标地址
    void            *method;          // method: Method 指针 (硬卸载恢复 IMP)
    uint8_t          saved[32];       // inline: 安装前的原始入口字节 (硬卸载恢复)
    int              saved_len;
    uint8_t          patched[32];     // inline: Dobby 安装后的入口字节 (硬卸载后重装同目标时复用)
    int              patched_len;
} dh_slot_t;

static dh_slot_t g_slots[DH_THUNK_TOTAL_COUNT];
static _Atomic int g_next_slot = 0;
static _Atomic int g_next_control_slot = DH_THUNK_COUNT;
static pthread_mutex_t g_install_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread const dh_hook_options *g_pending_options;
static __thread const char *g_pending_method_label;

static int dh_thunk_install_method_labeled(const char *className, const char *selector, int classMethod, const char *label);
static __thread unsigned g_pending_control_kind;
static dh_hook_options g_slot_options[DH_THUNK_TOTAL_COUNT];
static NSDictionary *g_slot_targets[DH_THUNK_TOTAL_COUNT];
static _Atomic int g_slot_published[DH_THUNK_TOTAL_COUNT];
static _Atomic uint64_t g_slot_inflight[DH_THUNK_TOTAL_COUNT];
static void dh_prepare_slot_options(int slot);
static BOOL dh_addr_is_executable(uint64_t addr);
enum { DH_NATIVE_ADAPTERS=16 };
typedef struct {void *target,*replacement;void **original;char owner[80],signature[80];int ready;} DHNativeAdapter;
static DHNativeAdapter g_adapters[DH_NATIVE_ADAPTERS];static unsigned g_adapter_count;
enum { DH_METHOD_ADAPTERS=64 };
typedef struct {Method method;void *replacement;void **original;char owner[80];} DHMethodAdapter;
static DHMethodAdapter g_method_adapters[DH_METHOD_ADAPTERS];static unsigned g_method_adapter_count;
int dh_thunk_is_inline_patched(uint64_t address) {
    int found=0;
    pthread_mutex_lock(&g_install_lock);
    int count=atomic_load(&g_next_slot); if (count>DH_THUNK_COUNT) count=DH_THUNK_COUNT;
    for (int i=0;i<count;i++)
        if (g_slots[i].used && g_slots[i].kind==DH_HOOK_INLINE &&
            (uint64_t)(uintptr_t)g_slots[i].target==address) { found=1;break; }
    if (!found) {
        int cend = atomic_load(&g_next_control_slot); if (cend > DH_THUNK_TOTAL_COUNT) cend = DH_THUNK_TOTAL_COUNT;
        for (int i=DH_THUNK_COUNT; i<cend; i++)
            if (g_slots[i].used && g_slots[i].kind==DH_HOOK_INLINE &&
                (uint64_t)(uintptr_t)g_slots[i].target==address) { found=1;break; }
    }
    for(unsigned i=0;i<g_adapter_count;i++)if((uint64_t)(uintptr_t)g_adapters[i].target==address){found=1;break;}
    pthread_mutex_unlock(&g_install_lock);
    return found;
}

unsigned dh_thunk_restore_patched_bytes_in_buffer(uint64_t runtimeAddr, uint8_t *buf, size_t len) {
    if (!buf || len == 0 || runtimeAddr == 0) return 0;
    uint64_t bufEnd = runtimeAddr + (uint64_t)len;
    if (bufEnd < runtimeAddr) return 0;
    unsigned restored = 0;
    pthread_mutex_lock(&g_install_lock);
    int ranges[2][2] = {
        {0, MIN(atomic_load_explicit(&g_next_slot, memory_order_acquire), DH_THUNK_COUNT)},
        {DH_THUNK_COUNT, MIN(atomic_load_explicit(&g_next_control_slot, memory_order_acquire), DH_THUNK_TOTAL_COUNT)},
    };
    for (int r = 0; r < 2; r++) {
        for (int i = ranges[r][0]; i < ranges[r][1]; i++) {
            dh_slot_t *s = &g_slots[i];
            if (!s->used || s->kind != DH_HOOK_INLINE || !s->target || s->saved_len <= 0) continue;
            uint64_t tStart = (uint64_t)(uintptr_t)ptrauth_strip(s->target, ptrauth_key_function_pointer);
            uint64_t tEnd = tStart + (uint64_t)s->saved_len;
            if (tEnd <= runtimeAddr || tStart >= bufEnd) continue;
            uint64_t ovStart = tStart > runtimeAddr ? tStart : runtimeAddr;
            uint64_t ovEnd = tEnd < bufEnd ? tEnd : bufEnd;
            memcpy(buf + (ovStart - runtimeAddr), s->saved + (ovStart - tStart), (size_t)(ovEnd - ovStart));
            restored++;
        }
    }
    pthread_mutex_unlock(&g_install_lock);
    return restored;
}
static int dh_unsafe_runtime_symbol(const char *symbol) {
    if (!symbol) return 0;
    if (symbol[0] == '_') symbol++;
    if(DHFlowOwnsImport(symbol))return 1;
    static const char *names[] = {"malloc", "calloc", "realloc", "free", "valloc", "posix_memalign",
        "aligned_alloc", "malloc_zone_malloc", "malloc_zone_calloc", "malloc_zone_realloc",
        "malloc_zone_free", "objc_msgSend", "objc_retain", "objc_release", NULL};
    for (unsigned i = 0; names[i]; i++) if (!strcmp(symbol, names[i])) return 1;
    return 0;
}
static int dh_hot_libc_symbol(const char *symbol) {
    if (!symbol) return 0;
    if (symbol[0] == '_') symbol++;
    static const char *names[] = {
        "memcpy", "memmove", "memset", "bzero", "memcmp",
        "strlen", "strnlen", "strcmp", "strncmp", "strcpy", "strncpy", "strlcpy", "strlcat",
        "pthread_mutex_lock", "pthread_mutex_unlock", "os_unfair_lock_lock", "os_unfair_lock_unlock",
        NULL
    };
    for (unsigned i = 0; names[i]; i++) if (!strcmp(symbol, names[i])) return 1;
    return 0;
}
static uint64_t g_self_text_start = 0;
static uint64_t g_self_text_end = 0;

__attribute__((constructor))
static void dh_self_image_init(void) {
    if (g_self_text_start && g_self_text_end) return;
    Dl_info info = {0};
    if (!dladdr((void *)dh_self_image_init, &info) || !info.dli_fbase) return;
    const struct mach_header_64 *mh = (const struct mach_header_64 *)info.dli_fbase;
    if (mh->magic != MH_MAGIC_64 || mh->filetype != MH_DYLIB) return;
    const uint8_t *cmd = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cmd;
            if (seg->segname[0] == '_' && seg->segname[1] == '_' &&
                seg->segname[2] == 'T' && seg->segname[3] == 'E' &&
                seg->segname[4] == 'X' && seg->segname[5] == 'T' &&
                seg->segname[6] == '\0') {
                g_self_text_start = (uint64_t)(uintptr_t)info.dli_fbase;
                g_self_text_end = g_self_text_start + seg->vmsize;
                break;
            }
        }
        cmd += lc->cmdsize;
    }
}

static BOOL dh_caller_in_self_image(uint64_t lr) {
    uint64_t selfStart = g_self_text_start;
    uint64_t selfEnd = g_self_text_end;
    if (!selfStart || !selfEnd) return NO;
    uint64_t stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)lr, ptrauth_key_return_address);
    return stripped >= selfStart && stripped < selfEnd;
}
int dh_thunk_has_import(const char *name) {
    int found=0;pthread_mutex_lock(&g_install_lock);int n=atomic_load(&g_next_slot);
    for(int i=0;i<n && i<DH_THUNK_COUNT;i++)if(g_slots[i].used && g_slots[i].kind==DH_HOOK_IMPORT && !strcmp(g_slots[i].import_symbol,name)) {found=1;break;}
    pthread_mutex_unlock(&g_install_lock);return found;
}
int dh_thunk_has_method(const char *class_name,const char *selector,int class_method) {
    Class cls=objc_getClass(class_name);Method method=class_method?class_getClassMethod(cls,sel_registerName(selector)):class_getInstanceMethod(cls,sel_registerName(selector));
    int found=0;pthread_mutex_lock(&g_install_lock);int count=atomic_load(&g_next_slot);
    for(int i=0;i<count && i<DH_THUNK_COUNT;i++)if(g_slots[i].used && g_slots[i].kind==DH_HOOK_METHOD && g_slots[i].method==method){found=1;break;}
    pthread_mutex_unlock(&g_install_lock);return found;
}

uint64_t dh_thunk_original_imp_for_method(Method m) {
    if (!m) return 0;
    uint64_t orig = 0;
    pthread_mutex_lock(&g_install_lock);
    int total = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
    if (total > DH_THUNK_COUNT) total = DH_THUNK_COUNT;
    for (int i = total - 1; i >= 0; i--) {
        if (g_slots[i].used && g_slots[i].kind == DH_HOOK_METHOD &&
            g_slots[i].method == (void *)m && !atomic_load_explicit(&g_slots[i].retired, memory_order_relaxed) &&
            g_dh_thunk_orig[i]) {
            orig = (uint64_t)(uintptr_t)ptrauth_strip(g_dh_thunk_orig[i], ptrauth_key_function_pointer);
            break;
        }
    }
    if (!orig) {
        for (unsigned i = 0; i < g_method_adapter_count; i++) {
            if (g_method_adapters[i].method == m && g_method_adapters[i].original && *g_method_adapters[i].original) {
                orig = (uint64_t)(uintptr_t)ptrauth_strip(*g_method_adapters[i].original, ptrauth_key_function_pointer);
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_install_lock);
    return orig;
}

void dh_thunk_options_default(dh_hook_options *o) {
    memset(o, 0, sizeof(*o));
    o->ptr_arg = -1;
    o->len_arg = -1;
    o->describe_max_bytes = 1024;
    o->describe_depth = 1;
    o->max_hits = DH_THUNK_DEFAULT_MAX_HITS;
    o->sample_every = 1;
}

static int dh_thunk_validate_capture_multi_detail(const char *spec, int max_reg,
                                                  const char *field, char *reason, size_t reason_len);

int dh_thunk_validate_options(const dh_hook_options *o, char *err, size_t errsz) {
    const char *failure = NULL;
    char multiErr[256] = {0};
    if (!o) failure = "hook options required";
    else if (o->ptr_arg < -1 || o->ptr_arg > 8 || o->len_arg < -1 || o->len_arg > 8 ||
             (o->ptr_arg >= 0 && (o->max_bytes < 1 || o->max_bytes > DH_THUNK_CAPTURE_MAX)))
        failure = "capture_memory register/length/budget invalid";
    else if (o->describe_max_bytes < 0 || o->describe_max_bytes > DH_THUNK_DESCRIBE_MAX)
        failure = "describe_max_bytes must be within 1..65536";
    else if (o->describe_depth < 0 || o->describe_depth > 3)
        failure = "describe_depth must be within 0..3";
    else if (o->max_hits > DH_THUNK_MAX_HITS_CAP)
        failure = "max_hits must be within 0..1000000";
    else if (o->sample_every > 100000)
        failure = "sample_every must be within 1..100000";
    else if (o->capture_after && o->ptr_arg < 0) failure = "capture_after requires capture_memory";
    else if (dh_thunk_validate_capture_multi_detail(o->capture_multi, 28, "capture_multi", multiErr, sizeof(multiErr))) failure = multiErr;
    else if (dh_thunk_validate_capture_multi_detail(o->capture_ret_multi, 1, "capture_ret_multi", multiErr, sizeof(multiErr))) failure = multiErr;
    else if (o->argument_count > 32) failure = "ABI supports at most 32 fixed arguments";
    else if (o->abi_declared) {
        for (unsigned int i = 0; i < o->argument_count; i++) {
            char type[2] = {o->argument_types[i], 0};
            if (!dh_method_arg_type(type)) { failure = "ABI argument must be a fixed GPR scalar/pointer"; break; }
        }
        char ret[2] = {o->return_type, 0};
        if (!failure && o->return_type != 'v' && !dh_method_arg_type(ret)) failure = "ABI return must be void or a GPR scalar/pointer";
        if (!failure && o->return_type == 'v' && o->capture_ret_multi[0]) failure = "void ABI has no return registers to capture";
    }
    if (!failure && (o->has_override_return || o->override_arg_mask) && !o->allow_mutation)
        failure = "override_return and override_args require explicit allow_mutation:true";
    if (!failure && o->has_override_return && o->abi_declared && o->return_type == 'v')
        failure = "override_return cannot be used on void return ABI";
    if (failure) { if (err && errsz) snprintf(err, errsz, "%s", failure); return -1; }
    return 0;
}

static BOOL dh_parse_u64_scalar(id raw, uint64_t *out) {
    if (!raw || !out) return NO;
    if ([raw isKindOfClass:NSNumber.class]) {
        *out = [raw unsignedLongLongValue];
        return YES;
    }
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

BOOL dh_thunk_parse_extended_options(NSDictionary *args, dh_hook_options *o, NSString **error) {
    if (!args || !o) return YES;
    for (NSString *key in @[@"capture_full_regs", @"capture_simd", @"allow_mutation"]) {
        id v = args[key];
        if (v && (![v isKindOfClass:NSNumber.class] || ([v doubleValue] != 0 && [v doubleValue] != 1))) {
            if (error) *error = [key stringByAppendingString:@" must be a boolean"];
            return NO;
        }
    }
    o->capture_full_regs = [args[@"capture_full_regs"] boolValue] ? 1 : 0;
    o->capture_simd = [args[@"capture_simd"] boolValue] ? 1 : 0;
    o->allow_mutation = [args[@"allow_mutation"] boolValue] ? 1 : 0;
    if (args[@"override_return"] != nil) {
        if (!o->allow_mutation) {
            if (error) *error = @"override_return requires explicit allow_mutation:true";
            return NO;
        }
        uint64_t val = 0;
        if (!dh_parse_u64_scalar(args[@"override_return"], &val)) {
            if (error) *error = @"override_return must be an integer, boolean, or hex/decimal string";
            return NO;
        }
        o->has_override_return = 1;
        o->override_return_val = val;
    }
    if (args[@"override_args"] != nil) {
        if (!o->allow_mutation) {
            if (error) *error = @"override_args requires explicit allow_mutation:true";
            return NO;
        }
        if (![args[@"override_args"] isKindOfClass:NSDictionary.class]) {
            if (error) *error = @"override_args must be an object mapping x0..x7 to integer/hex values";
            return NO;
        }
        NSDictionary *oa = args[@"override_args"];
        for (id k in oa) {
            if (![k isKindOfClass:NSString.class]) {
                if (error) *error = @"override_args keys must be x0..x7";
                return NO;
            }
            NSString *ks = [(NSString *)k lowercaseString];
            if ([ks hasPrefix:@"x"]) ks = [ks substringFromIndex:1];
            char *end = NULL;
            long idx = strtol(ks.UTF8String, &end, 10);
            if (!end || *end != '\0' || idx < 0 || idx > 7) {
                if (error) *error = @"override_args keys must be x0..x7";
                return NO;
            }
            uint64_t val = 0;
            if (!dh_parse_u64_scalar(oa[k], &val)) {
                if (error) *error = [NSString stringWithFormat:@"override_args[%@] must be an integer or hex string", k];
                return NO;
            }
            o->override_arg_mask |= (uint8_t)(1u << idx);
            o->override_args[idx] = val;
        }
    }
    return YES;
}

int dh_thunk_install_configured(dh_hook_kind kind, const char *owner, const char *name,
    uint64_t address, int classMethod, const char *label, const dh_hook_options *options,
    char *err, size_t errsz) {
    if (err && errsz) err[0] = 0;
    if (dh_thunk_validate_options(options, err, errsz)) return -6;
    if (kind != DH_HOOK_METHOD && dh_unsafe_runtime_symbol(name)) {
        if (err && errsz) snprintf(err, errsz, "%s",DHFlowOwnsImport(name)?"scheduler import is owned by bounded async capture; restart before changing ownership":"allocator/runtime hooks are unsafe because the event handler allocates");
        return -6;
    }
    if (kind == DH_HOOK_IMPORT && !options->allow_hot_libc && dh_hot_libc_symbol(name)) {
        if (err && errsz) snprintf(err, errsz,
            "refusing hot core libc import '%s': fishhook rebinding high-frequency memory/string/lock imports can starve or hang the agent. "
            "Hook the calling function or pass allow_hot_libc:true if strictly necessary.", name ?: "");
        return -6;
    }
    int post = options->capture_return || options->capture_after || options->capture_ret_multi[0] || options->has_override_return;
    if (kind == DH_HOOK_METHOD && post && !options->fixed_abi) {
        if (err && errsz) snprintf(err, errsz, "method post ABI requires post_abi=fixed-nonvariadic; runtime metadata does not identify variadic methods");
        return -6;
    }
    if (kind != DH_HOOK_METHOD && post && !options->abi_declared) {
        if (err && errsz) snprintf(err, errsz, "C post capture requires an explicit fixed-GPR abi declaration; unknown/variadic ABI is entry-only");
        return -6;
    }
    if (kind == DH_HOOK_METHOD && post) {
        if (dh_thunk_method_post_supported(owner, name, classMethod) != 1) {
            if (err && errsz) snprintf(err, errsz, "method post ABI unsupported (floating/aggregate/unknown or argument budget); use entry-only");
            return -6;
        }
        Class cls = objc_getClass(owner);
        Method m = classMethod ? class_getClassMethod(cls, sel_registerName(name)) : class_getInstanceMethod(cls, sel_registerName(name));
        char *ret = m ? method_copyReturnType(m) : NULL;
        int voidWindow = ret && ret[0] == 'v' && options->capture_ret_multi[0];
        int voidOverride = ret && ret[0] == 'v' && options->has_override_return;
        free(ret);
        if (voidWindow) { if (err && errsz) snprintf(err, errsz, "void method ABI has no return registers to capture"); return -6; }
        if (voidOverride) { if (err && errsz) snprintf(err, errsz, "override_return cannot be used on void ObjC method"); return -6; }
    }
    g_pending_options = options;
    g_pending_method_label = (kind == DH_HOOK_METHOD) ? label : NULL;
    int slot = kind == DH_HOOK_METHOD ? dh_thunk_install_method_labeled(owner, name, classMethod, label)
        : kind == DH_HOOK_INLINE ? dh_thunk_install_inline(owner, name, address, label, err, errsz)
        : dh_thunk_install_import(name, label);
    g_pending_method_label = NULL;
    g_pending_options = NULL;
    if (slot == -5 && kind == DH_HOOK_METHOD && err && errsz && !err[0]) {
        Class cls = objc_getClass(owner);
        Method m = classMethod ? class_getClassMethod(cls, sel_registerName(name)) : class_getInstanceMethod(cls, sel_registerName(name));
        int total = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
        if (total > DH_THUNK_COUNT) total = DH_THUNK_COUNT;
        for (int i = 0; i < total; i++) {
            if (g_slots[i].used && g_slots[i].kind == DH_HOOK_METHOD && g_slots[i].method == (void *)m &&
                !atomic_load_explicit(&g_slots[i].retired, memory_order_relaxed)) {
                snprintf(err, errsz, "method is already hooked at slot %d; use update_slot=%d or unhook {slot:%d, hard:true}", i, i, i);
                break;
            }
        }
    }
    return slot;
}

static void dh_prepare_slot_options(int slot) {
    dh_slot_t *s = &g_slots[slot];
    dh_hook_options defaults;
    dh_thunk_options_default(&defaults);
    const dh_hook_options *o = g_pending_options ?: &defaults;
    g_slot_options[slot] = *o;
    if (g_slot_options[slot].sample_every == 0) g_slot_options[slot].sample_every = 1;
    s->risky_target = o->risky_target;
    atomic_store_explicit(&s->auto_paused, 0, memory_order_relaxed);
    atomic_store_explicit(&s->hits_baseline, atomic_load_explicit(&s->hits, memory_order_relaxed), memory_order_relaxed);
    atomic_store_explicit(&s->filtered_hits, 0, memory_order_relaxed);
    if (s->kind != DH_HOOK_METHOD) {
        s->method_arg_count = o->abi_declared ? o->argument_count : 0;
        s->method_simple_gpr = o->abi_declared;
        s->return_type[0] = o->abi_declared ? o->return_type : '?';
        for (unsigned i = 0; i < s->method_arg_count; i++) s->argument_types[i][0] = o->argument_types[i];
    }
    unsigned registers = s->kind == DH_HOOK_METHOD ? 6 : 8;
    s->method_stack_bytes = 0;
    memset(s->method_stack_args, 0, sizeof(s->method_stack_args));
    if (s->method_simple_gpr) {
        for (unsigned i = registers; i < s->method_arg_count && i < 32; i++) {
            unsigned size = dh_method_arg_size(s->argument_types[i]);
            unsigned offset = dh_method_stack_offset(s->method_stack_bytes, size);
            s->method_stack_args[i - registers].offset = offset;
            s->method_stack_args[i - registers].size = size;
            s->method_stack_args[i - registers].object = dh_method_arg_type(s->argument_types[i]) == 2;
            s->method_stack_bytes = offset + size;
        }
    }
    atomic_store(&s->describe_args, o->describe_args);
    atomic_store(&s->describe_max_bytes, o->describe_max_bytes ?: 1024);
    atomic_store(&s->disable_callstack, o->disable_callstack ? 1 : 0);
    atomic_store(&s->max_hits, o->max_hits);
    atomic_store(&s->sample_every, o->sample_every ?: 1);
    atomic_store(&s->capture_ptr_arg, o->ptr_arg);
    atomic_store(&s->capture_len_arg, o->len_arg);
    atomic_store(&s->capture_max_bytes, o->max_bytes);
    atomic_store(&s->capture_return, o->capture_return);
    atomic_store(&s->capture_after, o->capture_after);
    strlcpy(s->capture_multi, o->capture_multi, sizeof(s->capture_multi));
    strlcpy(s->capture_ret_multi, o->capture_ret_multi, sizeof(s->capture_ret_multi));
    atomic_store(&s->capture_multi_ready, o->capture_multi[0] ? 2 : 0);
    atomic_store(&s->capture_ret_multi_ready, o->capture_ret_multi[0] ? 2 : 0);
    atomic_store_explicit(&s->exclude_main_thread, o->exclude_main_thread ? 1 : 0, memory_order_relaxed);
    strlcpy(s->thread_name, o->thread_name, sizeof(s->thread_name));
    strlcpy(s->exclude_thread_name, o->exclude_thread_name, sizeof(s->exclude_thread_name));
    atomic_store_explicit(&s->thread_filter_seq, 0, memory_order_release);
    g_dh_thunk_post[slot] = o->capture_return || o->capture_after || o->capture_ret_multi[0] || o->has_override_return;
    g_dh_thunk_stack_bytes[slot] = s->method_stack_bytes;
    g_slot_targets[slot] = DHTargetIdentity(s->target ?: g_dh_thunk_orig[slot]);
}

NSDictionary *dh_thunk_metadata(int slot) {
    if (slot < 0 || slot >= DH_THUNK_TOTAL_COUNT || !g_slots[slot].used) return @{};
    dh_slot_t *s = &g_slots[slot];
    BOOL known = s->kind == DH_HOOK_METHOD || g_slot_options[slot].abi_declared;
    BOOL post = known && s->method_simple_gpr && s->method_arg_count <= 32 &&
        (s->return_type[0] == 'v' || dh_method_arg_type(s->return_type));
    unsigned boundary=dh_control_boundary_kind((unsigned)slot);uint32_t physical=0;if(s->patched_len>=4)memcpy(&physical,s->patched,4);
    return @{@"hookId": [NSString stringWithFormat:@"%@:hook:%d", DHProcessGeneration(), slot],
        @"processGeneration": DHProcessGeneration(), @"targetIdentity": g_slot_targets[slot] ?: @{},
        @"original_imp": g_dh_thunk_orig[slot] ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)ptrauth_strip(g_dh_thunk_orig[slot], ptrauth_key_function_pointer)] : [NSNull null],
        @"target_address": s->target ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)s->target] : (g_dh_thunk_orig[slot] ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)ptrauth_strip(g_dh_thunk_orig[slot], ptrauth_key_function_pointer)] : [NSNull null]),
        @"configurationImmutable": @YES, @"callStackMode": atomic_load(&s->disable_callstack) ? @"skipped-by-option" : @"libunwind-context-CFI; deferred-symbolication",
        @"capture_callstack": @(!atomic_load(&s->disable_callstack)),
        @"inFlight": [NSString stringWithFormat:@"%llu", atomic_load(&g_slot_inflight[slot])],
        @"nativeControlBoundary":@(boundary),@"captureMode":boundary==DH_CONTROL_ROOT?@"armed-native-control-only":boundary?@"internal-native-continuation":@"continuous-record-only",
        @"controlCheckpointBackend":(boundary==DH_CONTROL_ROOT || boundary==DH_CONTROL_CHECKPOINT)?(physical==(0xd4200000u|(0x4944u<<5))?@"owned-mach-breakpoint":@"owned-near-island"):@"not-applicable",
        @"importBindingPolicy": s->kind == DH_HOOK_IMPORT ? @"resolved-symbol; present-and-future-images; interposers-not-preserved; write-coverage-not-guaranteed" : @"not-applicable",
        @"abi": @{@"source": s->kind == DH_HOOK_METHOD ? @"objc-runtime" : known ? @"client-declaration" : @"unknown",
            @"argumentCount": known ? @(s->method_arg_count) : (id)[NSNull null],
            @"argumentMapping": s->method_simple_gpr ? @"fixed-gpr" : @"opaque-registers",
            @"returnType": @(s->return_type), @"stackBytes": @(s->method_stack_bytes),
            @"postSupported": @(post), @"stackForwarding": @(post),
            @"fixedSignatureAsserted": @(s->kind == DH_HOOK_METHOD ? g_slot_options[slot].fixed_abi : known),
            @"variadicDetection": @NO,
            @"floatAggregatePost": @NO, @"variadicPost": @NO, @"exceptionUnwind": @(boundary==DH_CONTROL_ROOT),
            @"hardInlineUnhook": @NO}};
}

#if defined(__arm64__) || defined(__aarch64__)

// ---- thunk 表 + 蹦床 (arm64) ----
// 每个槽位固定 32B，先保存原 x16/x17，再用 x17 传 slot 并进入公共桥。
// Inline context veneer 已完成同一次压栈，从槽位 +4 进入；方法/导入从 +0 进入。
__asm__(
".section __TEXT,__text\n"
".p2align 5\n"
".globl _dh_thunk_table\n"
"_dh_thunk_table:\n"
".cfi_startproc\n"
".set _dht_idx, 0\n"
".rept 768\n"
".cfi_def_cfa sp, 0\n"
"  stp x16, x17, [sp, #-16]!\n"
".cfi_def_cfa_offset 16\n"
"  movz x17, #_dht_idx\n"
"  b _dh_thunk_trampoline\n"
"  .space 20\n"
"  .set _dht_idx, _dht_idx + 1\n"
".endr\n"
".cfi_endproc\n"
".globl _dh_thunk_trampoline\n"
"_dh_thunk_trampoline:\n"
".cfi_startproc\n"
".cfi_def_cfa sp, 16\n"
"  sub  sp, sp, #0x460\n"
".cfi_def_cfa_offset 0x470\n"
"  stp  x0, x1, [sp, #0x00]\n"
"  stp  x2, x3, [sp, #0x10]\n"
"  stp  x4, x5, [sp, #0x20]\n"
"  stp  x6, x7, [sp, #0x30]\n"
"  stp  x8, x17, [sp, #0x40]\n"
"  stp  q0, q1, [sp, #0x50]\n"
"  stp  q2, q3, [sp, #0x70]\n"
"  stp  q4, q5, [sp, #0x90]\n"
"  stp  q6, q7, [sp, #0xB0]\n"
"  str  x30, [sp, #0xD0]\n"

"  str x9, [sp, #0x178]\n"
"  str x10, [sp, #0x180]\n"
"  add x9, sp, #0x130\n"
"  stp x0, x1, [x9, #0]\n"
"  stp x2, x3, [x9, #16]\n"
"  stp x4, x5, [x9, #32]\n"
"  stp x6, x7, [x9, #48]\n"
"  str x8, [x9, #64]\n"
"  str x11, [x9, #88]\n"
"  stp x12, x13, [x9, #96]\n"
"  stp x14, x15, [x9, #112]\n"
"  stp x16, x17, [x9, #128]\n"
"  stp x18, x19, [x9, #144]\n"
"  stp x20, x21, [x9, #160]\n"
"  stp x22, x23, [x9, #176]\n"
"  stp x24, x25, [x9, #192]\n"
"  stp x26, x27, [x9, #208]\n"
"  stp x28, x29, [x9, #224]\n"
"  str x30, [x9, #240]\n"
"  ldr x10, [sp, #0x460]\n"
"  ldr x11, [sp, #0x468]\n"
"  stp x10, x11, [x9, #128]\n"
"  add x10, sp, #0x470\n"
"  str x10, [x9, #248]\n"
"  ldr x10, [sp, #0xD0]\n"
"  add x11, sp, #0x470\n"
#if defined(__arm64e__)
"  pacib x10, x11\n"
#endif
"  str x10, [x9, #256]\n"
".cfi_offset 30, -0x240\n"
"  mrs x10, nzcv\n"
"  str x10, [x9, #264]\n"
"  mrs x10, fpcr\n"
"  str x10, [x9, #272]\n"
"  mrs x10, fpsr\n"
"  str x10, [x9, #280]\n"
"  stp q0, q1, [x9, #288]\n"
"  stp q2, q3, [x9, #320]\n"
"  stp q4, q5, [x9, #352]\n"
"  stp q6, q7, [x9, #384]\n"
"  stp q8, q9, [x9, #416]\n"
"  stp q10, q11, [x9, #448]\n"
"  stp q12, q13, [x9, #480]\n"
"  stp q14, q15, [x9, #512]\n"
"  stp q16, q17, [x9, #544]\n"
"  stp q18, q19, [x9, #576]\n"
"  stp q20, q21, [x9, #608]\n"
"  stp q22, q23, [x9, #640]\n"
"  stp q24, q25, [x9, #672]\n"
"  stp q26, q27, [x9, #704]\n"
"  stp q28, q29, [x9, #736]\n"
"  stp q30, q31, [x9, #768]\n"
#if defined(__aarch64__) || defined(__arm64__)
"  mrs x10, TPIDR_EL0\n"
"  str x10, [x9, #800]\n"
"  mrs x10, TPIDRRO_EL0\n"
"  str x10, [x9, #808]\n"
#endif
"  adrp x16, _g_dh_thunk_orig@PAGE\n"
"  add  x16, x16, _g_dh_thunk_orig@PAGEOFF\n"
"  add  x16, x16, x17, lsl #3\n"
"  ldar x16, [x16]\n"
#if defined(__arm64e__)
"  xpaci x16\n"
#endif
"  str  x16, [sp, #0xD8]\n"
"  ldr x0, [sp, #0x48]\n"
"  add x1, sp, #0x130\n"
"  bl _dh_control_boundary_claim\n"
"  cbz x0, Ldh_boundary_regular\n"
"  tbnz x0, #0, Ldh_boundary_forward\n"
".cfi_remember_state\n"
"  ldr x1, [x0]\n"
"  mov sp, x1\n"
".cfi_undefined 30\n"
"  b _dh_live_bridge\n"
".cfi_restore_state\n"
"Ldh_boundary_forward:\n"
"  and x0, x0, #0xfffffffffffffffe\n"
"  b Ldh_live_native_restore\n"
"Ldh_boundary_regular:\n"
"  ldr x0, [sp, #0x48]\n"
"  add x1, sp, #0\n"
"  add  x2, sp, #0x470\n"
"  ldr x3, [sp, #0xD0]\n"
"  add x4, sp, #0x130\n"
"  bl   _dh_thunk_handler\n"
"  str  x0, [sp, #0x128]\n"
"  ldr x0, [sp, #0x48]\n"
"  ldr x1, [sp, #0xD8]\n"
"  add x2, sp, #0x130\n"
"  ldr x3, [sp, #0x128]\n"
"  bl _dh_live_claim\n"
"  cbz x0, Ldh_thunk_normal_restore\n"
".cfi_remember_state\n"
"  ldr x1, [x0]\n"
"  mov sp, x1\n"
".cfi_undefined 30\n"
"  b _dh_live_bridge\n"
".cfi_restore_state\n"
"Ldh_thunk_normal_restore:\n"
"  ldp  x0, x1, [sp, #0x00]\n"
"  ldp  x2, x3, [sp, #0x10]\n"
"  ldp  x4, x5, [sp, #0x20]\n"
"  ldp  x6, x7, [sp, #0x30]\n"
"  ldp  x8, x17, [sp, #0x40]\n"
"  ldp  q0, q1, [sp, #0x50]\n"
"  ldp  q2, q3, [sp, #0x70]\n"
"  ldp  q4, q5, [sp, #0x90]\n"
"  ldp  q6, q7, [sp, #0xB0]\n"
"  ldr  x30, [sp, #0xD0]\n"
"  ldr  x16, [sp, #0xD8]\n"
"  adrp x15, _g_dh_thunk_post@PAGE\n"
"  add  x15, x15, _g_dh_thunk_post@PAGEOFF\n"
"  ldrb w15, [x15, x17]\n"
"  cbnz w15, 1f\n"
".cfi_remember_state\n"
"  add  sp, sp, #0x470\n"
".cfi_def_cfa_offset 0\n"
"  br   x16\n"
"// post \u8def\u5f84: \u9700\u8981\u8fd4\u56de\u503c\u7684\u69fd\u4f4d\u3002\u5148\u8c03\u539f\u51fd\u6570, \u4fdd\u5b58 x0/x1/q0/q1, \u8ba9 C \u8bb0\u5f55\u4e00\u6b21, \u518d\u539f\u6837\u8fd4\u56de\u3002\n"
"// \u4ee3\u4ef7\u662f\u8fd9\u5c42\u6808\u5e27\u8981\u4e00\u76f4\u7559\u5230\u539f\u51fd\u6570\u8fd4\u56de (\u800c\u4e0d\u662f\u5c3e\u8c03\u7528), \u56e0\u6b64\u53ea\u5bf9\u4ed8\u8d39\u69fd\u4f4d\u542f\u7528\u3002\n"
".cfi_restore_state\n"
"1:\n"
"  stp  x16, x30, [sp, #0xD0]\n"

"  add  x9, sp, #0xE0\n"
"  add  x10, sp, #0x00\n"
"  ldp  x11, x12, [x10]\n"
"  stp  x11, x12, [x9]\n"
"  ldp  x11, x12, [x10, #0x10]\n"
"  stp  x11, x12, [x9, #0x10]\n"
"  ldp  x11, x12, [x10, #0x20]\n"
"  stp  x11, x12, [x9, #0x20]\n"
"  ldp  x11, x12, [x10, #0x30]\n"
"  stp  x11, x12, [x9, #0x30]\n"
"  ldr  x11, [x10, #0x40]\n"
"  str  x11, [x9, #0x40]\n"
"  sub  sp, sp, #0x100\n"
".cfi_def_cfa_offset 0x570\n"
"  adrp x9, _g_dh_thunk_stack_bytes@PAGE\n"
"  add  x9, x9, _g_dh_thunk_stack_bytes@PAGEOFF\n"
"  ldrh w9, [x9, x17, lsl #1]\n"
"  add  x10, sp, #0x570\n"
"  mov  x11, sp\n"
"  cbz  x9, 3f\n"
"2:\n"
"  ldrb w12, [x10], #1\n"
"  strb w12, [x11], #1\n"
"  subs x9, x9, #1\n"
"  b.ne 2b\n"
"3:\n"
"  blr  x16\n"
"  add  sp, sp, #0x100\n"
".cfi_def_cfa_offset 0x470\n"
"  str  x0, [sp, #0x00]\n"
"  str  x1, [sp, #0x08]\n"
"  stp  q0, q1, [sp, #0x50]\n"
"  stp  q2, q3, [sp, #0x70]\n"
"  ldp  x8, x17, [sp, #0x40]\n"
"  mov  x0, x17\n"
"  add  x1, sp, #0\n"
"  ldp  x2, x3, [sp, #0xD0]\n"
"  add  x4, sp, #0xE0\n"
"  ldr  x5, [sp, #0x128]\n"
"  bl   _dh_thunk_post_handler\n"
"  ldr  x0, [sp, #0x00]\n"
"  ldr  x1, [sp, #0x08]\n"
"  ldp  q0, q1, [sp, #0x50]\n"
"  ldp  q2, q3, [sp, #0x70]\n"
"  ldr  x30, [sp, #0xD8]\n"
"  add  sp, sp, #0x470\n"
".cfi_def_cfa_offset 0\n"
"  ret\n"
".cfi_endproc\n"
".globl _dh_live_bridge\n"
"_dh_live_bridge:\n"
".cfi_startproc\n"
".cfi_undefined 30\n"
"  mov x19, x0\n"
"  bl _dh_live_run\n"
"  cbz x0, Ldh_live_fallback\n"
"  mov x20, x0\n"
"  mov x0, x19\n"
"  bl _dh_live_native_handoff\n"
"  cmp x0, #0\n"
"  mov x0, x20\n"
"  b.ne Ldh_live_native_restore\n"
"  b 8f\n"
"Ldh_live_fallback:\n"
"  ldr x16, [x19, #8]\n"
"  mov sp, x16\n"
"  ldr x19, [x19, #168]\n"
"  b Ldh_thunk_normal_restore\n"
"8:\n"
"  mov x17, x0\n"
"  ldr x16, [x17, #248]\n"
"  mov sp, x16\n"
".cfi_def_cfa sp, 0\n"
"  ldp q0, q1, [x17, #288]\n"
"  ldp q2, q3, [x17, #320]\n"
"  ldp q4, q5, [x17, #352]\n"
"  ldp q6, q7, [x17, #384]\n"
"  ldp q8, q9, [x17, #416]\n"
"  ldp q10, q11, [x17, #448]\n"
"  ldp q12, q13, [x17, #480]\n"
"  ldp q14, q15, [x17, #512]\n"
"  ldp q16, q17, [x17, #544]\n"
"  ldp q18, q19, [x17, #576]\n"
"  ldp q20, q21, [x17, #608]\n"
"  ldp q22, q23, [x17, #640]\n"
"  ldp q24, q25, [x17, #672]\n"
"  ldp q26, q27, [x17, #704]\n"
"  ldp q28, q29, [x17, #736]\n"
"  ldp q30, q31, [x17, #768]\n"
"  ldr x16, [x17, #272]\n"
"  msr fpcr, x16\n"
"  ldr x16, [x17, #280]\n"
"  msr fpsr, x16\n"
"  ldr x16, [x17, #264]\n"
"  msr nzcv, x16\n"
"  ldr x30, [x17, #256]\n"
"  ldp x0, x1, [x17, #0]\n"
"  ldp x2, x3, [x17, #16]\n"
"  ldp x4, x5, [x17, #32]\n"
"  ldp x6, x7, [x17, #48]\n"
"  ldp x8, x9, [x17, #64]\n"
"  ldp x10, x11, [x17, #80]\n"
"  ldp x12, x13, [x17, #96]\n"
"  ldp x14, x15, [x17, #112]\n"
"  ldp x18, x19, [x17, #144]\n"
"  ldp x20, x21, [x17, #160]\n"
"  ldp x22, x23, [x17, #176]\n"
"  ldp x24, x25, [x17, #192]\n"
"  ldp x26, x27, [x17, #208]\n"
"  ldp x28, x29, [x17, #224]\n"
"  ldp x16, x17, [x17, #128]\n"
"  ret\n"
"Ldh_live_native_restore:\n"
"  mov x17, x0\n"
"  ldr x16, [x17, #248]\n"
"  mov sp, x16\n"
".cfi_def_cfa sp, 0\n"
"  ldp q0, q1, [x17, #288]\n"
"  ldp q2, q3, [x17, #320]\n"
"  ldp q4, q5, [x17, #352]\n"
"  ldp q6, q7, [x17, #384]\n"
"  ldp q8, q9, [x17, #416]\n"
"  ldp q10, q11, [x17, #448]\n"
"  ldp q12, q13, [x17, #480]\n"
"  ldp q14, q15, [x17, #512]\n"
"  ldp q16, q17, [x17, #544]\n"
"  ldp q18, q19, [x17, #576]\n"
"  ldp q20, q21, [x17, #608]\n"
"  ldp q22, q23, [x17, #640]\n"
"  ldp q24, q25, [x17, #672]\n"
"  ldp q26, q27, [x17, #704]\n"
"  ldp q28, q29, [x17, #736]\n"
"  ldp q30, q31, [x17, #768]\n"
"  ldr x16, [x17, #272]\n"
"  msr fpcr, x16\n"
"  ldr x16, [x17, #280]\n"
"  msr fpsr, x16\n"
"  ldr x16, [x17, #264]\n"
"  msr nzcv, x16\n"
"  ldr x30, [x17, #240]\n"
"  ldp x0, x1, [x17, #0]\n"
"  ldp x2, x3, [x17, #16]\n"
"  ldp x4, x5, [x17, #32]\n"
"  ldp x6, x7, [x17, #48]\n"
"  ldp x8, x9, [x17, #64]\n"
"  ldp x10, x11, [x17, #80]\n"
"  ldp x12, x13, [x17, #96]\n"
"  ldp x14, x15, [x17, #112]\n"
"  ldp x18, x19, [x17, #144]\n"
"  ldp x20, x21, [x17, #160]\n"
"  ldp x22, x23, [x17, #176]\n"
"  ldp x24, x25, [x17, #192]\n"
"  ldp x26, x27, [x17, #208]\n"
"  ldp x28, x29, [x17, #224]\n"
"  ldr x16, [x17, #256]\n"
"  ldr x17, [x17, #136]\n"
"  br x16\n"
".cfi_endproc\n"
);

extern void dh_thunk_table(void);   // asm label; 取地址即表基址
static inline void *dh_slot_addr(int i) { return (uint8_t *)dh_thunk_table + (size_t)i * 32; }
static inline IMP dh_slot_imp(int i) {
    void *addr = dh_slot_addr(i);
    if (!addr) return NULL;
    return (IMP)ptrauth_sign_unauthenticated(
        ptrauth_strip(addr, ptrauth_key_function_pointer),
        ptrauth_key_function_pointer, 0);
}

#define DH_THUNK_ARM64 1
#else
static inline void *dh_slot_addr(int i) { (void)i; return NULL; }
static inline IMP dh_slot_imp(int i) { (void)i; return NULL; }
#define DH_THUNK_ARM64 0
#endif
uint64_t dh_thunk_native_context_entry(unsigned slot){return slot<DH_THUNK_TOTAL_COUNT && dh_slot_addr((int)slot)?(uint64_t)dh_slot_addr((int)slot)+4:0;}

// 线程内重入保护: 处理器会调 Foundation(可能再触发被 hook 的底层函数), 用 TLS 标志防无限递归。
static __thread int g_in_thunk = 0;
static __thread DHCallContext g_control_entry_call;
DHCallContext dh_thunk_control_entry_context(uint64_t token) {
    return g_control_entry_call.id==token?g_control_entry_call:(DHCallContext){.id=token};
}
int dh_thunk_in_handler(void) {return g_in_thunk;}
int dh_thunk_post_frame(uint64_t pc,uint64_t sp,uint64_t callerSP) {
#if DH_THUNK_ARM64
    extern void dh_thunk_trampoline(void),dh_live_bridge(void);
    uint64_t start=(uint64_t)ptrauth_strip((void *)dh_thunk_trampoline,ptrauth_key_function_pointer);
    uint64_t end=(uint64_t)ptrauth_strip((void *)dh_live_bridge,ptrauth_key_function_pointer);
    return pc>=start && pc<end && (sp+0x570==callerSP || sp+0x470==callerSP);
#else
    return 0;
#endif
}

// ---- 参数反引用（可选; method hook 走对象反引用, import hook 走可打印 C 字符串判定）----
// 目的: 直接看到参数「内容」(明文/密钥/密文/字典), 而不是只有一个指针值。
// 安全策略(逐层收敛, 任何一层不满足就放弃):
//   1) 指针必须对齐且 > 4GB;
//   2) 用 vm_read_overwrite 读 isa —— 不可读地址直接失败, 绝不解引用野指针;
//   3) isa 通过 O(1) metaclass->isa 校验（不调用 objc_copyClassList，避免 Swift 元数据崩溃）;
//   4) 才当作对象访问, 且全程 @try; 文本/字节数都有上限, 不产生大对象。

// 参数内存快照: 命中时把 [ptr, ptr+len) 拷贝到事件 input。
// 为什么必须在 handler 里拷贝: 调用返回后原缓冲区可能立刻被释放/复用(实测 CryptoSwift
// 的 key 缓冲区经 mlock 锁定又立即 munlock, 事后回读只剩零), 只有命中瞬间的内容可信。
// 安全边界: 只读用户态地址, 显式长度上限, vm_read_overwrite 失败/部分成功都安全降级,
// 不新增任何可执行内存或 inline hook。
// 同 dh_capture_arg_memory，但指针/长度直接给定。post 路径要用「已返回的原函数返回的缓冲」，
// 那些值只在寄存器快照里，没有槽位字段可读。
static NSData *dh_capture_at(uint64_t addr, size_t want) {
    if (addr < 0x100000000ULL || want == 0) return nil;
    if (want > DH_THUNK_CAPTURE_MAX) want = DH_THUNK_CAPTURE_MAX;
    NSMutableData *data = [NSMutableData dataWithLength:want];
    if (!data) return nil;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                                         (vm_size_t)want,
                                         (mach_vm_address_t)data.mutableBytes, &got);
    if (kr != KERN_SUCCESS || got == 0) return nil;
    if (got < want) data.length = got;
    return data;
}

static uint64_t dh_strip_isa_pointer(uint64_t isa) {
    uint64_t stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asda);
    if (stripped != isa && stripped >= 0x100000000ULL && (stripped & 7ULL) == 0) return stripped;
    stripped = (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isa, ptrauth_key_asia);
    if (stripped != isa && stripped >= 0x100000000ULL && (stripped & 7ULL) == 0) return stripped;
    // Standard ARM64 Darwin non-pointer ISA mask (bits 3..35 / 3..47)
    uint64_t m36 = (isa & 0x0000000FFFFFFFFFULL) & ~7ULL;
    if (m36 >= 0x100000000ULL) return m36;
    uint64_t m48 = (isa & 0x0000FFFFFFFFFFFFULL) & ~7ULL;
    if (m48 >= 0x100000000ULL) return m48;
    return (isa & ~7ULL);
}

static BOOL dh_vm_read_u64(uint64_t addr, uint64_t *out) {
    if (addr < 0x100000000ULL || (addr & 7ULL) != 0) return NO;
    vm_size_t got = 0;
    return vm_read_overwrite(mach_task_self(), (vm_address_t)addr, sizeof(uint64_t),
                             (mach_vm_address_t)out, &got) == KERN_SUCCESS && got == sizeof(uint64_t);
}

static BOOL dh_is_runtime_class(Class c) {
    // O(1) safe class validation without objc_copyClassList():
    // calling objc_copyClassList() forces realizeAllClasses() which crashes Swift apps
    // inside swift_getSingletonMetadata / MetadataCacheEntryBase::doInitialization.
    // Every live Objective-C / Swift class satisfies: cls->isa = metaclass, and
    // metaclass->isa == NSObject's metaclass (or self-loop root metaclass for non-NSObject roots).
    if (!c) return NO;
    uint64_t cand = (uint64_t)(uintptr_t)ptrauth_strip((__bridge void *)c, ptrauth_key_asda);
    if (cand < 0x100000000ULL || (cand & 7ULL) != 0) return NO;
    static uint64_t gRootMeta = 0;
    static uint64_t gNSObjectAddr = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Class rootCls = [NSObject class];
        Class rootMeta = object_getClass((id)rootCls);
        gNSObjectAddr = (uint64_t)(uintptr_t)ptrauth_strip((__bridge void *)rootCls, ptrauth_key_asda);
        gRootMeta = (uint64_t)(uintptr_t)ptrauth_strip((__bridge void *)rootMeta, ptrauth_key_asda);
    });
    if (!gRootMeta) return NO;
    if (cand == gNSObjectAddr || cand == gRootMeta) return YES;

    uint64_t rawMeta = 0;
    if (!dh_vm_read_u64(cand, &rawMeta) || !rawMeta) return NO;
    uint64_t meta = dh_strip_isa_pointer(rawMeta);
    if (meta < 0x100000000ULL || (meta & 7ULL) != 0) return NO;

    uint64_t rawRootMeta = 0;
    if (!dh_vm_read_u64(meta, &rawRootMeta) || !rawRootMeta) return NO;
    uint64_t rootMeta = dh_strip_isa_pointer(rawRootMeta);
    if (rootMeta == gRootMeta) return YES;

    // Non-NSObject root class (e.g. Swift._SwiftObject): metaclass->isa points to itself,
    // superclass chain terminates cleanly without cycling, and class lives in a loaded image.
    if (rootMeta == meta && meta != cand) {
        Dl_info info = {0};
        if (!dladdr((void *)(uintptr_t)cand, &info) || !info.dli_fbase) return NO;
        uint64_t cur = cand;
        for (int depth = 0; depth < 64; depth++) {
            uint64_t sup = 0;
            if (!dh_vm_read_u64(cur + 8, &sup)) return NO;
            if (sup == 0) return YES;
            uint64_t next = dh_strip_isa_pointer(sup);
            if (next == gNSObjectAddr) return YES;
            if (next == cur || next < 0x100000000ULL) return NO;
            cur = next;
        }
    }
    return NO;
}

static _Atomic unsigned g_dh_spill_count = 0;

static NSString *dh_spill_capture_data(int slot, uint64_t hit, NSString *phase, NSData *data, BOOL *exportTruncated) {
    if (exportTruncated) *exportTruncated = NO;
    if (!data.length) return nil;
    unsigned idx = atomic_fetch_add_explicit(&g_dh_spill_count, 1, memory_order_relaxed);
    if (idx >= 64) return nil;
    NSUInteger maxSpill = 4 * 1024 * 1024;
    NSData *slice = data;
    if (data.length > maxSpill) {
        slice = [data subdataWithRange:NSMakeRange(0, maxSpill)];
        if (exportTruncated) *exportTruncated = YES;
    }
    NSString *gen = DHProcessGeneration() ?: @"proc";
    NSString *relDir = [NSString stringWithFormat:@"tmp/idh-captures/%@", gen];
    NSString *absDir = [NSHomeDirectory() stringByAppendingPathComponent:relDir];
    NSFileManager *fm = [NSFileManager defaultManager];
    if (![fm createDirectoryAtPath:absDir withIntermediateDirectories:YES attributes:nil error:NULL]) return nil;
    NSString *fileName = [NSString stringWithFormat:@"slot%d_hit%llu_%@_%u.bin", slot, hit, phase ?: @"cap", idx];
    NSString *relPath = [relDir stringByAppendingPathComponent:fileName];
    NSString *absPath = [absDir stringByAppendingPathComponent:fileName];
    if (![slice writeToFile:absPath options:NSDataWritingAtomic error:NULL]) return nil;
    return relPath;
}

static NSString *dh_describe_object_depth(id obj, uint64_t addr, NSDictionary **snapshot, int max_bytes, int depth,
                                          int slot, uint64_t hit, NSString *phase, BOOL spill) {
    if (snapshot) *snapshot = nil;
    if (!obj) {
        if (snapshot) *snapshot = @{@"kind": @"nil"};
        return @"nil";
    }
    NSUInteger cap = (NSUInteger)(max_bytes > 0 ? MIN(max_bytes, DH_THUNK_DESCRIBE_MAX) : 1024);
    @try {
        if ([obj isKindOfClass:[NSData class]]) {
            NSData *data = (NSData *)obj;
            NSUInteger take = MIN(data.length, cap);
            const void *rawBytes = data.length > 0 ? data.bytes : NULL;
            NSString *bytesAddr = rawBytes
                ? [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)rawBytes]
                : @"0x0";
            NSString *spillPath = nil;
            BOOL exportTrunc = NO;
            if (spill && data.length > 0 && (data.length > take || data.length >= 256)) {
                spillPath = dh_spill_capture_data(slot, hit, phase, data, &exportTrunc);
            }
            NSMutableDictionary *snap = [@{
                @"kind": @"NSData",
                @"length": [NSString stringWithFormat:@"%lu", (unsigned long)data.length],
                @"byteLength": @(data.length),
                @"bytes_address": bytesAddr,
                @"capturedLength": @(take),
                @"hex": DHHexFromData([data subdataWithRange:NSMakeRange(0, take)]),
                @"truncated": @(take < data.length),
                @"exportTruncated": @(spillPath ? exportTrunc : (take < data.length)),
            } mutableCopy];
            if (spillPath) {
                snap[@"spilledToFile"] = @YES;
                snap[@"file_path"] = spillPath;
            }
            if (snapshot) *snapshot = snap;
            NSUInteger previewBytes = MIN(take, (NSUInteger)64);
            NSData *head = previewBytes ? [data subdataWithRange:NSMakeRange(0, previewBytes)] : [NSData data];
            return spillPath
                ? [NSString stringWithFormat:@"NSData(%lu @%@) %@%@ [spilled -> %@]", (unsigned long)data.length,
                   bytesAddr, DHHexFromData(head), data.length > previewBytes ? @"…" : @"", spillPath]
                : [NSString stringWithFormat:@"NSData(%lu @%@) %@%@", (unsigned long)data.length,
                   bytesAddr, DHHexFromData(head), data.length > previewBytes ? @"…" : @""];
        }
        if ([obj isKindOfClass:[NSString class]]) {
            NSString *s = (NSString *)obj;
            NSUInteger snapCap = MAX((NSUInteger)1024, cap);
            NSString *bounded = s.length > snapCap ? [s substringToIndex:snapCap] : s;
            NSData *utf8 = [bounded dataUsingEncoding:NSUTF8StringEncoding];
            NSString *spillPath = nil;
            BOOL exportTrunc = NO;
            if (spill && s.length > snapCap) {
                NSData *fullUtf8 = [s dataUsingEncoding:NSUTF8StringEncoding];
                spillPath = dh_spill_capture_data(slot, hit, phase, fullUtf8, &exportTrunc);
            }
            NSMutableDictionary *snap = [@{
                @"kind": @"NSString",
                @"length": [NSString stringWithFormat:@"%lu", (unsigned long)s.length],
                @"text": bounded,
                @"hex": DHHexFromData(utf8),
                @"capturedLength": @(utf8.length),
                @"truncated": @(bounded.length < s.length),
                @"exportTruncated": @(spillPath ? exportTrunc : (bounded.length < s.length)),
            } mutableCopy];
            if (spillPath) {
                snap[@"spilledToFile"] = @YES;
                snap[@"file_path"] = spillPath;
            }
            if (snapshot) *snapshot = snap;
            NSString *t = s.length > 4000 ? [[s substringToIndex:4000] stringByAppendingString:@"…"] : s;
            return spillPath
                ? [NSString stringWithFormat:@"NSString(%lu) %@ [spilled -> %@]", (unsigned long)s.length, t, spillPath]
                : [NSString stringWithFormat:@"NSString(%lu) %@", (unsigned long)s.length, t];
        }
        if ([obj isKindOfClass:[NSNumber class]]) {
            NSNumber *num = (NSNumber *)obj;
            if (snapshot) *snapshot = @{@"kind": @"NSNumber", @"value": num};
            return [NSString stringWithFormat:@"NSNumber(%@)", [num stringValue]];
        }
        if ([obj isKindOfClass:[NSURL class]]) {
            NSString *u = [(NSURL *)obj absoluteString] ?: @"";
            if (snapshot) *snapshot = @{@"kind": @"NSURL", @"url": u};
            return [NSString stringWithFormat:@"NSURL(%@)", u];
        }
        if ([obj isKindOfClass:[NSArray class]]) {
            NSArray *arr = (NSArray *)obj;
            NSUInteger count = arr.count;
            if (depth <= 0) {
                if (snapshot) *snapshot = @{
                    @"kind": @"NSArray",
                    @"count": @(count),
                    @"address": [NSString stringWithFormat:@"0x%llx", addr],
                    @"truncated": @(count > 0),
                };
                return [NSString stringWithFormat:@"NSArray(%lu @0x%llx)", (unsigned long)count, addr];
            }
            NSUInteger shown = MIN(count, (NSUInteger)64);
            NSMutableArray *itemSnaps = [NSMutableArray arrayWithCapacity:shown];
            NSMutableArray *itemDescs = [NSMutableArray arrayWithCapacity:shown];
            int childCap = MIN((int)cap, 512);
            for (NSUInteger i = 0; i < shown; i++) {
                id item = arr[i];
                uint64_t itemAddr = (uint64_t)(uintptr_t)(__bridge void *)item;
                NSDictionary *childSnap = nil;
                NSString *childDesc = dh_describe_object_depth(item, itemAddr, &childSnap, childCap, depth - 1, slot, hit, phase, NO);
                [itemSnaps addObject:childSnap ?: @{@"kind": @"unknown"}];
                [itemDescs addObject:childDesc ?: @"?"];
            }
            if (snapshot) *snapshot = @{
                @"kind": @"NSArray",
                @"count": @(count),
                @"shown": @(shown),
                @"truncated": @(shown < count),
                @"items": itemSnaps,
            };
            NSUInteger joinedCap = MAX((NSUInteger)8192, MIN((NSUInteger)cap * 4, (NSUInteger)16384));
            NSMutableString *joined = [NSMutableString stringWithFormat:@"NSArray(%lu) [", (unsigned long)count];
            for (NSUInteger i = 0; i < itemDescs.count; i++) {
                if (i > 0) [joined appendString:@", "];
                [joined appendString:itemDescs[i]];
                if (joined.length > joinedCap) { [joined appendString:@", …"]; break; }
            }
            if (shown < count && ![joined hasSuffix:@"…"]) [joined appendFormat:@", …(+%lu)", (unsigned long)(count - shown)];
            [joined appendString:@"]"];
            return joined;
        }
        if ([obj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)obj;
            NSUInteger count = dict.count;
            if (depth <= 0) {
                if (snapshot) *snapshot = @{
                    @"kind": @"NSDictionary",
                    @"count": @(count),
                    @"address": [NSString stringWithFormat:@"0x%llx", addr],
                    @"truncated": @(count > 0),
                };
                return [NSString stringWithFormat:@"NSDictionary(%lu @0x%llx)", (unsigned long)count, addr];
            }
            NSUInteger shown = 0;
            NSMutableArray *entrySnaps = [NSMutableArray arrayWithCapacity:MIN(count, (NSUInteger)64)];
            NSMutableArray *entryDescs = [NSMutableArray arrayWithCapacity:MIN(count, (NSUInteger)64)];
            int childCap = MIN((int)cap, 512);
            for (id key in dict) {
                if (shown >= 64) break;
                shown++;
                NSString *keyText = [key isKindOfClass:[NSString class]] ? key
                                  : [key isKindOfClass:[NSNumber class]] ? [key stringValue]
                                  : [NSString stringWithFormat:@"<%@: 0x%llx>",
                                     NSStringFromClass(object_getClass(key)) ?: @"?",
                                     (unsigned long long)(uintptr_t)(__bridge void *)key];
                id val = dict[key];
                uint64_t valAddr = (uint64_t)(uintptr_t)(__bridge void *)val;
                NSDictionary *valSnap = nil;
                NSString *valDesc = dh_describe_object_depth(val, valAddr, &valSnap, childCap, depth - 1, slot, hit, phase, NO);
                [entrySnaps addObject:@{@"key": keyText ?: @"?", @"value": valSnap ?: @{@"kind": @"unknown"}}];
                [entryDescs addObject:[NSString stringWithFormat:@"%@=%@", keyText ?: @"?", valDesc ?: @"?"]];
            }
            if (snapshot) *snapshot = @{
                @"kind": @"NSDictionary",
                @"count": @(count),
                @"shown": @(shown),
                @"truncated": @(shown < count),
                @"entries": entrySnaps,
            };
            NSUInteger joinedCap = MAX((NSUInteger)8192, MIN((NSUInteger)cap * 4, (NSUInteger)16384));
            NSMutableString *joined = [NSMutableString stringWithFormat:@"NSDictionary(%lu) {", (unsigned long)count];
            for (NSUInteger i = 0; i < entryDescs.count; i++) {
                if (i > 0) [joined appendString:@", "];
                [joined appendString:entryDescs[i]];
                if (joined.length > joinedCap) { [joined appendString:@", …"]; break; }
            }
            if (shown < count && ![joined hasSuffix:@"…"]) [joined appendFormat:@", …(+%lu)", (unsigned long)(count - shown)];
            [joined appendString:@"}"];
            return joined;
        }
        // 不执行任意目标对象的 description：它可能有副作用/递归/高开销。
        NSString *name = NSStringFromClass(object_getClass(obj));
        if (snapshot) *snapshot = @{@"kind": @"object", @"class": name ?: @"?", @"address": [NSString stringWithFormat:@"0x%llx", addr]};
        return [NSString stringWithFormat:@"<%@: 0x%llx>", name ?: @"?", addr];
    } @catch (__unused NSException *ex) {
        return @"<describe-exception>";
    }
}

static NSString *dh_describe_arg(uint64_t v, NSDictionary **snapshot, BOOL trusted_object, int max_bytes, int depth,
                                 int slot, uint64_t hit, NSString *phase, BOOL spill) {
    if (snapshot) *snapshot = nil;
    if (v < 0x100000000ULL || (v & 0x7)) return nil;
    // trusted_object: 调用方已用 ObjC 类型编码(@/#)证明这是对象参数/返回值。
    // 此时绝不能再调用 objc_copyClassList 做全类表校验: 它会在命中线程上
    // realize 所有类, 在 Swift 应用里可能触发单例元数据初始化并崩溃/死锁
    // (见 issue #23, dh_describe_arg → __dh_is_runtime_class_block_invoke)。
    if (!trusted_object) {
        // 判定分两层, 顺序很重要:
        //   1) vm_read_overwrite 确认地址可读(挡野指针);
        //   2) 读出对象头 isa → 剥离 PAC(arm64e/Apple Silicon 上 isa 是签名指针) → 必须命中运行时类表。
        // 只有第 2 步通过后才当对象访问。绝不能直接 object_getClass(): 参数里常见的 NSError**
        // 等「可读但非对象」的指针会让它段错误, @try 也拦不住(SIGSEGV)。
        uint64_t isaRaw = 0;
        vm_size_t got = 0;
        if (vm_read_overwrite(mach_task_self(), (vm_address_t)v, sizeof(isaRaw),
                              (vm_address_t)&isaRaw, &got) != KERN_SUCCESS || got != sizeof(isaRaw)) return nil;
        uint64_t masked = isaRaw & 0x0000FFFFFFFFFFFFULL;
        uint64_t lower  = isaRaw & 0x0000000FFFFFFFFFULL;
        uint64_t cands[5] = {
            (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)isaRaw, ptrauth_key_asia),
            masked, masked & ~0x7ULL, lower, lower & ~0x7ULL,
        };
        BOOL isObj = NO;
        for (int ci = 0; ci < 5; ci++) {
            if (dh_is_runtime_class((__bridge Class)(void *)(uintptr_t)cands[ci])) { isObj = YES; break; }
        }
        if (!isObj) return nil;
    }
    id obj = (__bridge id)(void *)v;
    return dh_describe_object_depth(obj, v, snapshot, max_bytes, depth, slot, hit, phase, spill);
}

// C 符号参数: 把指针当「可打印 C 字符串」尝试(只读 256B, 必须 NUL 结尾且全是可见字符)。
// 用于 getaddrinfo 的域名、dlopen/dlopen 的路径、stat 的 path 等 —— 这类参数没有任何类型信息,
// 只能靠内容形态判断, 因此判定条件从严: 失败就静默跳过, 绝不误报二进制缓冲。
static NSString *dh_describe_cstr(uint64_t p) {
    if (p < 0x100000000ULL) return nil;
    uint8_t buf[256];
    vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)p, sizeof(buf),
                          (vm_address_t)buf, &got) != KERN_SUCCESS || got < 3) return nil;
    size_t n = 0;
    while (n < got && buf[n] != 0) {
        uint8_t c = buf[n];
        if (c < 0x20 || c > 0x7e) return nil;   // 非可见字符 → 不是纯文本参数
        n++;
    }
    if (n < 2 || n >= got) return nil;          // 没在缓冲区内找到 NUL → 放弃
    NSString *s = [[NSString alloc] initWithBytes:buf length:n encoding:NSUTF8StringEncoding];
    if (!s) return nil;
    return s.length > 200 ? [[s substringToIndex:200] stringByAppendingString:@"…"] : s;
}

static NSString *dh_hex_u64(uint64_t value) {
    return [NSString stringWithFormat:@"0x%llx", value];
}

static NSDictionary *dh_window(uint64_t pointer, uint64_t requested, int limit,
                                NSString *phase, NSString *reg, BOOL deferred) {
    NSUInteger budget = limit > 0 && limit <= DH_THUNK_CAPTURE_MAX ? (NSUInteger)limit : 256;
    NSUInteger want = (NSUInteger)MIN(requested, (uint64_t)budget);
    NSData *data = deferred ? nil : dh_capture_at(pointer, want);
    NSString *status = deferred ? @"deferred" : !requested ? @"empty" : data.length ? @"captured" : @"unreadable";
    return @{@"phase": phase, @"register": reg, @"address": dh_hex_u64(pointer),
        @"requestedLength": [NSString stringWithFormat:@"%llu", requested],
        @"captureLimit": @(budget), @"capturedLength": @(data.length),
        @"hex": DHHexFromData(data), @"status": status,
        @"truncated": @(!deferred && data.length < requested)};
}

static void dh_add_windows(NSMutableArray *windows, const char *spec, const uint64_t *regs,
                           int regCount, int budget, NSString *phase, NSMutableString *detail, NSString *prefix) {
    if (!spec || !spec[0] || !regs || regCount <= 0) return;
    for (NSString *part in [@(spec) componentsSeparatedByString:@","]) {
        NSString *text = [part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if (!text.length) continue;
        NSArray *fields = [text componentsSeparatedByString:@":"];
        NSString *reg = [fields[0] lowercaseString];
        if ([reg hasPrefix:@"x"]) reg = [reg substringFromIndex:1];
        int index = reg.intValue;
        if (index < 0 || index >= regCount) continue;
        NSUInteger size = fields.count > 1 ? [fields[1] integerValue] : budget > 0 ? budget : 256;
        NSDictionary *win = dh_window(regs[index], size, (int)size, phase,
            [NSString stringWithFormat:@"x%d", index], NO);
        [windows addObject:win];
        if (detail) {
            NSString *hex = [win[@"hex"] isKindOfClass:NSString.class] ? win[@"hex"] : @"";
            NSUInteger capLen = [win[@"capturedLength"] unsignedIntegerValue];
            NSString *head = hex.length > 16 ? [[hex substringToIndex:16] stringByAppendingString:@"…"] : hex;
            if (detail.length && ![detail hasSuffix:@"\n"]) [detail appendString:@"\n"];
            [detail appendFormat:@"%@ x%d @%@ = %luB (%@%@) [full in payload.memory]\n",
             prefix ?: @"win", index, win[@"address"] ?: @"0x0", (unsigned long)capLen,
             win[@"status"] ?: @"?", head.length ? [@" head8B=" stringByAppendingString:head] : @""];
        }
    }
}

static NSDictionary *dh_function_context(DHLogEntry *e, int slot, DHCallContext call,
                                         NSString *phase) {
    DHStampEvent(e);
    NSMutableDictionary *c = [e.eventContext mutableCopy];
    c[@"kind"] = @"function"; c[@"phase"] = phase;
    c[@"callId"] = DHCallID(call.id); c[@"parentCallId"] = DHCallID(call.parent);
    [c addEntriesFromDictionary:DHFlowFields(call.async_task)];
    // Leave/abort can be emitted after a runtime task switch. Preserve the
    // entry's exact lifetime token rather than stamping the current task.
    for(NSString *key in [c.allKeys copy])if([key hasPrefix:@"swift"])[c removeObjectForKey:key];
    [c addEntriesFromDictionary:DHSwiftFieldsForToken(call.runtime_task)];
    if(call.runtime_domain && !call.runtime_task){c[@"swiftAssociationResolved"]=@NO;c[@"swiftIdentityBasis"]=@"runtime Task present; creation lifetime unobserved at paired call entry";}
    c[@"hookId"] = [NSString stringWithFormat:@"%@:hook:%d", DHProcessGeneration(), slot];
    c[@"slot"] = @(slot); c[@"depth"] = @(call.depth);
    c[@"mechanism"] = g_slots[slot].kind == DH_HOOK_METHOD ? @"objc" : g_slots[slot].kind == DH_HOOK_INLINE ? @"inline" : @"import";
    c[@"pairing"] = call.tracked ? @"paired" : g_dh_thunk_post[slot] ? @"context-unavailable" : @"entry-only";
    c[@"contextComplete"] = @(call.context_trusted && (!g_dh_thunk_post[slot] || call.tracked));
    c[@"parentValidation"]=call.context_trusted?@"verified-or-no-active-scope":@"unverified-unwind; associations suppressed";
    c[@"targetIdentity"] = g_slot_targets[slot] ?: @{};
    if ([phase isEqualToString:@"leave"] && call.started_ns)
        c[@"durationNs"] = [NSString stringWithFormat:@"%llu", DHMonotonicNS() - call.started_ns];
    return c;
}

static inline char dh_ascii_lower_ch(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static BOOL dh_cstr_ci_contains(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return YES;
    if (!hay || !hay[0]) return NO;
    size_t nlen = strlen(needle), hlen = strlen(hay);
    if (nlen > hlen) return NO;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        size_t j = 0;
        while (j < nlen && dh_ascii_lower_ch(hay[i + j]) == dh_ascii_lower_ch(needle[j])) j++;
        if (j == nlen) return YES;
    }
    return NO;
}

// Zero-allocation hit-time thread/GCD-queue pool filter evaluated BEFORE libunwind or max_hits accounting.
// Uses a lock-free seqlock snapshot so update_slot hot-tuning never races concurrent worker-pool hits.
static BOOL dh_hit_passes_thread_filter(const dh_slot_t *s) {
    int exclMain = 0;
    char incPat[64] = {0}, excPat[64] = {0};
    BOOL stable = NO;
    for (int attempt = 0; attempt < 6; attempt++) {
        unsigned seq1 = atomic_load_explicit(&s->thread_filter_seq, memory_order_acquire);
        if (seq1 & 1u) continue;
        exclMain = atomic_load_explicit(&s->exclude_main_thread, memory_order_relaxed);
        memcpy(incPat, s->thread_name, sizeof(incPat));
        memcpy(excPat, s->exclude_thread_name, sizeof(excPat));
        incPat[sizeof(incPat) - 1] = 0;
        excPat[sizeof(excPat) - 1] = 0;
        // ARM64 seqlock acquire barrier: prevent payload memcpy loads above from floating past seq2 read.
        atomic_thread_fence(memory_order_acquire);
        unsigned seq2 = atomic_load_explicit(&s->thread_filter_seq, memory_order_relaxed);
        if (seq1 == seq2) { stable = YES; break; }
    }
    if (!stable) {
        exclMain = atomic_load_explicit(&s->exclude_main_thread, memory_order_acquire);
        incPat[0] = 0;
        excPat[0] = 0;
    }
    if (exclMain && pthread_main_np() == 1) return NO;
    if (!incPat[0] && !excPat[0]) return YES;
    char tname[64] = {0};
    if (pthread_getname_np(pthread_self(), tname, sizeof(tname)) != 0) tname[0] = 0;
    tname[sizeof(tname) - 1] = 0;
    const char *qlabel = dispatch_queue_get_label(DISPATCH_CURRENT_QUEUE_LABEL);
    if (!qlabel) qlabel = "";
    if (incPat[0] && !dh_cstr_ci_contains(tname, incPat) && !dh_cstr_ci_contains(qlabel, incPat))
        return NO;
    if (excPat[0] && (dh_cstr_ci_contains(tname, excPat) || dh_cstr_ci_contains(qlabel, excPat)))
        return NO;
    return YES;
}

// Early-return post-bridge helper: pays zero libunwind overhead unless this thread already has
// an in-flight post guard / async scope that might have escaped via exception or longjmp.
static uint64_t dh_thunk_early_post_guard(uint64_t slot, uint64_t caller_sp, const DHCPUContext *full) {
    if (DHFlowHasActiveScope() && !atomic_load_explicit(&g_slots[slot].disable_callstack, memory_order_acquire)) {
        DHRawStack checkStack;
        memset(&checkStack, 0, sizeof(checkStack));
        dh_unwind_capture(full, (uint64_t)(g_slots[slot].target ?: g_dh_thunk_orig[slot]), &checkStack);
        DHFlowCheck(&checkStack);
    }
    if (!g_dh_thunk_post[slot]) return 0;
    atomic_fetch_add_explicit(&g_slot_inflight[slot], 1, memory_order_relaxed);
    return DHFlowGuardBegin((int)slot, caller_sp);
}

// Bit 62 on hidden post-guard tokens (bit 63 set) instructs dh_thunk_post_handler to still apply
// override_return on a matched call whose logging was skipped (sample_every / paused), without
// altering logged call.id tokens (bit 63 clear) consumed by DHCallID / qbdi_live.
#define DH_TOKEN_OVERRIDE_RET (1ULL << 62)

static inline void dh_apply_override_args(const dh_hook_options *o, uint64_t *gpr, const DHCPUContext *full) {
    if (!o || !o->allow_mutation || !o->override_arg_mask) return;
    for (int k = 0; k < 8; k++) {
        if (o->override_arg_mask & (1u << k)) {
            gpr[k] = o->override_args[k];
            if (full) ((DHCPUContext *)full)->x[k] = o->override_args[k];
        }
    }
}

// token 存在每次汇编帧中。递归、嵌套、同一线程复用均不靠文本/TID 猜配对。
uint64_t dh_thunk_handler(uint64_t slot, uint64_t *gpr, uint64_t caller_sp, uint64_t lr, const DHCPUContext *full) {
    int savedErrno=errno;
    if (slot >= DH_THUNK_TOTAL_COUNT) return 0;
    dh_slot_t *s = &g_slots[slot];
    if (g_in_thunk) {if(g_dh_thunk_post[slot])atomic_fetch_add(&g_slot_inflight[slot],1);return 0;}
    // Filter out self-calls from decrypt_helper.dylib on fishhook import hooks
    // (e.g. arc4random_buf called by IDH's own logging/IPC threads).
    if (s->kind == DH_HOOK_IMPORT && dh_caller_in_self_image(lr)) {
        if (g_dh_thunk_post[slot]) atomic_fetch_add_explicit(&g_slot_inflight[slot], 1, memory_order_relaxed);
        errno = savedErrno;
        return 0;
    }
    int savedInternal=dh_in_hook;dh_in_hook=1;
    // Check enabled / thread-pool filter / max_hits / sample_every / paused BEFORE unwinding so
    // soft-stopped, main-thread, or unrelated worker-pool hits pay zero libunwind overhead.
    if (!atomic_load_explicit(&s->enabled,memory_order_acquire)) {
        uint64_t guard=dh_thunk_early_post_guard(slot,caller_sp,full);
        dh_in_hook=savedInternal;errno=savedErrno;return guard;
    }
    if (!dh_hit_passes_thread_filter(s)) {
        atomic_fetch_add_explicit(&s->filtered_hits, 1, memory_order_relaxed);
        uint64_t guard=dh_thunk_early_post_guard(slot,caller_sp,full);
        dh_in_hook=savedInternal;errno=savedErrno;return guard;
    }
    const dh_hook_options *o = &g_slot_options[slot];
    BOOL hasArgFilter = (o->arg_contains[0] != '\0');
    BOOL isMutating = (o->allow_mutation && (o->override_arg_mask != 0 || o->has_override_return != 0));
    uint64_t retOverrideFlag = (o->allow_mutation && o->has_override_return) ? DH_TOKEN_OVERRIDE_RET : 0ULL;
    uint64_t maxHits = atomic_load_explicit(&s->max_hits, memory_order_relaxed);
    unsigned int sampleEvery = atomic_load_explicit(&s->sample_every, memory_order_relaxed);
    if (sampleEvery == 0) sampleEvery = 1;
    uint64_t origEntryGpr[9];
    memcpy(origEntryGpr, gpr, sizeof(origEntryGpr));
    uint64_t hitsSince = 0;
    if (!hasArgFilter) {
        uint64_t hits = atomic_fetch_add_explicit(&s->hits, 1, memory_order_relaxed) + 1;
        uint64_t baseline = atomic_load_explicit(&s->hits_baseline, memory_order_relaxed);
        hitsSince = hits >= baseline ? (hits - baseline) : hits;
        if (maxHits > 0 && hitsSince > maxHits) {
            if (atomic_exchange_explicit(&s->enabled, 0, memory_order_acq_rel) == 1) {
                atomic_store_explicit(&s->auto_paused, 1, memory_order_release);
                g_in_thunk = 1;
                @autoreleasepool {
                    DHLogEntry *pe = [DHLogEntry new];
                    pe.category = DHCategoryOther;
                    pe.algorithm = @"hook-state";
                    pe.operation = @(s->name);
                    pe.eventPayload = @{
                        @"reason": @"max_hits_reached",
                        @"slot": @(slot),
                        @"maxHits": @(maxHits),
                        @"hitsSinceInstall": @(maxHits),
                        @"partial": @YES,
                        @"autoPaused": @YES,
                    };
                    pe.detail = [NSString stringWithFormat:@"slot=%llu auto-paused after max_hits=%llu (partial=true)", slot, maxHits];
                    pe.timestamp = DHTimestampNow();
                    [[DHLogStore shared] append:pe];
                }
                g_in_thunk = 0;
            }
            uint64_t guard=dh_thunk_early_post_guard(slot,caller_sp,full);
            dh_in_hook=savedInternal; errno=savedErrno; return guard;
        }
        // Hit passed enabled, thread filter, and max_hits: apply override_args consistently
        // regardless of sample_every or paused logging, and tag hidden post-guard for override_return.
        dh_apply_override_args(o, gpr, full);
        if ((sampleEvery > 1 && ((hitsSince - 1) % sampleEvery != 0)) || [DHLogStore shared].paused) {
            uint64_t guard=dh_thunk_early_post_guard(slot,caller_sp,full);
            dh_in_hook=savedInternal; errno=savedErrno; return guard ? (guard | retOverrideFlag) : 0;
        }
    } else if ([DHLogStore shared].paused && !isMutating) {
        uint64_t guard=dh_thunk_early_post_guard(slot,caller_sp,full);
        dh_in_hook=savedInternal; errno=savedErrno; return guard;
    }
    // Unwind and run DHFlowCheck BEFORE DHFlowGuardBegin pushes the current call's guard,
    // so DHFlowCheck never mistakes the newly pushed guard for an escaped frame.
    DHRawStack captureStack;
    memset(&captureStack, 0, sizeof(captureStack));
    if (atomic_load_explicit(&s->disable_callstack, memory_order_acquire)) {
        captureStack.pc[0] = (uint64_t)(uintptr_t)ptrauth_strip((void *)(s->target ?: g_dh_thunk_orig[slot]), ptrauth_key_return_address);
        captureStack.sp[0] = caller_sp;
        captureStack.count = 1;
        captureStack.stopReason = DH_UNWIND_SKIPPED;
    } else {
        dh_unwind_capture(full,(uint64_t)(s->target ?: g_dh_thunk_orig[slot]),&captureStack);
        DHFlowCheck(&captureStack);
    }
    uint64_t guard=0;
    if (g_dh_thunk_post[slot]) {atomic_fetch_add_explicit(&g_slot_inflight[slot],1,memory_order_relaxed);guard=DHFlowGuardBegin((int)slot,caller_sp);}
    g_in_thunk = 1;
    __block uint64_t retToken = guard;
    @autoreleasepool {
        NSMutableDictionary *regs = [NSMutableDictionary dictionary];
        if (o->capture_full_regs && full) {
            for (int i = 0; i < 29; i++) regs[[NSString stringWithFormat:@"x%d", i]] = dh_hex_u64(i < 9 ? origEntryGpr[i] : full->x[i]);
            regs[@"fp"] = dh_hex_u64(full->x[29]);
            regs[@"lr"] = dh_hex_u64(full->x[30]);
            regs[@"sp"] = dh_hex_u64(full->sp);
            regs[@"nzcv"] = dh_hex_u64(full->nzcv);
            regs[@"fpcr"] = dh_hex_u64(full->fpcr);
            regs[@"fpsr"] = dh_hex_u64(full->fpsr);
            regs[@"tpidr_el0"] = dh_hex_u64(full->tpidr_el0);
            regs[@"tpidrro_el0"] = dh_hex_u64(full->tpidrro_el0);
        } else {
            for (int i = 0; i < 9; i++) regs[[NSString stringWithFormat:@"x%d", i]] = dh_hex_u64(origEntryGpr[i]);
        }
        NSMutableArray *args = [NSMutableArray array], *memory = [NSMutableArray array];
        uint64_t previewHits = hasArgFilter ? (atomic_load_explicit(&s->hits, memory_order_relaxed) + 1) : hitsSince;
        NSMutableString *detail = [NSMutableString stringWithFormat:@"slot=%llu hits=%llu\ncaller_lr=0x%llx caller_sp=0x%llx\n", slot, previewHits, lr, caller_sp];
        unsigned registerCount = s->kind == DH_HOOK_METHOD ? 6 : 8;
        unsigned firstRegister = s->kind == DH_HOOK_METHOD ? 2 : 0;
        uint8_t stack[256]; vm_size_t got = 0;
        if (s->method_simple_gpr && s->method_stack_bytes)
            vm_read_overwrite(mach_task_self(), (vm_address_t)caller_sp, s->method_stack_bytes, (vm_address_t)stack, &got);
        BOOL wantDescribe = atomic_load_explicit(&s->describe_args, memory_order_relaxed) != 0;
        if (s->method_simple_gpr) {
            for (unsigned i = 0; i < s->method_arg_count && i < 32; i++) {
                const char *type = s->argument_types[i];
                unsigned size = dh_method_arg_size(type); uint64_t value = 0;
                BOOL readable = YES;
                NSDictionary *location;
                if (i < registerCount) {
                    value = origEntryGpr[i + firstRegister];
                    location = @{@"kind": @"register", @"name": [NSString stringWithFormat:@"x%u", i + firstRegister]};
                } else {
                    unsigned offset = s->method_stack_args[i - registerCount].offset;
                    readable = size && offset + size <= got;
                    if (readable) memcpy(&value, stack + offset, size);
                    location = @{@"kind": @"stack", @"offset": @(offset), @"size": @(size)};
                }
                if (size && size < 8) value &= (1ULL << (size * 8)) - 1;
                NSMutableDictionary *arg = [@{@"index": @(i), @"type": @(type), @"location": location,
                    @"status": readable ? @"captured" : @"unreadable"} mutableCopy];
                if (readable) {
                    arg[@"value"] = dh_hex_u64(value);
                    [detail appendFormat:@"arg%u=%@\n", i, arg[@"value"]];
                    if (wantDescribe) {
                        if (dh_method_arg_type(type) == 2) {
                            NSDictionary *object = nil;
                            int descMax = atomic_load_explicit(&s->describe_max_bytes, memory_order_relaxed);
                            if (descMax < 1 || descMax > DH_THUNK_DESCRIBE_MAX) descMax = o->describe_max_bytes;
                            NSString *description = dh_describe_arg(value, &object, YES, descMax, o->describe_depth,
                                                                    (int)slot, previewHits, @"entry", o->spill_to_file != 0);
                            if (object) arg[@"object"] = object;
                            if (description.length) [detail appendFormat:@"  arg%u = %@\n", i, description];
                        } else if (type[0] == '^' || type[0] == '*') {
                            NSString *cstr = dh_describe_cstr(value);
                            if (cstr.length) {
                                arg[@"cstr"] = cstr;
                                [detail appendFormat:@"  arg%u(cstr) = \"%@\"\n", i, cstr];
                            }
                        }
                    }
                }
                [args addObject:arg];
            }
        } else if (wantDescribe) {
            // IDH-09: Wire dh_describe_cstr for native hook_import / hook_inline without explicit ABI.
            for (unsigned i = 0; i < 4; i++) {
                NSString *cstr = dh_describe_cstr(origEntryGpr[i]);
                if (cstr.length) {
                    [args addObject:@{
                        @"index": @(i),
                        @"location": @{@"kind": @"register", @"name": [NSString stringWithFormat:@"x%u", i]},
                        @"value": dh_hex_u64(origEntryGpr[i]),
                        @"cstr": cstr,
                        @"status": @"captured",
                    }];
                    [detail appendFormat:@"  x%u(cstr) = \"%@\"\n", i, cstr];
                }
            }
        }
        // IDH-09: Capture entry memory windows BEFORE evaluating arg_contains so native hooks
        // can filter against captured buffer text/hex and unmatched hits never consume max_hits.
        NSMutableDictionary *memMeta = [NSMutableDictionary dictionary];
        NSData *capturedInputData = nil;
        if (o->ptr_arg >= 0) {
            int capMax = atomic_load_explicit(&s->capture_max_bytes, memory_order_relaxed);
            if (capMax < 1 || capMax > DH_THUNK_CAPTURE_MAX) capMax = o->max_bytes;
            uint64_t requested = o->len_arg >= 0 ? origEntryGpr[o->len_arg] : (uint64_t)capMax;
            NSDictionary *window = dh_window(origEntryGpr[o->ptr_arg], requested, capMax,
                o->capture_after ? @"leave" : @"entry", [NSString stringWithFormat:@"x%d", o->ptr_arg], o->capture_after);
            [memory addObject:window];
            NSUInteger capLen = [window[@"capturedLength"] unsignedIntegerValue];
            BOOL isTrunc = [window[@"truncated"] boolValue];
            memMeta[@"captureLogicalLength"] = @(requested);
            memMeta[@"captureCapturedLength"] = @(capLen);
            memMeta[@"captureTruncated"] = @(isTrunc);
            if (detail.length && ![detail hasSuffix:@"\n"]) [detail appendString:@"\n"];
            if (!o->capture_after) {
                capturedInputData = DHDataFromHex(window[@"hex"]);
                [detail appendFormat:@"capture_memory x%d @%@ captured=%luB / logical_len=%lluB (cap=%dB%@)\n",
                 o->ptr_arg, window[@"address"] ?: @"0x0", (unsigned long)capLen, requested, capMax,
                 isTrunc ? @", TRUNCATED" : @""];
            } else {
                [detail appendFormat:@"capture_memory x%d @%@ logical_len=%lluB (deferred until return, cap=%dB)\n",
                 o->ptr_arg, window[@"address"] ?: @"0x0", requested, capMax];
            }
        }
        uint64_t entryAllRegsBuf[29];
        if (full) {
            memcpy(entryAllRegsBuf, full->x, sizeof(entryAllRegsBuf));
            memcpy(entryAllRegsBuf, origEntryGpr, sizeof(origEntryGpr));
        }
        const uint64_t *entryAllRegs = full ? entryAllRegsBuf : origEntryGpr;
        int entryRegCount = full ? 29 : 9;
        char activeMulti[96] = {0};
        BOOL hasMulti = NO;
        int v0 = atomic_load_explicit(&s->capture_multi_ready, memory_order_acquire);
        if (v0 == 0) {
            if (o->capture_multi[0]) {
                strlcpy(activeMulti, o->capture_multi, sizeof(activeMulti));
                hasMulti = YES;
            }
        } else {
            for (int tries = 0; tries < 3; tries++) {
                int v1 = atomic_load_explicit(&s->capture_multi_ready, memory_order_acquire);
                if (v1 & 1) continue;
                strlcpy(activeMulti, s->capture_multi, sizeof(activeMulti));
                // ARM64 seqlock acquire fence: prevent strlcpy loads from floating past v2 check (IDH-09).
                atomic_thread_fence(memory_order_acquire);
                int v2 = atomic_load_explicit(&s->capture_multi_ready, memory_order_relaxed);
                if (v1 == v2) { hasMulti = (activeMulti[0] != 0); break; }
                activeMulti[0] = 0;
            }
        }
        int multiCap = atomic_load_explicit(&s->capture_max_bytes, memory_order_relaxed);
        if (multiCap < 1 || multiCap > DH_THUNK_CAPTURE_MAX) multiCap = o->max_bytes;
        if (hasMulti) dh_add_windows(memory, activeMulti, entryAllRegs, entryRegCount, multiCap, @"entry", detail, @"win");

        BOOL matchedFilter = YES;
        BOOL matchedForMutation = YES;
        if (hasArgFilter) {
            NSString *needle = @(o->arg_contains);
            matchedFilter = ([detail rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound);
            if (!matchedFilter && memory.count > 0) {
                for (NSDictionary *win in memory) {
                    NSString *hex = [win[@"hex"] isKindOfClass:NSString.class] ? win[@"hex"] : nil;
                    if (!hex.length) continue;
                    if ([hex rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound) {
                        matchedFilter = YES; break;
                    }
                    NSData *raw = DHDataFromHex(hex.length > 8192 ? [hex substringToIndex:8192] : hex);
                    if (raw.length) {
                        NSString *ascii = [[NSString alloc] initWithData:raw encoding:NSISOLatin1StringEncoding];
                        if (ascii && [ascii rangeOfString:needle options:NSCaseInsensitiveSearch].location != NSNotFound) {
                            matchedFilter = YES; break;
                        }
                    }
                }
            }
            if (!matchedFilter) {
                matchedForMutation = NO;
                atomic_fetch_add_explicit(&s->filtered_hits, 1, memory_order_relaxed);
            } else {
                // Only matched hits count against max_hits / sample_every when arg_contains is active (IDH-09).
                uint64_t hits = atomic_fetch_add_explicit(&s->hits, 1, memory_order_relaxed) + 1;
                uint64_t baseline = atomic_load_explicit(&s->hits_baseline, memory_order_relaxed);
                hitsSince = hits >= baseline ? (hits - baseline) : hits;
                if (maxHits > 0 && hitsSince > maxHits) {
                    if (atomic_exchange_explicit(&s->enabled, 0, memory_order_acq_rel) == 1) {
                        atomic_store_explicit(&s->auto_paused, 1, memory_order_release);
                        DHLogEntry *pe = [DHLogEntry new];
                        pe.category = DHCategoryOther;
                        pe.algorithm = @"hook-state";
                        pe.operation = @(s->name);
                        pe.eventPayload = @{
                            @"reason": @"max_hits_reached", @"slot": @(slot),
                            @"maxHits": @(maxHits), @"hitsSinceInstall": @(maxHits),
                            @"partial": @YES, @"autoPaused": @YES,
                        };
                        pe.detail = [NSString stringWithFormat:@"slot=%llu auto-paused after max_hits=%llu (partial=true)", slot, maxHits];
                        pe.timestamp = DHTimestampNow();
                        [[DHLogStore shared] append:pe];
                    }
                    matchedFilter = NO;
                    matchedForMutation = NO;
                } else {
                    // Apply arg_contains-gated override_args only on matched calls!
                    dh_apply_override_args(o, gpr, full);
                    if ([DHLogStore shared].paused || (sampleEvery > 1 && ((hitsSince - 1) % sampleEvery != 0))) {
                        matchedFilter = NO;
                        if (guard) retToken = guard | retOverrideFlag;
                    }
                }
            }
        }
        (void)matchedForMutation;
        if (matchedFilter) {
            DHCallContext call = dh_call_begin(g_dh_thunk_post[slot], DHMonotonicNS());
            dh_call_bind_runtime_task(&call,DHSwiftCurrentToken());
            g_control_entry_call=call;
            if(guard)DHFlowGuardBind(guard,&call);
            retToken = call.id;
            DHLogEntry *e = [DHLogEntry new];
            e.category = DHCategoryOther;
            e.algorithm = s->kind == DH_HOOK_METHOD ? @"objc-hook" : s->kind == DH_HOOK_INLINE ? @"inline-hook" : @"import-hook";
            e.operation = @(s->name);
            NSMutableDictionary *evtCtx = [dh_function_context(e, (int)slot, call, @"entry") mutableCopy];
            if (memMeta.count) [evtCtx addEntriesFromDictionary:memMeta];
            if (capturedInputData) e.input = capturedInputData;
            e.eventContext = evtCtx;
            NSMutableDictionary *payload = [@{
                @"rawRegisters": regs, @"arguments": args, @"memory": memory,
                @"caller": @{@"lr": dh_hex_u64(lr), @"sp": dh_hex_u64(caller_sp)},
                @"stack": DHStackDictionary(&captureStack),
                @"abi": dh_thunk_metadata((int)slot)[@"abi"],
            } mutableCopy];
            if (o->capture_simd && full) {
                NSMutableArray *simd = [NSMutableArray arrayWithCapacity:32];
                for (unsigned qi = 0; qi < 32; qi++) {
                    [simd addObject:[NSString stringWithFormat:@"%016llx%016llx",
                        (uint64_t)(full->q[qi] >> 64), (uint64_t)full->q[qi]]];
                }
                payload[@"simd"] = simd;
            }
            if (o->allow_mutation && o->override_arg_mask) {
                NSMutableDictionary *ov = [NSMutableDictionary dictionary];
                for (int k = 0; k < 8; k++) {
                    if (o->override_arg_mask & (1u << k)) ov[[NSString stringWithFormat:@"x%d", k]] = dh_hex_u64(o->override_args[k]);
                }
                payload[@"overriddenArgs"] = ov;
                [detail appendFormat:@"override_args applied: %@\n", ov];
            }
            e.eventPayload = payload;
            e.detail = detail;
            e.callStack = [NSString stringWithFormat:@"Direct caller (unsymbolicated): %@",dh_hex_u64(lr)];
            e.timestamp = DHTimestampNow();
            [[DHLogStore shared] append:e];
        }
    }
    dh_in_hook=savedInternal; g_in_thunk = 0;
    errno=savedErrno;return retToken;
}

void dh_thunk_post_handler(uint64_t slot, uint64_t *regs, uint64_t orig, uint64_t real_lr,
                           uint64_t *entry_regs, uint64_t token) {
    int savedErrno=errno;
    (void)orig;
    if (slot >= DH_THUNK_TOTAL_COUNT) return;
    BOOL flaggedOverrideRet = (token & DH_TOKEN_OVERRIDE_RET) != 0;
    uint64_t rawToken = token & ~DH_TOKEN_OVERRIDE_RET;
    DHFlowGuardEnd(rawToken);
    atomic_fetch_sub_explicit(&g_slot_inflight[slot], 1, memory_order_relaxed);
    DHCallContext call = dh_call_end(rawToken); // 软停/暂停后也必须弹出，不能污染后续调用。
    dh_slot_t *s = &g_slots[slot];
    const dh_hook_options *o = &g_slot_options[slot];
    BOOL enabledNow = atomic_load_explicit(&s->enabled, memory_order_acquire) != 0;
    BOOL matchedCall = flaggedOverrideRet || (rawToken != 0 && !(rawToken >> 63));
    uint64_t originalRet0 = regs[0];
    BOOL didOverrideRet = NO;
    if (enabledNow && matchedCall && o->allow_mutation && o->has_override_return) {
        regs[0] = o->override_return_val;
        didOverrideRet = YES;
    }
    if (!rawToken || (rawToken>>63) || !enabledNow || g_in_thunk) {errno=savedErrno;return;}
    g_in_thunk = 1;
    int savedInternal=dh_in_hook; dh_in_hook=1;
    @autoreleasepool {
        DHLogEntry *e = [DHLogEntry new]; e.category = DHCategoryOther;
        e.algorithm = s->kind == DH_HOOK_METHOD ? @"objc-hook" : s->kind == DH_HOOK_INLINE ? @"inline-hook" : @"import-hook";
        e.operation = @(s->name);
        NSMutableArray *memory = [NSMutableArray array];
        NSMutableDictionary *value = [@{@"type": @(s->return_type), @"requested": @(o->capture_return || didOverrideRet),
            @"available": @((o->capture_return || didOverrideRet) && s->return_type[0] != 'v')} mutableCopy];
        if (didOverrideRet) {
            value[@"originalValue"] = dh_hex_u64(originalRet0);
            value[@"overriddenValue"] = dh_hex_u64(regs[0]);
            value[@"overridden"] = @YES;
        }
        NSMutableString *detail = [NSMutableString stringWithFormat:@"slot=%llu return\nx0(ret)=0x%llx x1=0x%llx", slot, regs[0], regs[1]];
        if (didOverrideRet) [detail appendFormat:@" (overridden from 0x%llx)", originalRet0];
        if ((o->capture_return || didOverrideRet) && s->return_type[0] != 'v') {
            value[@"value"] = dh_hex_u64(regs[0]);
            if (dh_method_arg_type(s->return_type) == 2) {
                NSDictionary *object = nil;
                uint64_t curHits = atomic_load_explicit(&s->hits, memory_order_relaxed);
                int descMax = atomic_load_explicit(&s->describe_max_bytes, memory_order_relaxed);
                if (descMax <= 0) descMax = o->describe_max_bytes;
                NSString *description = dh_describe_arg(regs[0], &object, YES, descMax, o->describe_depth,
                                                        (int)slot, curHits, @"leave", o->spill_to_file != 0);
                if (object) value[@"object"] = object;
                if (description.length) {
                    e.input = [description dataUsingEncoding:NSUTF8StringEncoding];
                    [detail appendFormat:@"\n  ret = %@", description];
                }
            }
        }
        NSMutableDictionary *leaveCtx = [dh_function_context(e, (int)slot, call, @"leave") mutableCopy];
        if (o->capture_after) {
            int capMax = atomic_load_explicit(&s->capture_max_bytes, memory_order_relaxed);
            if (capMax < 1 || capMax > DH_THUNK_CAPTURE_MAX) capMax = o->max_bytes;
            uint64_t requested = o->len_arg >= 0 ? entry_regs[o->len_arg] : (uint64_t)capMax;
            NSDictionary *window = dh_window(entry_regs[o->ptr_arg], requested, capMax,
                @"leave", [NSString stringWithFormat:@"x%d", o->ptr_arg], NO);
            [memory addObject:window]; e.output = DHDataFromHex(window[@"hex"]);
            NSUInteger capLen = [window[@"capturedLength"] unsignedIntegerValue];
            BOOL isTrunc = [window[@"truncated"] boolValue];
            leaveCtx[@"captureLogicalLength"] = @(requested);
            leaveCtx[@"captureCapturedLength"] = @(capLen);
            leaveCtx[@"captureTruncated"] = @(isTrunc);
            if (detail.length && ![detail hasSuffix:@"\n"]) [detail appendString:@"\n"];
            [detail appendFormat:@"capture_memory(leave) x%d @%@ captured=%luB / logical_len=%lluB (cap=%dB%@)\n",
             o->ptr_arg, window[@"address"] ?: @"0x0", (unsigned long)capLen, requested, capMax,
             isTrunc ? @", TRUNCATED" : @""];
        }
        e.eventContext = leaveCtx;
        int retCapMax = atomic_load_explicit(&s->capture_max_bytes, memory_order_relaxed);
        if (retCapMax < 1 || retCapMax > DH_THUNK_CAPTURE_MAX) retCapMax = o->max_bytes;
        dh_add_windows(memory, o->capture_ret_multi, regs, 2, retCapMax, @"leave", detail, @"ret");
        e.eventPayload = @{@"rawRegisters": @{@"x0": dh_hex_u64(regs[0]), @"x1": dh_hex_u64(regs[1])},
            @"returnValue": value, @"memory": memory, @"caller": @{@"lr": dh_hex_u64(real_lr)},
            @"abi": dh_thunk_metadata((int)slot)[@"abi"]};
        e.detail = detail;
        e.callStack = [NSString stringWithFormat:@"Direct caller (unsymbolicated): %@",dh_hex_u64(real_lr)];
        e.timestamp = DHTimestampNow();
        [[DHLogStore shared] append:e];
    }
    dh_in_hook=savedInternal; g_in_thunk = 0;errno=savedErrno;
}

void dh_thunk_abandon(unsigned slot,uint64_t token,const char *reason,const DHCallContext *snapshot) {
    if(slot>=DH_THUNK_TOTAL_COUNT)return;
    atomic_fetch_sub(&g_slot_inflight[slot],1);DHCallContext call=dh_call_end(token);
    if(!call.tracked && snapshot && snapshot->id==token)call=*snapshot;
    if(!token || (token>>63))return;
    int saved=dh_in_hook;dh_in_hook=1;
    @autoreleasepool {
        DHLogEntry *e=[DHLogEntry new];e.category=DHCategoryOther;e.algorithm=@"hook-state";e.operation=@(g_slots[slot].name);
        NSMutableDictionary *context=[dh_function_context(e,(int)slot,call,@"aborted") mutableCopy];context[@"pairing"]=@"aborted";e.eventContext=context;
        e.eventPayload=@{@"reason":@(reason),@"returnValue":@{@"available":@NO},@"detection":!strcmp(reason,"thread-exit")?@"pthread-key exit snapshot":@"complete native stack no longer contains the owned post bridge"};
        [[DHLogStore shared] append:e];
    }
    dh_in_hook=saved;
}

// ---- 安装 / 关闭 / 枚举 ----

static int dh_alloc_slot(void) {
    int i = atomic_fetch_add_explicit(&g_next_slot, 1, memory_order_relaxed);
    if (i >= DH_THUNK_COUNT) { atomic_fetch_sub_explicit(&g_next_slot, 1, memory_order_relaxed); return -1; }
    return i;
}

static int dh_alloc_control_slot(void) {
    int i = atomic_fetch_add_explicit(&g_next_control_slot, 1, memory_order_relaxed);
    if (i >= DH_THUNK_TOTAL_COUNT) { atomic_fetch_sub_explicit(&g_next_control_slot, 1, memory_order_relaxed); return -1; }
    return i;
}

int dh_thunk_install_import(const char *symbol, const char *label) {
    if (!DH_THUNK_ARM64 || !symbol || !symbol[0]) return -1;
    if (strlen(symbol) >= sizeof(g_slots[0].import_symbol) || dh_unsafe_runtime_symbol(symbol)) return -6;
    // Resolve before publishing a persistent fishhook registration. A missing/data symbol
    // must not leave a future-image callback pointing at a recycled thunk slot.
    void *resolved = dlsym(RTLD_DEFAULT, symbol);
    if (!resolved || !dh_addr_is_executable((uint64_t)(uintptr_t)ptrauth_strip(resolved, ptrauth_key_function_pointer))) return -2;
    pthread_mutex_lock(&g_install_lock);
    if(DHFlowOwnsImport(symbol)) {pthread_mutex_unlock(&g_install_lock);return -6;}
    // fishhook 按符号改 GOT: 同一符号装第二次会把 GOT 指向新槽位, 旧槽位从此 0 命中
    // (它还留在 list_hooks 里, 看起来像「装好了却不生效」)。重复安装直接拒绝, 让调用方复用。
    const char *reqImage = (g_pending_options && g_pending_options->target_image[0]) ? g_pending_options->target_image : NULL;
    {
        int n = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
        if (n > DH_THUNK_COUNT) n = DH_THUNK_COUNT;
        for (int i = 0; i < n; i++) {
            dh_slot_t *o = &g_slots[i];
            if (!o->used || o->kind != DH_HOOK_IMPORT) continue;
            if (strcmp(o->import_symbol, symbol)) continue;
            const char *existingImg = g_slot_options[i].target_image[0] ? g_slot_options[i].target_image : NULL;
            if (!existingImg || !reqImage || strcasecmp(existingImg, reqImage) == 0) {
                pthread_mutex_unlock(&g_install_lock);
                // 返回 -(slot+10): 让调用方拿到准确槽位, 不必再按名字模糊匹配
                // (MCP 层曾用 strncmp 前缀匹配, CCHmac 会误命中 CCHmacInit)。
                return -(i + 10);
            }
        }
    }
    int slot = dh_alloc_slot();
    if (slot < 0) { pthread_mutex_unlock(&g_install_lock); return -1; }
    dh_slot_t *s = &g_slots[slot];
    if (reqImage) {
        snprintf(s->name, sizeof(s->name), "%s@%s%s%s", symbol, reqImage,
                 (label && label[0]) ? " " : "", (label && label[0]) ? label : "");
    } else {
        snprintf(s->name, sizeof(s->name), "%s%s%s", symbol,
                 (label && label[0]) ? " " : "", (label && label[0]) ? label : "");
    }
    s->kind = DH_HOOK_IMPORT;
    snprintf(s->import_symbol, sizeof(s->import_symbol), "%s", symbol);
    s->used = 1;
    atomic_store_explicit(&s->hits, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_ptr_arg, -1, memory_order_relaxed);
    atomic_store_explicit(&s->capture_return, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_after, 0, memory_order_relaxed);
    s->capture_multi[0] = '\0';
    atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
    s->capture_ret_multi[0] = 0;
    atomic_store_explicit(&s->capture_ret_multi_ready, 0, memory_order_release);
    g_dh_thunk_post[slot] = 0;
    // One immutable forwarding target for all present/future imports. Per-image
    // interposer chaining is not supported; report this policy in hook metadata.
    g_dh_thunk_orig[slot] = ptrauth_strip(resolved, ptrauth_key_function_pointer);
    dh_prepare_slot_options(slot);
    g_slot_targets[slot] = DHTargetIdentity(g_dh_thunk_orig[slot]);
    atomic_store_explicit(&g_slot_published[slot], 1, memory_order_release);
    struct rebinding rb = { s->import_symbol, dh_slot_addr(slot), NULL };
    int rebindRc = 0;
    if (g_slot_options[slot].target_image[0]) {
        const char *wantImg = g_slot_options[slot].target_image;
        uint32_t imgCount = _dyld_image_count();
        int rebound = 0;
        for (uint32_t ii = 0; ii < imgCount; ii++) {
            const char *imgPath = _dyld_get_image_name(ii);
            if (!imgPath || !imgPath[0]) continue;
            if (strstr(imgPath, "decrypt_helper.dylib")) continue;
            const char *base = strrchr(imgPath, '/');
            base = base ? base + 1 : imgPath;
            if (strcasecmp(base, wantImg) == 0 || strcasestr(imgPath, wantImg) != NULL) {
                const struct mach_header *hdr = _dyld_get_image_header(ii);
                intptr_t slide = _dyld_get_image_vmaddr_slide(ii);
                if (hdr && rebind_symbols_image((void *)hdr, slide, &rb, 1) == 0) {
                    rebound++;
                }
            }
        }
        if (rebound == 0) rebindRc = -3;
    } else {
        if (rebind_symbols(&rb, 1) < 0) rebindRc = -2;
    }
    if (rebindRc < 0) {
        // fishhook returns failure only before the registration is published.
        atomic_store_explicit(&g_slot_published[slot], 0, memory_order_release);
        s->used = 0;
        s->name[0] = '\0';
        s->capture_multi[0] = '\0';
        atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
        int last = slot + 1;
        atomic_compare_exchange_strong_explicit(&g_next_slot, &last, slot,
                                                memory_order_relaxed, memory_order_relaxed);
        pthread_mutex_unlock(&g_install_lock);
        return rebindRc;
    }
    atomic_store_explicit(&s->enabled, 1, memory_order_release);
    pthread_mutex_unlock(&g_install_lock);
    return slot;
}

int dh_thunk_method_post_supported(const char *className, const char *selector, int classMethod) {
    if (!className || !selector) return -1;
    Class cls = objc_getClass(className);
    if (!cls) return -1;
    SEL sel = sel_registerName(selector);
    Method m = nil;
    if (classMethod) {
        Class meta = object_getClass((id)cls);
        if (meta) m = class_getInstanceMethod(meta, sel);
        if (!m) m = class_getClassMethod(cls, sel);
    } else {
        m = class_getInstanceMethod(cls, sel);
    }
    if (!m) return -1;
    unsigned int count = method_getNumberOfArguments(m);
    if (count > 34) return 0; // self/_cmd + 有界 32 个固定 GPR 参数
    for (unsigned int i = 2; i < count; i++) {
        char *type = method_copyArgumentType(m, i);
        int kind = dh_method_arg_type(type);
        free(type);
        if (!kind) return 0;
    }
    char *ret = method_copyReturnType(m);
    int retOK = ret && (ret[0] == 'v' || dh_method_arg_type(ret));
    free(ret);
    if (!retOK) return 0;
    return 1;
}

int dh_thunk_install_method(const char *className, const char *selector, int classMethod) {
    return dh_thunk_install_method_labeled(className, selector, classMethod, NULL);
}

static int dh_thunk_install_method_labeled(const char *className, const char *selector, int classMethod, const char *label) {
    if (!DH_THUNK_ARM64 || !className || !selector) return -1;
    Class cls = objc_getClass(className);
    if (!cls) return -3;
    SEL sel = sel_registerName(selector);
    Method m = nil;
    if (classMethod) {
        // Swift 类的 +method 只在元类上以实例方法形式存在, class_getClassMethod 会漏。
        Class meta = object_getClass((id)cls);
        if (meta) m = class_getInstanceMethod(meta, sel);
        if (!m) m = class_getClassMethod(cls, sel);
    } else {
        m = class_getInstanceMethod(cls, sel);
    }
    if (!m) return -3;
    pthread_mutex_lock(&g_install_lock);
    for(unsigned i=0;i<g_method_adapter_count;i++)if(g_method_adapters[i].method==m){pthread_mutex_unlock(&g_install_lock);return -5;}
    int total = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
    if (total > DH_THUNK_COUNT) total = DH_THUNK_COUNT;
    for (int i = 0; i < total; i++) {
        dh_slot_t *old = &g_slots[i];
        if (!old->used || old->kind != DH_HOOK_METHOD || old->method != (void *)m) continue;
        if (!atomic_load_explicit(&old->retired, memory_order_relaxed)) {
            pthread_mutex_unlock(&g_install_lock);
            return -5;   // 同一 Method 已有 active hook
        }
        // hard-unhook 后原 IMP 已恢复且未被别的插件改写: 复用原槽位/原蹦床。
        // 已退休槽位可能仍有在途调用，不能重写其配置/身份。新安装分配新槽位。
    }
    int slot = dh_alloc_slot();
    if (slot < 0) { pthread_mutex_unlock(&g_install_lock); return -1; }
    dh_slot_t *s = &g_slots[slot];
    if (label && label[0]) {
        snprintf(s->name, sizeof(s->name), "%c[%s %s] (%s)", classMethod ? '+' : '-', className, selector, label);
    } else {
        snprintf(s->name, sizeof(s->name), "%c[%s %s]", classMethod ? '+' : '-', className, selector);
    }
    s->kind = DH_HOOK_METHOD;
    s->used = 1;
    atomic_store_explicit(&s->hits, 0, memory_order_relaxed);
    s->method = (void *)m;
    unsigned int numberOfArgs = method_getNumberOfArguments(m);
    s->method_arg_count = numberOfArgs >= 2 ? numberOfArgs - 2 : 0;
    s->method_simple_gpr = 1;
    s->method_object_gprs = 0;
    s->method_stack_bytes = 0;
    char *returnType = method_copyReturnType(m);
    strlcpy(s->return_type, returnType ?: "?", sizeof(s->return_type));
    free(returnType);
    memset(s->method_stack_args, 0, sizeof(s->method_stack_args));
    for (unsigned int ai = 0; ai < s->method_arg_count; ai++) {
        char *type = method_copyArgumentType(m, ai + 2);
        if (ai < 32) strlcpy(s->argument_types[ai], type ?: "?", sizeof(s->argument_types[ai]));
        int kind = dh_method_arg_type(type);
        unsigned int size = dh_method_arg_size(type);
        free(type);
        if (!kind) s->method_simple_gpr = 0;
        if (kind == 2 && ai < 6) s->method_object_gprs |= (uint8_t)(1u << (ai + 2));
        if (ai >= 6 && ai < 32 && size) {
            unsigned int offset = dh_method_stack_offset(s->method_stack_bytes, size);
            if (offset <= 256 - size) {
                s->method_stack_args[ai - 6].offset = (uint16_t)offset;
                s->method_stack_args[ai - 6].size = (uint8_t)size;
                s->method_stack_args[ai - 6].object = kind == 2;
                s->method_stack_bytes = offset + size;
            }
        }
    }
    s->target = NULL;
    s->saved_len = 0;
    atomic_store_explicit(&s->retired, 0, memory_order_relaxed);
    // method 路径也要清 capture 配置: 槽位可能被 abort/回退复用, 残留的规格会让新 hook 抓错寄存器。
    atomic_store_explicit(&s->capture_ptr_arg, -1, memory_order_relaxed);
    atomic_store_explicit(&s->capture_len_arg, -1, memory_order_relaxed);
    atomic_store_explicit(&s->capture_max_bytes, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_return, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_after, 0, memory_order_relaxed);
    s->capture_multi[0] = 0;
    atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
    s->capture_ret_multi[0] = 0;
    atomic_store_explicit(&s->capture_ret_multi_ready, 0, memory_order_release);
    g_dh_thunk_post[slot] = 0;
    g_dh_thunk_orig[slot] = (void *)method_getImplementation(m);
    dh_prepare_slot_options(slot);
    atomic_store_explicit(&g_slot_published[slot], 1, memory_order_release);
    atomic_store_explicit(&s->enabled, 1, memory_order_release);
    method_setImplementation(m, dh_slot_imp(slot));
    pthread_mutex_unlock(&g_install_lock);
    return slot;
}

// ---- 内联 hook (Dobby) ----
// 复用同一张 thunk 表：DobbyHook 把目标函数序言改跳到 thunk[slot]，thunk 记录后尾调用
// DobbyHook 返回的原函数蹦床。参数寄存器/栈保持原样，所以对目标透明（入口观测）。

static BOOL dh_addr_is_executable(uint64_t addr) {return dh_vm_address_executable(addr);}

static void *dh_resolve_inline_target(const char *module, const char *symbol,
                                      uint64_t addr, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (addr) {
        if (!dh_addr_is_executable(addr)) {
            if (err) snprintf(err, errsz, "addr 0x%llx is not in an executable mapping",
                              (unsigned long long)addr);
            return NULL;
        }
        return (void *)(uintptr_t)addr;
    }
    if (!symbol || !symbol[0]) {
        if (err) snprintf(err, errsz, "symbol or addr required");
        return NULL;
    }
    void *handle = NULL;
    if (module && module[0]) {
        const char *prefixes[3] = { "", "/var/jb/usr/lib/", "/usr/lib/" };
        char path[512];
        for (int i = 0; i < 3 && !handle; i++) {
            snprintf(path, sizeof(path), "%s%s", prefixes[i], module);
            handle = dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
            if (!handle) handle = dlopen(path, RTLD_LAZY);
        }
        if (!handle && err) snprintf(err, errsz, "dlopen(%s) failed: %s", module,
                                     dlerror() ?: "unknown");
    } else {
        handle = dlopen(NULL, RTLD_LAZY);
    }
    void *target = handle ? dlsym(handle, symbol) : NULL;
    if (!target) target = dlsym(RTLD_DEFAULT, symbol);
    if (!target && symbol[0] != '_') {
        char underscored[256];
        snprintf(underscored, sizeof(underscored), "_%s", symbol);
        target = dlsym(RTLD_DEFAULT, underscored);
    }
    if (!target && err) {
        snprintf(err, errsz, "symbol %s not found%s%s", symbol,
                 (module && module[0]) ? " in " : "", (module && module[0]) ? module : "");
    }
    return target;
}

static int dh_save_code_bytes(void *target, uint8_t *out, size_t cap) {
    size_t want = cap < 32 ? cap : 32;
    vm_size_t copied = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)target,
                                         (vm_size_t)want, (vm_address_t)out, &copied);
    if (kr == KERN_SUCCESS && copied == want) return (int)want;
    if (want > 16) {
        copied = 0;
        kr = vm_read_overwrite(mach_task_self(), (vm_address_t)target, 16,
                               (vm_address_t)out, &copied);
        if (kr == KERN_SUCCESS && copied == 16) return 16;
    }
    return 0;
}

int dh_thunk_install_inline(const char *module, const char *symbol, uint64_t addr,
                            const char *label, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (!DH_THUNK_ARM64) {
        if (err) snprintf(err, errsz, "inline hook is only supported on arm64/arm64e");
        return -4;
    }
    // 处理器在命中瞬间会分配 Foundation 对象（事件、字符串、栈符号化）。
    // hook 分配器本身会递归进同一分配器，在 malloc 序言/原函数蹦床尚未完成时重入，
    // 实测会直接把宿主打死（engine_shell 在 hook malloc 后立刻退出）。这里显式拒绝。
    if (symbol && symbol[0]) {
        static const char *unsafe_syms[] = {
            "malloc", "calloc", "realloc", "free", "valloc", "posix_memalign",
            "aligned_alloc", "malloc_zone_malloc", "malloc_zone_calloc",
            "malloc_zone_realloc", "malloc_zone_free",
            "objc_msgSend", "_objc_msgSend", "objc_retain", "objc_release",
            NULL
        };
        for (int i = 0; unsafe_syms[i]; i++) {
            if (strcmp(symbol, unsafe_syms[i]) == 0) {
                if (err) snprintf(err, errsz,
                    "refusing to inline-hook allocator/runtime symbol '%s': the hit handler allocates, "
                    "so hooking allocation itself recurses before the original prologue completes and kills the process. "
                    "Hook the caller/algorithm function instead.", symbol);
                return -4;
            }
        }
    }
#if !DH_HAVE_INLINE
    if (err) snprintf(err, errsz,
                      "inline hook backend is not linked in this slice (vendor Dobby is arm64-only)");
    return -4;
#else
    void *target = dh_resolve_inline_target(module, symbol, addr, err, errsz);
    if (!target) return -2;
    target = ptrauth_strip(target, ptrauth_key_function_pointer);
    if (!dh_addr_is_executable((uint64_t)(uintptr_t)target)) {
        if (err && errsz) snprintf(err, errsz, "resolved target is not executable code");
        return -2;
    }
    Dl_info identity = {0};
    if (dladdr(target, &identity) && dh_unsafe_runtime_symbol(identity.dli_sname)) {
        if (err && errsz) snprintf(err, errsz, "refusing allocator/runtime hook by resolved address");
        return -4;
    }

    pthread_mutex_lock(&g_install_lock);
    // 同一目标不允许重复 inline hook: 旧补丁会把入口改成 thunk, 再 DobbyHook 会去 hook thunk 本身。
    for(unsigned i=0;i<g_adapter_count;i++)if(g_adapters[i].target==target) {
        if(err && errsz)snprintf(err,errsz,"typed adapter %s owns this target; restart before changing its patch",g_adapters[i].owner);
        pthread_mutex_unlock(&g_install_lock);return -5;
    }
    if(g_pending_control_kind) {
        uint64_t begin=(uint64_t)target,length=g_pending_control_kind>=DH_CONTROL_SETJMP?20:4;
        for(unsigned i=0;i<g_adapter_count;i++) {
            uint64_t prior=(uint64_t)g_adapters[i].target;
            if(begin<prior+32 && prior<begin+length) {
                if(err && errsz)snprintf(err,errsz,"native control boundary overlaps a retained typed adapter");pthread_mutex_unlock(&g_install_lock);return -5;
            }
        }
        int count=atomic_load(&g_next_slot);
        for(int i=0;i<count && i<DH_THUNK_COUNT;i++)if(g_slots[i].used && g_slots[i].kind==DH_HOOK_INLINE) {
            uint64_t prior=(uint64_t)g_slots[i].target;unsigned kind=dh_control_boundary_kind(i);
            uint64_t priorLength=kind==DH_CONTROL_ROOT || kind==DH_CONTROL_CHECKPOINT?4:32;
            if(begin<prior+priorLength && prior<begin+length) {
                if(err && errsz)snprintf(err,errsz,"native control boundary overlaps retained Inline slot %d",i);pthread_mutex_unlock(&g_install_lock);return -5;
            }
        }
        int cend = atomic_load(&g_next_control_slot);
        for (int i = DH_THUNK_COUNT; i < cend && i < DH_THUNK_TOTAL_COUNT; i++) if (g_slots[i].used && g_slots[i].kind == DH_HOOK_INLINE) {
            uint64_t prior=(uint64_t)g_slots[i].target;
            if (begin < prior + 4 && prior < begin + length) {
                if (err && errsz) snprintf(err, errsz, "native control boundary overlaps retained checkpoint slot %d", i);
                pthread_mutex_unlock(&g_install_lock); return -5;
            }
        }
    }
    int total = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
    if (total > DH_THUNK_COUNT) total = DH_THUNK_COUNT;
    for (int i = 0; i < total; i++) {
        dh_slot_t *old = &g_slots[i];
        if (old->used && !atomic_load_explicit(&old->retired, memory_order_relaxed) &&
            old->kind == DH_HOOK_INLINE && old->target == target) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz,
                "target 0x%llx is already inline-hooked at slot %d; use update_slot=%d to hot-update observation options or relaunch_app to reinstall",
                (unsigned long long)(uintptr_t)target, i, i);
            return -5;
        }
    }
    int ctotal = atomic_load_explicit(&g_next_control_slot, memory_order_relaxed);
    if (ctotal > DH_THUNK_TOTAL_COUNT) ctotal = DH_THUNK_TOTAL_COUNT;
    for (int i = DH_THUNK_COUNT; i < ctotal; i++) {
        dh_slot_t *old = &g_slots[i];
        if (old->used && old->kind == DH_HOOK_INLINE && old->target == target) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz,
                "target 0x%llx is reserved by native control checkpoint slot %d; restart target before hooking it",
                (unsigned long long)(uintptr_t)target, i);
            return -5;
        }
    }
    // 同一目标 hard-unhook 后再次安装: 复用原槽位和原 Dobby 蹦床, 重新写回 patched 字节。
    // 不调用 DobbyHook(它会因内部 closure 表已有该地址而拒绝), 也不回收槽位给别的目标。
    for (int i = total - 1; i >= 0; i--) {
        dh_slot_t *old = &g_slots[i];
        if (!old->used || old->kind != DH_HOOK_INLINE || old->target != target) continue;
        if (!atomic_load_explicit(&old->retired, memory_order_relaxed)) continue;
        if (old->saved_len <= 0 || old->patched_len != old->saved_len) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz,
                "slot %d was hard-unhooked but has no reusable patch image; restart the process to hook 0x%llx again",
                i, (unsigned long long)(uintptr_t)target);
            return -5;
        }
        uint8_t cur[32];
        int curlen = dh_save_code_bytes(target, cur, sizeof(cur));
        if (curlen < old->saved_len ||
            memcmp(cur, old->saved, (size_t)old->saved_len) != 0) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz,
                "target 0x%llx was hard-unhooked but its entry bytes changed since then; refusing to re-hook (a stale hook or another patch owns it)",
                (unsigned long long)(uintptr_t)target);
            return -5;
        }
        pthread_mutex_unlock(&g_install_lock);
        if (err) snprintf(err, errsz, "retired inline configurations are immutable; restart the target before installing again");
        return -5;
    }
    BOOL useControlPool = (g_pending_control_kind == DH_CONTROL_CHECKPOINT);
    int slot = useControlPool ? dh_alloc_control_slot() : dh_alloc_slot();
    if (slot < 0) {
        pthread_mutex_unlock(&g_install_lock);
        if (err) snprintf(err, errsz, "%s exhausted (capacity %d)",
                          useControlPool ? "control checkpoint slots" : "hook slots",
                          useControlPool ? DH_THUNK_CONTROL_COUNT : DH_THUNK_COUNT);
        return -1;
    }
    dh_slot_t *s = &g_slots[slot];
    memset(s, 0, sizeof(*s));
    if (label && label[0]) {
        snprintf(s->name, sizeof(s->name), "%s", label);
    } else if (symbol && symbol[0] && module && module[0]) {
        snprintf(s->name, sizeof(s->name), "%s!%s", module, symbol);
    } else if (symbol && symbol[0]) {
        snprintf(s->name, sizeof(s->name), "%s", symbol);
    } else {
        snprintf(s->name, sizeof(s->name), "0x%llx", (unsigned long long)(uintptr_t)target);
    }
    s->kind = DH_HOOK_INLINE;
    s->used = 1;
    s->target = target;
    s->saved_len = dh_save_code_bytes(target, s->saved, sizeof(s->saved));
    atomic_store_explicit(&s->retired, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_ptr_arg, -1, memory_order_relaxed);
    atomic_store_explicit(&s->capture_return, 0, memory_order_relaxed);
    atomic_store_explicit(&s->capture_after, 0, memory_order_relaxed);
    s->capture_multi[0] = '\0';
    atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
    s->capture_ret_multi[0] = 0;
    atomic_store_explicit(&s->capture_ret_multi_ready, 0, memory_order_release);
    g_dh_thunk_post[slot] = 0;
    g_dh_thunk_orig[slot] = NULL;
    atomic_store_explicit(&s->enabled, 0, memory_order_release);

    dh_prepare_slot_options(slot);

    if(g_pending_control_kind && !dh_control_publish(slot,(uint64_t)target,g_pending_control_kind,s->saved,(unsigned)s->saved_len)) {
        s->used=0;pthread_mutex_unlock(&g_install_lock);
        if(err && errsz)snprintf(err,errsz,"native control boundary publication failed before activation");return -4;
    }
    int nearBoundary=g_pending_control_kind==DH_CONTROL_ROOT || g_pending_control_kind==DH_CONTROL_CHECKPOINT;
    int forcedBreakpoint=nearBoundary && dh_control_breakpoint_forced();char breakpointReason[256]={0};
    int rc = forcedBreakpoint?-1:(nearBoundary?DobbyHookWithContextNear:DobbyHookWithContext)(target, (uint8_t *)dh_slot_addr(slot)+4,
                       (void **)&g_dh_thunk_orig[slot]);
    if(nearBoundary && rc!=0 && !g_dh_thunk_orig[slot] && dh_control_breakpoint_prepare(breakpointReason,sizeof(breakpointReason)))
        rc=DobbyHookWithContextBreakpoint(target,(uint8_t *)dh_slot_addr(slot)+4,(void **)&g_dh_thunk_orig[slot]);
    if (g_dh_thunk_orig[slot])
        __atomic_store_n(&g_dh_thunk_orig[slot], ptrauth_strip(g_dh_thunk_orig[slot], ptrauth_key_function_pointer), __ATOMIC_RELEASE);
    if (rc != 0 || g_dh_thunk_orig[slot] == NULL) {
        if (g_dh_thunk_orig[slot]) {
            // 后端已发布 original，不能证明没有在途跳转；失败槽位也不能复用。
            atomic_store(&g_slot_published[slot],1);
            pthread_mutex_unlock(&g_install_lock);
            if (err && errsz) snprintf(err,errsz,"Dobby activation failed after original publication; disabled slot %d retained, restart target",slot);
            return -4;
        }
        s->used = 0;
        if(g_pending_control_kind)dh_control_unpublish(slot);
        s->name[0] = '\0';
        s->capture_multi[0] = '\0';
        atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
        s->target = NULL;
        s->saved_len = 0;
        s->patched_len = 0;
        int last = slot + 1;
        if (useControlPool) {
            atomic_compare_exchange_strong_explicit(&g_next_control_slot, &last, slot,
                                                    memory_order_relaxed, memory_order_relaxed);
        } else {
            atomic_compare_exchange_strong_explicit(&g_next_slot, &last, slot,
                                                    memory_order_relaxed, memory_order_relaxed);
        }
        pthread_mutex_unlock(&g_install_lock);
        const char *nearReason=nearBoundary?DobbyNearContextLastError():"";
        if (err) snprintf(err, errsz, "DobbyHook(0x%llx) failed: rc=%d orig=%p%s%s%s%s",
                          (unsigned long long)(uintptr_t)target, rc, g_dh_thunk_orig[slot],
                          nearReason && nearReason[0]?"; ":"",nearReason?:"",
                          breakpointReason[0]?"; ":"",breakpointReason);
        return -4;
    }
    s->patched_len = dh_save_code_bytes(target, s->patched, sizeof(s->patched));
    atomic_store_explicit(&g_slot_published[slot], 1, memory_order_release);
    atomic_store_explicit(&s->enabled, !g_pending_control_kind || g_pending_control_kind==DH_CONTROL_ROOT, memory_order_release);
    pthread_mutex_unlock(&g_install_lock);
    return slot;
#endif
}

const char *dh_thunk_inline_backend(void) {
#if DH_HAVE_INLINE
    return "dobby";
#else
    return "unavailable(not-linked)";
#endif
}

int dh_thunk_install_native_boundary(uint64_t address,unsigned kind,const dh_hook_options *options,const char *label,char *error,size_t size) {
    if(kind<DH_CONTROL_ROOT || kind>DH_CONTROL_LONGJMP || !options ||
       (kind==DH_CONTROL_ROOT && (!options->abi_declared || !options->capture_return))) {
        if(error && size)snprintf(error,size,"control root requires an explicit fixed GPR ABI and return capture");return -6;
    }
    address=(uint64_t)ptrauth_strip((void *)address,ptrauth_key_function_pointer);
    pthread_mutex_lock(&g_install_lock);
    int ranges[2][2] = {
        {0, MIN(atomic_load(&g_next_slot), DH_THUNK_COUNT)},
        {DH_THUNK_COUNT, MIN(atomic_load(&g_next_control_slot), DH_THUNK_TOTAL_COUNT)},
    };
    for (int r = 0; r < 2; r++) {
        for (int i = ranges[r][0]; i < ranges[r][1]; i++) if (g_slots[i].used && g_slots[i].kind == DH_HOOK_INLINE && (uint64_t)g_slots[i].target == address) {
            int same=dh_control_boundary_kind(i)==kind && atomic_load(&g_slot_published[i]) &&
                !atomic_load(&g_slots[i].retired) && !memcmp(&g_slot_options[i],options,sizeof(*options));
            pthread_mutex_unlock(&g_install_lock);
            if(!same && error && size)snprintf(error,size,"target is already reserved by a different immutable Inline configuration");return same?i:-5;
        }
    }
    pthread_mutex_unlock(&g_install_lock);
    unsigned prior=g_pending_control_kind;g_pending_control_kind=kind;
    int slot=dh_thunk_install_configured(DH_HOOK_INLINE,NULL,NULL,address,0,label,options,error,size);
    g_pending_control_kind=prior;return slot;
}
int dh_thunk_control_enabled(unsigned slot) {
    return slot<DH_THUNK_COUNT && dh_control_boundary_kind(slot)==DH_CONTROL_ROOT && atomic_load_explicit(&g_slots[slot].enabled,memory_order_acquire) && atomic_load_explicit(&g_slot_published[slot],memory_order_acquire);
}
unsigned dh_thunk_opaque_inline_ranges(dh_thunk_code_range *out,unsigned capacity) {
    unsigned total=0;pthread_mutex_lock(&g_install_lock);int count=atomic_load(&g_next_slot);
    for(int i=0;i<count && i<DH_THUNK_COUNT;i++)if(g_slots[i].used && g_slots[i].kind==DH_HOOK_INLINE) {
        unsigned kind=dh_control_boundary_kind(i);if(kind==DH_CONTROL_ROOT || kind==DH_CONTROL_CHECKPOINT)continue;
        uint64_t target=(uint64_t)g_slots[i].target;if(total<capacity)out[total]=(dh_thunk_code_range){target,target+32};total++;
    }
    for(unsigned i=0;i<g_adapter_count;i++) {
        uint64_t target=(uint64_t)g_adapters[i].target;if(total<capacity)out[total]=(dh_thunk_code_range){target,target+32};total++;
    }
    pthread_mutex_unlock(&g_install_lock);return total;
}

DHCallContext dh_thunk_detach_control(unsigned slot,uint64_t token,const DHCallContext *snapshot) {
    DHCallContext call={.id=token};if(slot>=DH_THUNK_COUNT)return call;
    atomic_fetch_sub_explicit(&g_slot_inflight[slot],1,memory_order_relaxed);call=dh_call_end(token);
    if(!call.tracked && snapshot && snapshot->id==token)call=*snapshot;return call;
}
void dh_thunk_emit_control_abort(const DHFlowDetachedGuard *g,const char *reason,uint64_t thread,uint64_t when,unsigned observation) {
    if(!g || g->slot>=DH_THUNK_COUNT || !g->token || g->token>>63)return;
    int saved=dh_in_hook;dh_in_hook=1;
    @autoreleasepool {
        DHLogEntry *e=[DHLogEntry new];e.category=DHCategoryOther;e.algorithm=@"hook-state";e.operation=@(g_slots[g->slot].name);e.threadId=thread;
        NSString *phase=observation==4?@"unresolved":@"aborted";
        NSMutableDictionary *context=[dh_function_context(e,(int)g->slot,g->call,phase) mutableCopy];
        context[@"pairing"]=phase;context[@"emittedNs"]=context[@"monotonicNs"]?:@"";context[@"monotonicNs"]=[NSString stringWithFormat:@"%llu",when];e.eventContext=context;
        NSString *detection=observation==1?@"public personality INSTALL_CONTEXT beyond the owned root":observation==2?@"observed longjmp entry to an environment outside the owned root":observation==4?@"control capture unavailable; original continues natively":observation==5?@"asynchronous longjmp request escaped an executing VM; continuation unexpanded":@"observed longjmp entry; destination environment unobserved";
        e.eventPayload=@{@"reason":@(reason),@"returnValue":@{@"available":@NO},@"detection":detection,@"deferredEmission":@YES};
        [[DHLogStore shared] append:e];
    }
    dh_in_hook=saved;
}

int dh_thunk_install_adapter(uint64_t address,void *replacement,void **original,const char *owner,const char *signature,char *error,size_t error_size) {
    if(error && error_size)error[0]=0;
#if !DH_HAVE_INLINE || !DH_THUNK_ARM64
    if(error && error_size)snprintf(error,error_size,"typed Inline adapter backend is not linked for this architecture");return -4;
#else
    void *target=ptrauth_strip((void *)(uintptr_t)address,ptrauth_key_function_pointer);
    replacement=ptrauth_strip(replacement,ptrauth_key_function_pointer);
    Dl_info own={0},relay={0},origin={0};dladdr((void *)dh_thunk_install_adapter,&own);dladdr(replacement,&relay);dladdr(target,&origin);
    if(!target || !replacement || !original || !owner || !*owner || !signature || !*signature ||
       strlen(owner)>=80 || strlen(signature)>=80 || !own.dli_fbase || !relay.dli_fbase || relay.dli_fbase!=own.dli_fbase ||
       dh_unsafe_runtime_symbol(origin.dli_sname) || !dh_addr_is_executable((uint64_t)target) || !dh_addr_is_executable((uint64_t)replacement)) {
        if(error && error_size)snprintf(error,error_size,"invalid typed adapter target, relay, ownership or signature declaration");return -2;
    }
    pthread_mutex_lock(&g_install_lock);
    for(unsigned i=0;i<g_adapter_count;i++)if(g_adapters[i].target==target) {
        DHNativeAdapter *old=&g_adapters[i];int same=old->ready && old->replacement==replacement && old->original==original && !strcmp(old->owner,owner) && !strcmp(old->signature,signature);
        if(!same && error && error_size)snprintf(error,error_size,"typed target already reserved; restart before changing its immutable adapter");
        pthread_mutex_unlock(&g_install_lock);return same?(int)i:-5;
    }
    int count=atomic_load(&g_next_slot);
    for(int i=0;i<count && i<DH_THUNK_COUNT;i++)if(g_slots[i].used && g_slots[i].kind==DH_HOOK_INLINE && g_slots[i].target==target) {
        if(error && error_size)snprintf(error,error_size,"dynamic Inline slot %d already owns this target",i);pthread_mutex_unlock(&g_install_lock);return -5;
    }
    if(g_adapter_count==DH_NATIVE_ADAPTERS){if(error && error_size)snprintf(error,error_size,"typed adapter capacity exhausted");pthread_mutex_unlock(&g_install_lock);return -1;}
    unsigned index=g_adapter_count++;DHNativeAdapter *entry=&g_adapters[index];entry->target=target;entry->replacement=replacement;entry->original=original;
    strlcpy(entry->owner,owner,sizeof(entry->owner));strlcpy(entry->signature,signature,sizeof(entry->signature));
    // Existing pinned Dobby publishes signed original with release ordering
    // before routing Active. Keep even failed publication reserved forever.
    int status=DobbyHook(target,replacement,original);entry->ready=status==0 && __atomic_load_n(original,__ATOMIC_ACQUIRE)!=NULL;
    if(!entry->ready && error && error_size)snprintf(error,error_size,"typed Dobby activation failed; reservation retained until restart (status %d)",status);
    pthread_mutex_unlock(&g_install_lock);return entry->ready?(int)index:-4;
#endif
}
NSDictionary *dh_thunk_adapter_metadata(int index) {
    pthread_mutex_lock(&g_install_lock);if(index<0 || (unsigned)index>=g_adapter_count){pthread_mutex_unlock(&g_install_lock);return nil;}
    DHNativeAdapter entry=g_adapters[index];pthread_mutex_unlock(&g_install_lock);
    return @{@"adapterId":@(index),@"owner":@(entry.owner),@"signature":@(entry.signature),@"ready":@(entry.ready),
        @"targetIdentity":DHTargetIdentity(entry.target),@"patchRetainedUntilRestart":@YES};
}
int dh_thunk_install_method_adapters(const dh_method_adapter_spec *specs,unsigned count,char *error,size_t error_size) {
    if(error && error_size)error[0]=0;if(!specs || !count || count>8)return -2;
    Dl_info own={0};dladdr((void *)dh_thunk_install_method_adapters,&own);
    for(unsigned i=0;i<count;i++) {
        const dh_method_adapter_spec *s=&specs[i];Dl_info relay={0};void *code=ptrauth_strip(s->replacement,ptrauth_key_function_pointer);dladdr(code,&relay);
        if(!s->method || !s->original || !s->owner || !*s->owner || strlen(s->owner)>=80 || !own.dli_fbase || relay.dli_fbase!=own.dli_fbase || !dh_addr_is_executable((uint64_t)code)) {
            if(error && error_size)snprintf(error,error_size,"invalid typed method adapter %u",i);return -2;
        }
        for(unsigned j=0;j<i;j++)if(specs[j].method==s->method){if(error && error_size)snprintf(error,error_size,"duplicate Method in typed adapter batch");return -2;}
    }
    pthread_mutex_lock(&g_install_lock);unsigned required=0;int total=atomic_load(&g_next_slot);
    for(unsigned i=0;i<count;i++) {
        const dh_method_adapter_spec *s=&specs[i];BOOL existing=NO;
        for(int k=0;k<total && k<DH_THUNK_COUNT;k++)if(g_slots[k].used && g_slots[k].kind==DH_HOOK_METHOD && g_slots[k].method==(void *)s->method) {
            if(error && error_size)snprintf(error,error_size,"dynamic Method slot %d already owns typed adapter target",k);pthread_mutex_unlock(&g_install_lock);return -5;
        }
        for(unsigned k=0;k<g_method_adapter_count;k++)if(g_method_adapters[k].method==s->method) {
            DHMethodAdapter *old=&g_method_adapters[k];existing=YES;
            if(ptrauth_strip(old->replacement,ptrauth_key_function_pointer)!=ptrauth_strip(s->replacement,ptrauth_key_function_pointer) || old->original!=s->original || strcmp(old->owner,s->owner)) {
                if(error && error_size)snprintf(error,error_size,"typed Method target reserved by %s",old->owner);pthread_mutex_unlock(&g_install_lock);return -5;
            }
        }
        if(!existing)required++;
    }
    if(g_method_adapter_count+required>DH_METHOD_ADAPTERS){if(error && error_size)snprintf(error,error_size,"typed Method adapter capacity exhausted");pthread_mutex_unlock(&g_install_lock);return -1;}
    // The full IDH-owned batch passes before any IMP is changed. Other plugins'
    // independent objc runtime writes are outside this transaction.
    for(unsigned i=0;i<count;i++) {
        const dh_method_adapter_spec *s=&specs[i];BOOL existing=NO;
        for(unsigned k=0;k<g_method_adapter_count;k++)if(g_method_adapters[k].method==s->method){existing=YES;break;}
        if(existing)continue;
        DHMethodAdapter *entry=&g_method_adapters[g_method_adapter_count++];entry->method=s->method;entry->replacement=s->replacement;entry->original=s->original;strlcpy(entry->owner,s->owner,sizeof(entry->owner));
        void *original=(void *)method_getImplementation(s->method);__atomic_store_n(s->original,original,__ATOMIC_RELEASE);
        IMP replacement=(IMP)ptrauth_sign_unauthenticated(ptrauth_strip(s->replacement,ptrauth_key_function_pointer),ptrauth_key_function_pointer,0);
        method_setImplementation(s->method,replacement);
    }
    pthread_mutex_unlock(&g_install_lock);return 0;
}

int dh_thunk_set_describe(int slot, int on) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;   // import hook 走「可打印 C 字符串」判定, method hook 走对象反引用
    atomic_store_explicit(&s->describe_args, on ? 1 : 0, memory_order_relaxed);
    return 0;
}

int dh_thunk_set_capture(int slot, int ptr_arg, int len_arg, int max_bytes) {    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;
    if (ptr_arg < 0) {   // 关闭捕获
        atomic_store_explicit(&s->capture_ptr_arg, -1, memory_order_release);
        return 0;
    }
    if (ptr_arg > 8 || len_arg < -1 || len_arg > 8) return -1;
    if (max_bytes < 1 || max_bytes > DH_THUNK_CAPTURE_MAX) return -1;
    // 先发布长度/上限, 最后用 release 发布 ptr_arg —— handler 用 acquire 读 ptr_arg,
    // 保证它看到 ptr_arg>=0 时另外两个字段一定已是本次配置。
    atomic_store_explicit(&s->capture_len_arg, len_arg, memory_order_relaxed);
    atomic_store_explicit(&s->capture_max_bytes, max_bytes, memory_order_relaxed);
    atomic_store_explicit(&s->capture_ptr_arg, ptr_arg, memory_order_release);
    return 0;
}

int dh_thunk_update_capture_max_bytes(int slot, int max_bytes, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (slot < 0 || slot >= DH_THUNK_COUNT) {
        if (err && errsz) snprintf(err, errsz, "slot %d out of range (0..%d)", slot, DH_THUNK_COUNT - 1);
        return -1;
    }
    if (max_bytes < 1 || max_bytes > DH_THUNK_CAPTURE_MAX) {
        if (err && errsz) snprintf(err, errsz, "max_bytes %d out of range (1..%d)", max_bytes, DH_THUNK_CAPTURE_MAX);
        return -2;
    }
    dh_slot_t *s = &g_slots[slot];
    if (!s->used || atomic_load_explicit(&s->retired, memory_order_acquire)) {
        if (err && errsz) snprintf(err, errsz, "slot %d is not an active hook", slot);
        return -1;
    }
    int ptrArg = atomic_load_explicit(&s->capture_ptr_arg, memory_order_acquire);
    if (ptrArg < 0) {
        if (err && errsz) snprintf(err, errsz, "slot %d was installed without capture_memory; cannot hot-adjust max_bytes", slot);
        return -3;
    }
    int prev = atomic_exchange_explicit(&s->capture_max_bytes, max_bytes, memory_order_acq_rel);
    g_slot_options[slot].max_bytes = max_bytes;
    return prev > 0 ? prev : 256;
}

int dh_thunk_hot_update(int slot, const dh_hook_hot_update *upd, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (!upd) {
        if (err && errsz) snprintf(err, errsz, "missing update payload");
        return -2;
    }
    if (slot < 0 || slot >= DH_THUNK_COUNT) {
        if (err && errsz) snprintf(err, errsz, "slot %d out of range (0..%d)", slot, DH_THUNK_COUNT - 1);
        return -1;
    }
    pthread_mutex_lock(&g_install_lock);
    dh_slot_t *s = &g_slots[slot];
    if (!s->used || atomic_load_explicit(&s->retired, memory_order_acquire)) {
        pthread_mutex_unlock(&g_install_lock);
        if (err && errsz) snprintf(err, errsz, "slot %d is not an active hook", slot);
        return -1;
    }
    if (upd->has_max_bytes) {
        if (upd->max_bytes < 1 || upd->max_bytes > DH_THUNK_CAPTURE_MAX) {
            pthread_mutex_unlock(&g_install_lock);
            if (err && errsz) snprintf(err, errsz, "max_bytes %d out of range (1..%d)", upd->max_bytes, DH_THUNK_CAPTURE_MAX);
            return -2;
        }
        if (atomic_load_explicit(&s->capture_ptr_arg, memory_order_acquire) < 0 && !upd->has_capture_multi && !s->capture_multi[0]) {
            pthread_mutex_unlock(&g_install_lock);
            if (err && errsz) snprintf(err, errsz, "slot %d was installed without capture_memory; cannot hot-adjust max_bytes", slot);
            return -3;
        }
    }
    if (upd->has_describe_max && (upd->describe_max_bytes < 1 || upd->describe_max_bytes > DH_THUNK_DESCRIBE_MAX)) {
        pthread_mutex_unlock(&g_install_lock);
        if (err && errsz) snprintf(err, errsz, "describe_max_bytes %d out of range (1..%d)", upd->describe_max_bytes, DH_THUNK_DESCRIBE_MAX);
        return -2;
    }
    if (upd->has_sample_every && (upd->sample_every < 1 || upd->sample_every > 100000)) {
        pthread_mutex_unlock(&g_install_lock);
        if (err && errsz) snprintf(err, errsz, "sample_every %u out of range (1..100000)", upd->sample_every);
        return -2;
    }
    if (upd->has_max_hits && upd->max_hits > DH_THUNK_MAX_HITS_CAP) {
        pthread_mutex_unlock(&g_install_lock);
        if (err && errsz) snprintf(err, errsz, "max_hits %llu out of range (0..%llu)", (unsigned long long)upd->max_hits, (unsigned long long)DH_THUNK_MAX_HITS_CAP);
        return -2;
    }
    if (upd->has_capture_multi) {
        char multiErr[256] = {0};
        if (dh_thunk_validate_capture_multi_detail(upd->capture_multi, 28, "capture_multi", multiErr, sizeof(multiErr))) {
            pthread_mutex_unlock(&g_install_lock);
            if (err && errsz) snprintf(err, errsz, "%s", multiErr);
            return -2;
        }
    }
    if (upd->has_max_bytes) {
        atomic_store_explicit(&s->capture_max_bytes, upd->max_bytes, memory_order_release);
        g_slot_options[slot].max_bytes = upd->max_bytes;
    }
    if (upd->has_describe_args) {
        atomic_store_explicit(&s->describe_args, upd->describe_args ? 1 : 0, memory_order_release);
        g_slot_options[slot].describe_args = upd->describe_args ? 1 : 0;
    }
    if (upd->has_describe_max) {
        atomic_store_explicit(&s->describe_max_bytes, upd->describe_max_bytes, memory_order_release);
        g_slot_options[slot].describe_max_bytes = upd->describe_max_bytes;
    }
    if (upd->has_capture_callstack) {
        int disable = upd->capture_callstack ? 0 : 1;
        atomic_store_explicit(&s->disable_callstack, disable, memory_order_release);
        g_slot_options[slot].disable_callstack = disable;
    }
    if (upd->has_sample_every) {
        atomic_store_explicit(&s->sample_every, upd->sample_every, memory_order_release);
        g_slot_options[slot].sample_every = upd->sample_every;
    }
    if (upd->has_max_hits) {
        atomic_store_explicit(&s->max_hits, upd->max_hits, memory_order_release);
        g_slot_options[slot].max_hits = upd->max_hits;
        if (atomic_load_explicit(&s->auto_paused, memory_order_acquire)) {
            atomic_store_explicit(&s->hits_baseline, atomic_load_explicit(&s->hits, memory_order_relaxed), memory_order_relaxed);
            atomic_store_explicit(&s->auto_paused, 0, memory_order_release);
        }
    }
    if (upd->has_capture_multi) {
        if (atomic_load_explicit(&s->capture_multi_ready, memory_order_acquire) == 0) {
            atomic_store_explicit(&s->capture_multi_ready, 1, memory_order_release);
        } else {
            atomic_fetch_add_explicit(&s->capture_multi_ready, 1, memory_order_acq_rel);
        }
        if (!upd->capture_multi[0]) {
            s->capture_multi[0] = 0;
        } else {
            strlcpy(s->capture_multi, upd->capture_multi, sizeof(s->capture_multi));
        }
        atomic_fetch_add_explicit(&s->capture_multi_ready, 1, memory_order_release);
    }
    if (upd->has_exclude_main_thread || upd->has_thread_name || upd->has_exclude_thread_name) {
        atomic_fetch_add_explicit(&s->thread_filter_seq, 1u, memory_order_acq_rel);
        atomic_thread_fence(memory_order_acq_rel);
        if (upd->has_exclude_main_thread) {
            int ex = upd->exclude_main_thread ? 1 : 0;
            atomic_store_explicit(&s->exclude_main_thread, ex, memory_order_relaxed);
            g_slot_options[slot].exclude_main_thread = ex;
        }
        if (upd->has_thread_name) {
            strlcpy(s->thread_name, upd->thread_name, sizeof(s->thread_name));
            strlcpy(g_slot_options[slot].thread_name, upd->thread_name, sizeof(g_slot_options[slot].thread_name));
        }
        if (upd->has_exclude_thread_name) {
            strlcpy(s->exclude_thread_name, upd->exclude_thread_name, sizeof(s->exclude_thread_name));
            strlcpy(g_slot_options[slot].exclude_thread_name, upd->exclude_thread_name, sizeof(g_slot_options[slot].exclude_thread_name));
        }
        atomic_fetch_add_explicit(&s->thread_filter_seq, 1u, memory_order_release);
    }
    if (upd->has_enabled) {
        if (upd->enabled) {
            atomic_store_explicit(&s->auto_paused, 0, memory_order_release);
            atomic_store_explicit(&s->hits_baseline, atomic_load_explicit(&s->hits, memory_order_relaxed), memory_order_relaxed);
        }
        atomic_store_explicit(&s->enabled, upd->enabled ? 1 : 0, memory_order_release);
    }
    pthread_mutex_unlock(&g_install_lock);
    return 0;
}


static void dh_thunk_sync_post(int slot);   // 统一重算 post 标记, 定义见下

int dh_thunk_set_return(int slot, int on) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;
    if (atomic_load_explicit(&s->retired, memory_order_relaxed)) return -1;
    if (on && s->kind == DH_HOOK_METHOD && (!s->method_simple_gpr || s->method_arg_count > 32)) return -1;
    // 先写槽位字段再发布汇编可见的标记位 (release), 保证 handler 看到 1 时字段已就绪。
    atomic_store_explicit(&s->capture_return, on ? 1 : 0, memory_order_relaxed);
    dh_thunk_sync_post(slot);
    return 0;
}

// capture_after=1: capture_ptr_arg 指向的是「调用之后才写好的输出缓冲」(CCHmac 的 digest 出参、
// CCCrypt 的密文出参)。这种槽位必须走 post 路径, 否则入口抓到的是未初始化内存。
int dh_thunk_set_capture_after(int slot, int on) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;
    if (atomic_load_explicit(&s->retired, memory_order_relaxed)) return -1;
    if (on && s->kind == DH_HOOK_METHOD && (!s->method_simple_gpr || s->method_arg_count > 32)) return -1;
    // 只开 after 而不配 capture_memory 是悬空语义(没有 ptr_arg 可读), 直接拒绝而不是让它静默什么都不做。
    if (on && atomic_load_explicit(&s->capture_ptr_arg, memory_order_acquire) < 0) return -2;
    atomic_store_explicit(&s->capture_after, on ? 1 : 0, memory_order_relaxed);
    // 输出缓冲只有返回后才有内容, 必须走 post 路径 —— 由 sync_post 统一决定
    dh_thunk_sync_post(slot);
    return 0;
}
// 多窗口抓取: 一次 hook 同时观察多个寄存器指向的内存。
// 一个 inline 目标只能装一个 hook，没有这个能力就只能卸了重装换寄存器；
// 而 inline 槽位分配后不回收，换一次寄存器就要重启目标进程一次。
// 纯语法校验（不改任何状态）。
// 为什么单独抽出来: 安装 hook 时槽位先分配、参数后校验。如果校验失败才去「撤销安装」,
// 就必须把目标上已经改好的跳转/IMP/GOT 全部回滚 —— 漏一步就是进程级内存安全事件
// (import 的 GOT 仍指向 thunk 而 orig 被清空 → 下一次调用直接跳 NULL)。
// 所以改成「分配槽位之前先把参数校验完」, 校验不过就根本不装。
// 返回 0 = 合法; -1 = 语法错; -2 = 超长。
static int dh_thunk_validate_capture_multi_detail(const char *spec, int max_reg,
                                                  const char *field, char *reason, size_t reason_len) {
    if (reason && reason_len) reason[0] = '\0';
    if (!spec || !spec[0]) return 0;
    const char *label = field ?: "capture_multi";
    if (strnlen(spec, 96) >= 96) {
        if (reason && reason_len)
            snprintf(reason, reason_len, "%s spec too long (must be shorter than 96 bytes)", label);
        return -2;
    }
    const char *p = spec;
    int tokens = 0;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*p != 'x' && *p != 'X' && !(*p >= '0' && *p <= '9')) {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s syntax error near '%c': expected comma-separated xN[:bytes]", label, *p);
            return -1;
        }
        if (*p == 'x' || *p == 'X') p++;
        if (!(*p >= '0' && *p <= '9')) {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s syntax error: missing register number after 'x'", label);
            return -1;
        }
        int reg = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            reg = reg * 10 + (*p++ - '0');
            if (++digits > 3) { reg = 999; break; }
        }
        if (reg == 29 || reg == 30) {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s register x%d (FP/LR) cannot be used as a general register; allowed x0..x%d", label, reg, max_reg);
            return -1;
        }
        if (reg < 0 || reg > max_reg) {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s register x%d out of range; allowed x0..x%d", label, reg, max_reg);
            return -1;
        }
        if (*p == ':') {
            p++;
            if (!(*p >= '0' && *p <= '9')) {
                if (reason && reason_len)
                    snprintf(reason, reason_len, "%s syntax error: missing byte length after 'x%d:'", label, reg);
                return -1;
            }
            unsigned int size = 0;
            while (*p >= '0' && *p <= '9') {
                if (size > DH_THUNK_CAPTURE_MAX / 10) {
                    if (reason && reason_len)
                        snprintf(reason, reason_len, "%s length for x%d exceeds max budget (%d bytes)", label, reg, DH_THUNK_CAPTURE_MAX);
                    return -1;
                }
                size = size * 10 + (unsigned int)(*p++ - '0');
                if (size > DH_THUNK_CAPTURE_MAX) {
                    if (reason && reason_len)
                        snprintf(reason, reason_len, "%s length %u for x%d exceeds max budget (1..%d bytes)", label, size, reg, DH_THUNK_CAPTURE_MAX);
                    return -1;
                }
            }
            if (!size) {
                if (reason && reason_len)
                    snprintf(reason, reason_len, "%s length for x%d must be >= 1 byte (1..%d)", label, reg, DH_THUNK_CAPTURE_MAX);
                return -1;
            }
        }
        if (*p && *p != ',' && *p != ' ') {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s syntax error near '%c' after x%d: expected ',' or ':bytes'", label, *p, reg);
            return -1;
        }
        tokens++;
        if (tokens > 9) {
            if (reason && reason_len)
                snprintf(reason, reason_len, "%s window count exceeds limit (max 9 windows)", label);
            return -1;
        }
    }
    if (tokens == 0) {
        if (reason && reason_len)
            snprintf(reason, reason_len, "%s syntax error: no register windows found", label);
        return -1;
    }
    return 0;
}

int dh_thunk_validate_capture_multi(const char *spec) {
    return dh_thunk_validate_capture_multi_detail(spec, 28, "capture_multi", NULL, 0);
}

// 统一重算 post 标记: 三个能力(capture_return / capture_after / capture_ret_multi)
// 都需要 post 路径(多留一层栈帧到原函数返回)。任一开着就必须走 post, 全关才恢复尾调用。
// 为什么必须集中算: 各 setter 单独置位会导致「关掉 A 却把 B 需要的 post 也关了」,
// 或者「关掉 ret_multi 后 post 永久留着」—— 后者会让槽位再也回不到尾调用,
// 而 inline 槽位不回收, 用户只能重启目标进程。
static void dh_thunk_sync_post(int slot) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return;
    dh_slot_t *s = &g_slots[slot];
    // ret_multi 的「是否有效」看串本身, 不看版本号: 版本号是单调计数器,
    // 清空后也不会回到 0(避免 ABA), 所以 != 0 只说明「设过」而不是「现在开着」。
    int retOn = atomic_load_explicit(&s->capture_ret_multi_ready, memory_order_acquire) != 0
             && s->capture_ret_multi[0] != 0;
    int need = atomic_load_explicit(&s->capture_return, memory_order_relaxed)
            || atomic_load_explicit(&s->capture_after, memory_order_relaxed)
            || retOn
            || g_slot_options[slot].has_override_return;
    g_dh_thunk_post[slot] = need ? 1 : 0;
}

int dh_thunk_set_capture_multi(int slot, const char *spec) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;
    int v = dh_thunk_validate_capture_multi(spec);
    if (v != 0) return v;
    if (!spec || !spec[0]) {
        atomic_store_explicit(&s->capture_multi_ready, 0, memory_order_release);
        s->capture_multi[0] = 0;
        return 0;
    }
    // 用 seqlock 语义而不是 check-then-act: 写端把 ready 从 1 推到 2 (写作中),
    // 拷完再推到 1; 读端读两次 ready, 前后都是 1 且相等才认为读到的是完整串。
    // 原来的「清 0 → 写 → 置 1」在「读端已看到 1、正要去读」时挡不住撕裂。
    // 版本号语义: 写端每次 +2 (稳定值恒为偶数, 写作中为奇数)。
    // 只比较「值是否相同」检测不到同值重写(1→2→1 读端首尾都是 1), 用递增版本号才行。
    atomic_fetch_add_explicit(&s->capture_multi_ready, 1, memory_order_acq_rel);
    strlcpy(s->capture_multi, spec, sizeof(s->capture_multi));
    atomic_fetch_add_explicit(&s->capture_multi_ready, 1, memory_order_release);
    return 0;
}

// 返回值寄存器的多窗口 (post 路径)。用于「函数返回 (status, buffer)」这种 ABI:
// 缓冲在返回后可能立刻被释放, 只能在这里读。
//
// 只接受 x0/x1: AAPCS64 只有这两个寄存器承载整数/指针返回值。post 路径把返回的
// x0/x1 写回快照, 但 x2..x8 仍是**入口**值 —— 允许它们会让 `ret x5 = ...` 这种
// 把入参渲染成返回值的误导性证据出现在 detail 里。
static int dh_validate_ret_regs(const char *spec) {
    if (!spec) return 0;
    const char *p = spec;
    while (*p) {
        while (*p == ' ' || *p == ',') p++;
        if (!*p) break;
        if (*p == 'x' || *p == 'X') p++;
        if (*p != '0' && *p != '1') return -1;    // 只有 x0/x1 是返回值
        p++;
        if (*p == ':') {
            p++;
            if (!(*p >= '0' && *p <= '9')) return -1;
            while (*p >= '0' && *p <= '9') p++;
        }
        if (*p && *p != ',' && *p != ' ') return -1;
    }
    return 0;
}

int dh_thunk_validate_capture_ret_multi(const char *spec) {
    int result = dh_thunk_validate_capture_multi(spec);
    return result ? result : dh_validate_ret_regs(spec);
}

int dh_thunk_set_capture_ret_multi(int slot, const char *spec) {
    if (slot < 0 || slot >= DH_THUNK_COUNT) return -1;
    dh_slot_t *s = &g_slots[slot];
    if (!s->used) return -1;
    if (atomic_load_explicit(&g_slot_published[slot], memory_order_acquire)) return -3;
    if (spec && spec[0] && s->kind == DH_HOOK_METHOD &&
        (!s->method_simple_gpr || s->method_arg_count > 32)) return -1;
    int v = dh_thunk_validate_capture_multi(spec);
    if (v != 0) return v;
    v = dh_validate_ret_regs(spec);
    if (v != 0) return v;
    if (!spec || !spec[0]) {
        // 清空也要保持版本号单调: 直接把 ready 按回 0 会造出 2 → 0 → 2 的 ABA,
        // 读端首尾都读到 2 会判定一致, 可能用一条撕裂的规格。
        // 所以清空 = 再推进两次, 并把「是否有效」交给 ret_multi[0] == 0 判断。
        atomic_fetch_add_explicit(&s->capture_ret_multi_ready, 1, memory_order_acq_rel);
        s->capture_ret_multi[0] = 0;
        atomic_fetch_add_explicit(&s->capture_ret_multi_ready, 1, memory_order_release);
        dh_thunk_sync_post(slot);
        return 0;
    }
    atomic_fetch_add_explicit(&s->capture_ret_multi_ready, 1, memory_order_acq_rel);
    strlcpy(s->capture_ret_multi, spec, sizeof(s->capture_ret_multi));
    atomic_fetch_add_explicit(&s->capture_ret_multi_ready, 1, memory_order_release);
    dh_thunk_sync_post(slot);
    return 0;
}

int dh_thunk_disable(int slot) {
    if (slot < 0 || slot >= DH_THUNK_COUNT || !g_slots[slot].used) return -1;
    atomic_store_explicit(&g_slots[slot].enabled, 0, memory_order_release);
    return 0;
}

int dh_thunk_uninstall(int slot, int hard, char *err, size_t errsz) {
    if (err && errsz) err[0] = '\0';
    if (slot < 0 || slot >= DH_THUNK_COUNT || !g_slots[slot].used) {
        if (err) snprintf(err, errsz, "slot %d is not an active hook", slot);
        return -1;
    }
    pthread_mutex_lock(&g_install_lock);
    dh_slot_t *s = &g_slots[slot];
    if (!hard) {   // 软停: 停止记录, patch 保留
        atomic_store_explicit(&s->enabled, 0, memory_order_release);
        pthread_mutex_unlock(&g_install_lock);
        return 0;
    }
    if (atomic_load_explicit(&s->retired, memory_order_relaxed)) {
        pthread_mutex_unlock(&g_install_lock);
        if (err) snprintf(err, errsz, "slot %d is already hard-unhooked (retired)", slot);
        return 0;
    }
    if (s->kind == DH_HOOK_INLINE) {
        pthread_mutex_unlock(&g_install_lock);
        if (err) snprintf(err, errsz, "hard inline unhook requires thread quiescence (hard_unhook_supported=false); state unchanged, use soft unhook and call relaunch_app to completely clear");
        return -5;
    }
    if (s->kind == DH_HOOK_METHOD) {
        Method m = (Method)s->method;
        IMP orig = (IMP)g_dh_thunk_orig[slot];
        if (!m || !orig) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz, "slot %d has no original IMP", slot);
            return -5;
        }
        if (ptrauth_strip((void *)method_getImplementation(m), ptrauth_key_function_pointer) !=
            ptrauth_strip(dh_slot_addr(slot), ptrauth_key_function_pointer)) {
            pthread_mutex_unlock(&g_install_lock);
            if (err) snprintf(err, errsz, "method IMP is owned by another patch; refusing to overwrite it");
            return -5;
        }
        atomic_store_explicit(&s->enabled, 0, memory_order_release);
        method_setImplementation(m, orig);
        atomic_store_explicit(&s->retired, 1, memory_order_release);
        pthread_mutex_unlock(&g_install_lock);
        return 0;
    }
    pthread_mutex_unlock(&g_install_lock);
    if (err) snprintf(err, errsz,
        "hard unhook is not supported for fishhook import hooks; use soft unhook");
    return -5;
}

int dh_thunk_list(dh_hook_info *out, int max) {
    int total = atomic_load_explicit(&g_next_slot, memory_order_relaxed);
    if (total > DH_THUNK_COUNT) total = DH_THUNK_COUNT;
    int n = 0;
    for (int i = 0; i < total && n < max; i++) {
        if (!g_slots[i].used) continue;
        out[n].slot    = i;
        out[n].enabled = atomic_load_explicit(&g_slots[i].enabled, memory_order_relaxed);
        out[n].retired = atomic_load_explicit(&g_slots[i].retired, memory_order_relaxed);
        out[n].kind    = g_slots[i].kind;
        uint64_t totalHits = atomic_load_explicit(&g_slots[i].hits, memory_order_relaxed);
        uint64_t baseHits  = atomic_load_explicit(&g_slots[i].hits_baseline, memory_order_relaxed);
        out[n].hits    = totalHits;
        out[n].hits_since_install = totalHits >= baseHits ? (totalHits - baseHits) : totalHits;
        out[n].filtered_hits = atomic_load_explicit(&g_slots[i].filtered_hits, memory_order_relaxed);
        out[n].original_imp = g_dh_thunk_orig[i]
            ? (uint64_t)(uintptr_t)ptrauth_strip(g_dh_thunk_orig[i], ptrauth_key_function_pointer) : 0;
        out[n].target_address = g_slots[i].target
            ? (uint64_t)(uintptr_t)g_slots[i].target : out[n].original_imp;
        out[n].max_hits = atomic_load_explicit(&g_slots[i].max_hits, memory_order_relaxed);
        out[n].sample_every = atomic_load_explicit(&g_slots[i].sample_every, memory_order_relaxed) ?: 1;
        out[n].auto_paused = atomic_load_explicit(&g_slots[i].auto_paused, memory_order_relaxed);
        out[n].risky_target = g_slots[i].risky_target;
        out[n].spill_to_file = g_slot_options[i].spill_to_file;
        out[n].capture_callstack = !atomic_load_explicit(&g_slots[i].disable_callstack, memory_order_relaxed);
        {
            int exclMain = 0;
            char incPat[64] = {0}, excPat[64] = {0};
            BOOL stable = NO;
            for (int attempt = 0; attempt < 6; attempt++) {
                unsigned seq1 = atomic_load_explicit(&g_slots[i].thread_filter_seq, memory_order_acquire);
                if (seq1 & 1u) continue;
                exclMain = atomic_load_explicit(&g_slots[i].exclude_main_thread, memory_order_relaxed);
                memcpy(incPat, g_slots[i].thread_name, sizeof(incPat));
                memcpy(excPat, g_slots[i].exclude_thread_name, sizeof(excPat));
                incPat[sizeof(incPat) - 1] = 0;
                excPat[sizeof(excPat) - 1] = 0;
                atomic_thread_fence(memory_order_acquire);
                unsigned seq2 = atomic_load_explicit(&g_slots[i].thread_filter_seq, memory_order_relaxed);
                if (seq1 == seq2) { stable = YES; break; }
            }
            out[n].exclude_main_thread = stable ? exclMain : atomic_load_explicit(&g_slots[i].exclude_main_thread, memory_order_acquire);
            if (stable) {
                strlcpy(out[n].thread_name, incPat, sizeof(out[n].thread_name));
                strlcpy(out[n].exclude_thread_name, excPat, sizeof(out[n].exclude_thread_name));
            } else {
                out[n].thread_name[0] = 0;
                out[n].exclude_thread_name[0] = 0;
            }
        }
        strlcpy(out[n].arg_contains, g_slot_options[i].arg_contains, sizeof(out[n].arg_contains));
        out[n].name    = g_slots[i].name;
        // capture_multi 必须回填: 否则 list_hooks 看不到多窗口配置, 用户没法自查是否真的生效。
        // capture_multi 回填前必须确认 ready: 否则可能报出一个用户从没设过、或写了一半的规格。
        int cmv = atomic_load_explicit(&g_slots[i].capture_multi_ready, memory_order_acquire);
        if (cmv != 0 && !(cmv & 1))
            strlcpy(out[n].capture_multi, g_slots[i].capture_multi, sizeof(out[n].capture_multi));
        else
            out[n].capture_multi[0] = 0;
        int crv = atomic_load_explicit(&g_slots[i].capture_ret_multi_ready, memory_order_acquire);
        if (crv != 0 && !(crv & 1))
            strlcpy(out[n].capture_ret_multi, g_slots[i].capture_ret_multi, sizeof(out[n].capture_ret_multi));
        else
            out[n].capture_ret_multi[0] = 0;
        out[n].capture_ptr_arg   = atomic_load_explicit(&g_slots[i].capture_ptr_arg, memory_order_acquire);
        out[n].capture_len_arg   = atomic_load_explicit(&g_slots[i].capture_len_arg, memory_order_relaxed);
        out[n].capture_max_bytes = atomic_load_explicit(&g_slots[i].capture_max_bytes, memory_order_relaxed);
        out[n].capture_return   = atomic_load_explicit(&g_slots[i].capture_return, memory_order_relaxed);
        out[n].capture_after    = atomic_load_explicit(&g_slots[i].capture_after, memory_order_relaxed);
        out[n].method_arg_count = g_slots[i].method_arg_count;
        out[n].method_simple_gpr = g_slots[i].method_simple_gpr;
        out[n].method_stack_bytes = g_slots[i].method_stack_bytes;
        n++;
    }
    return n;   // 实际写入条数 (跳过被作废的槽)
}

int dh_thunk_live_target(int slot,uint64_t *target,uint64_t *original) {
    int ok=0;pthread_mutex_lock(&g_install_lock);
    if (slot>=0 && slot<DH_THUNK_COUNT && g_slots[slot].used &&
        g_slots[slot].kind==DH_HOOK_INLINE && atomic_load(&g_slots[slot].enabled) && atomic_load(&g_slot_published[slot])) {
        *target=(uint64_t)g_slots[slot].target;*original=(uint64_t)g_dh_thunk_orig[slot];ok=1;
    }
    pthread_mutex_unlock(&g_install_lock);return ok;
}
void dh_thunk_live_post(unsigned slot,const DHCPUContext *result,const DHCPUContext *entry,uint64_t token,uint64_t original) {
    if (slot<DH_THUNK_COUNT && g_dh_thunk_post[slot])
        dh_thunk_post_handler(slot,(uint64_t *)result->x,original,entry->x[30],(uint64_t *)entry->x,token);
}
