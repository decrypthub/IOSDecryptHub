// hooks domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_thunk.h"
#import "dh_event.h"
#import "dh_call_context.h"
#import "dh_hook_selftest.h"
#import "dh_vm_map.h"
#import "../../trace/qbdi_trace.h"
#import "../../trace/qbdi_live.h"
#import "../../trace/qbdi_control_selftest.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>

// ===== 动态 hook (一期: record-only, 观测) =====
// 解析可选的 capture_memory 配置: 命中瞬间把「指针参数指向的内存」拷进事件 input。
// ptr_arg/len_arg 是寄存器位置(x0..x8; method hook 里 x0=self, x1=_cmd, x2..=参数)。
// 未提供该字段时 *ptr_arg_out = -1(不开启); 校验失败时返回 NO 并给出错误文本。
static BOOL dh_parse_capture_memory(NSDictionary *args, int *ptr_arg_out, int *len_arg_out,
                                    int *max_bytes_out, NSString **error) {
    *ptr_arg_out = -1; *len_arg_out = -1; *max_bytes_out = 0;
    id raw = args[@"capture_memory"];
    if (!raw) return YES;
    if (![raw isKindOfClass:NSDictionary.class]) {
        if (error) *error = @"capture_memory 必须是对象: {ptr_arg, len_arg, max_bytes}";
        return NO;
    }
    NSDictionary *c = raw;
    for (NSString *key in @[@"ptr_arg", @"len_arg", @"max_bytes"]) {
        id value = c[key];
        if (!value) continue;
        double number = [value isKindOfClass:NSNumber.class] ? [value doubleValue] : NAN;
        double low = [key isEqualToString:@"len_arg"] ? -1 : [key isEqualToString:@"max_bytes"] ? 1 : 0;
        double high = [key isEqualToString:@"max_bytes"] ? DH_THUNK_CAPTURE_MAX : 8;
        if (!isfinite(number) || floor(number) != number || number < low || number > high) {
            if (error) *error = [key stringByAppendingString:@" must be an integer within capture_memory bounds"];
            return NO;
        }
    }
    int ptrArg = c[@"ptr_arg"] ? [c[@"ptr_arg"] intValue] : 0;
    int lenArg = c[@"len_arg"] ? [c[@"len_arg"] intValue] : -1;
    int maxBytes = c[@"max_bytes"] ? [c[@"max_bytes"] intValue] : 256;
    if (ptrArg < 0 || ptrArg > 8 || lenArg < -1 || lenArg > 8 ||
        maxBytes < 1 || maxBytes > DH_THUNK_CAPTURE_MAX) {
        if (error) *error = [NSString stringWithFormat:
            @"capture_memory 参数越界(ptr_arg=%d, len_arg=%d, max_bytes=%d); 要求 ptr_arg 0..8, len_arg -1..8, max_bytes 1..%d",
            ptrArg, lenArg, maxBytes, DH_THUNK_CAPTURE_MAX];
        return NO;
    }
    *ptr_arg_out = ptrArg; *len_arg_out = lenArg; *max_bytes_out = maxBytes;
    return YES;
}

static NSDictionary *dh_capture_echo(int ptrArg, int lenArg, int maxBytes) {
    if (ptrArg < 0) return nil;
    return @{@"ptr_arg": @(ptrArg), @"len_arg": @(lenArg), @"max_bytes": @(maxBytes)};
}

static NSString *dh_capture_phase_note(BOOL after, int ptrArg, int lenArg, int maxBytes) {
    return [NSString stringWithFormat:@" capture_memory: x%d, len_arg=%d, cap=%d bytes; %@",
            ptrArg, lenArg, maxBytes, after
            ? @"入口不读输出缓冲，返回后按入口指针采集到 output。"
            : @"入口命中时采集到 input。"];
}

static BOOL dh_hook_options_from_args(NSDictionary *args, dh_hook_options *o, NSString **error) {
    dh_thunk_options_default(o);
    for (NSString *key in @[@"describe_args", @"capture_return", @"capture_after", @"classMethod"]) {
        id value = args[key];
        if (value && (![value isKindOfClass:NSNumber.class] || ([value doubleValue] != 0 && [value doubleValue] != 1))) {
            *error = [key stringByAppendingString:@" must be a boolean"]; return NO;
        }
    }
    o->describe_args = [args[@"describe_args"] boolValue];
    o->capture_return = [args[@"capture_return"] boolValue];
    o->capture_after = [args[@"capture_after"] boolValue];
    id maxDescVal = args[@"describe_max_bytes"] ?: args[@"preview_bytes"];
    if (maxDescVal) {
        double num = [maxDescVal isKindOfClass:NSNumber.class] ? [maxDescVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 1 || num > 16384) {
            *error = @"describe_max_bytes / preview_bytes must be an integer in 1..16384"; return NO;
        }
        o->describe_max_bytes = (int)num;
    }
    id depthVal = args[@"describe_depth"];
    if (depthVal) {
        double num = [depthVal isKindOfClass:NSNumber.class] ? [depthVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 0 || num > 3) {
            *error = @"describe_depth must be an integer in 0..3"; return NO;
        }
        o->describe_depth = (int)num;
    }
    if (args[@"post_abi"] && ![args[@"post_abi"] isEqual:@"fixed-nonvariadic"]) {
        *error = @"post_abi supports only fixed-nonvariadic"; return NO;
    }
    o->fixed_abi = [args[@"post_abi"] isEqual:@"fixed-nonvariadic"];
    if (!dh_parse_capture_memory(args, &o->ptr_arg, &o->len_arg, &o->max_bytes, error)) return NO;
    for (NSString *key in @[@"capture_multi", @"capture_ret_multi"]) {
        id value = args[key];
        if (value && (![value isKindOfClass:NSString.class] || [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= 96)) {
            *error = [key stringByAppendingString:@" must be a string shorter than 96 bytes"]; return NO;
        }
        if (value) strlcpy([key isEqualToString:@"capture_multi"] ? o->capture_multi : o->capture_ret_multi, [value UTF8String], 96);
    }
    if (args[@"abi"]) {
        NSDictionary *abi = args[@"abi"];
        if (![abi isKindOfClass:NSDictionary.class] || ![abi[@"arguments"] isKindOfClass:NSArray.class] ||
            ![abi[@"return"] isKindOfClass:NSString.class] || [abi[@"arguments"] count] > 32) {
            *error = @"abi requires arguments (0..32 fixed types) and return type"; return NO;
        }
        for (NSString *key in @[@"variadic", @"exception_unwind"]) {
            id value = abi[key];
            if (value && (![value isKindOfClass:NSNumber.class] || ([value doubleValue] != 0 && [value doubleValue] != 1))) {
                *error = [key stringByAppendingString:@" must be a boolean"]; return NO;
            }
        }
        if ([abi[@"variadic"] boolValue] || [abi[@"exception_unwind"] boolValue]) {
            *error = @"variadic/exception-unwind ABI is not supported; use opaque entry-only capture"; return NO;
        }
        NSDictionary *types = @{@"pointer": @"^", @"object": @"@", @"u64": @"Q", @"i64": @"q",
            @"u32": @"I", @"i32": @"i", @"u16": @"S", @"i16": @"s", @"u8": @"C", @"i8": @"c", @"bool": @"B", @"void": @"v"};
        NSArray *arguments = abi[@"arguments"];
        for (NSUInteger i = 0; i < arguments.count; i++) {
            NSString *type = [arguments[i] isKindOfClass:NSString.class] ? types[arguments[i]] : nil;
            if (!type || [type isEqualToString:@"v"]) { *error = @"ABI arguments support only fixed GPR scalar/pointer types"; return NO; }
            o->argument_types[i] = [type UTF8String][0];
        }
        NSString *ret = types[abi[@"return"]];
        if (!ret) { *error = @"ABI return supports void or GPR scalar/pointer types"; return NO; }
        o->abi_declared = 1; o->argument_count = (unsigned)arguments.count; o->return_type = ret.UTF8String[0];
    }
    char reason[256] = {0};
    if (dh_thunk_validate_options(o, reason, sizeof(reason))) { *error = @(reason); return NO; }
    return YES;
}

static NSDictionary *dh_install_hook(NSDictionary *args, dh_hook_kind kind, const char *owner,
                                     const char *name, uint64_t address, NSString *label) {
    dh_hook_options options; NSString *error = nil;
    if (!dh_hook_options_from_args(args, &options, &error)) return tool_err(error);
    if (kind == DH_HOOK_METHOD && options.abi_declared) return tool_err(@"method ABI comes from runtime; do not override it with a C declaration");
    char reason[512] = {0};
    int slot = dh_thunk_install_configured(kind, owner, name, address, [args[@"classMethod"] boolValue],
        label.UTF8String, &options, reason, sizeof(reason));
    if (slot <= -10) return tool_err([NSString stringWithFormat:@"symbol already hooked at slot %d; immutable configuration was not changed", -slot - 10]);
    if (slot < 0) return tool_err([NSString stringWithFormat:@"hook install rejected (%d): %s", slot,
        reason[0] ? reason : slot == -5 ? "target already hooked" : slot == -3 ? "method not found" : slot == -2 ? "target/import not found" : "installation unavailable"]);
    NSMutableDictionary *out = [dh_thunk_metadata(slot) mutableCopy];
    out[@"slot"] = @(slot); out[@"enabled"] = @YES;
    out[@"kind"] = kind == DH_HOOK_METHOD ? @"method" : kind == DH_HOOK_INLINE ? @"inline" : @"import";
    out[@"capture_return"] = @(options.capture_return); out[@"capture_after"] = @(options.capture_after);
    out[@"capture_multi"] = @(options.capture_multi); out[@"capture_ret_multi"] = @(options.capture_ret_multi);
    if (options.ptr_arg >= 0) {
        out[@"capture"] = dh_capture_echo(options.ptr_arg, options.len_arg, options.max_bytes);
        out[@"capture_phase"] = options.capture_after ? @"leave" : @"entry";
    }
    out[@"note"] = @"configuration validated before patch publication; v2 events use phase/callId/parentCallId/payload; post supports declared fixed-GPR ABI with bounded stack forwarding, not exception unwinding";
    return tool_ok(out);
}

static NSDictionary *tool_hook_import(NSDictionary *args) {
    NSString *name = args[@"symbol"], *label = args[@"label"];
    if (![name isKindOfClass:NSString.class] || !name.length) return tool_err(@"symbol required");
    if (label && ![label isKindOfClass:NSString.class]) return tool_err(@"label must be a string");
    return dh_install_hook(args, DH_HOOK_IMPORT, NULL, name.UTF8String, 0, label);
}

// hook_inline — 对任意函数装只读内联 hook (Dobby)。复用 thunk 表做入口快照 + 尾调用原函数。
// 目标可以是 module+symbol，也可以是绝对地址；对静态链接/模块内自研函数同样有效。
static BOOL dh_parse_addr_arg(id raw, uint64_t *out) {
    if (!raw) return NO;
    if ([raw isKindOfClass:NSNumber.class]) { *out = [raw unsignedLongLongValue]; return YES; }
    if ([raw isKindOfClass:NSString.class]) {
        NSString *s = [(NSString *)raw stringByTrimmingCharactersInSet:
                       [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([s hasPrefix:@"0x"] || [s hasPrefix:@"0X"]) s = [s substringFromIndex:2];
        if (s.length == 0) return NO;
        const char *c = s.UTF8String;
        char *end = NULL;
        unsigned long long v = strtoull(c, &end, 16);
        if (end == c || (end && *end != '\0')) return NO;
        *out = (uint64_t)v;
        return YES;
    }
    return NO;
}

static NSDictionary *tool_hook_inline(NSDictionary *args) {
    NSString *module = args[@"module"], *symbol = args[@"symbol"], *label = args[@"label"];
    for (id value in @[module ?: @"", symbol ?: @"", label ?: @""])
        if (![value isKindOfClass:NSString.class]) return tool_err(@"module/symbol/label must be strings");
    uint64_t address = 0;
    if (args[@"addr"] && !dh_parse_addr_arg(args[@"addr"], &address)) return tool_err(@"invalid address");
    if (!address && !symbol.length) return tool_err(@"symbol or non-zero address required");
    return dh_install_hook(args, DH_HOOK_INLINE, module.UTF8String, symbol.UTF8String, address, label);
}

// trace_function — QBDI 指令级 trace（一次显式函数调用 + 有界指令记录）。
static NSDictionary *tool_trace_function(NSDictionary *args) {
    NSString *module = [args[@"module"] isKindOfClass:NSString.class] ? args[@"module"] : nil;
    NSString *symbol = [args[@"symbol"] isKindOfClass:NSString.class] ? args[@"symbol"] : nil;
    uint64_t addr = 0;
    BOOL hasAddr = (args[@"addr"] != nil);
    if (hasAddr && !dh_parse_addr_arg(args[@"addr"], &addr)) {
        return tool_err(@"addr 必须是数字或十六进制字符串（如 \"0x1004a2b30\"）");
    }
    if (!hasAddr && symbol.length == 0) return tool_err(@"symbol 或 addr 至少提供一个");

    uint64_t argv[8] = {0};
    int argc = 0;
    id rawArgs = args[@"args"];
    if (rawArgs) {
        if (![rawArgs isKindOfClass:NSArray.class]) return tool_err(@"args 必须是数组");
        NSArray *a = rawArgs;
        if (a.count>8) return tool_err(@"trace supports at most eight fixed GPR arguments");
        argc = (int)a.count;
        for (int i = 0; i < argc; i++) {
            if (!dh_parse_addr_arg(a[i], &argv[i])) {
                return tool_err([NSString stringWithFormat:
                    @"args[%d] 必须是数字或十六进制字符串", i]);
            }
        }
    }
    int maxInsns = [args[@"max_insns"] isKindOfClass:NSNumber.class] ? [args[@"max_insns"] intValue] : 256;
    int maxMs = [args[@"max_ms"] isKindOfClass:NSNumber.class] ? [args[@"max_ms"] intValue] : 3000;
    if (maxInsns < 1) maxInsns = 1;
    if (maxInsns > 4096) maxInsns = 4096;
    if (maxMs < 50) maxMs = 50;
    if (maxMs > 10000) maxMs = 10000;

    NSDictionary *res = DHQBDITraceFunctionWithBuffers(module, symbol, addr, argv, argc, maxInsns, maxMs, args[@"buffers"]);
    if (![res[@"ok"] boolValue]) {
        return tool_err(res[@"error"] ?: @"QBDI trace failed");
    }
    return tool_ok(res);
}

// hook_method — 对 ObjC 方法装只读 hook (method_setImplementation swizzle)。同一套 thunk, x0=self x1=_cmd。
static NSDictionary *tool_hook_method(NSDictionary *args) {
    NSString *cls = args[@"class"], *selector = args[@"selector"];
    if (![cls isKindOfClass:NSString.class] || !cls.length) return tool_err(@"class required");
    if (![selector isKindOfClass:NSString.class] || !selector.length) return tool_err(@"selector required");
    return dh_install_hook(args, DH_HOOK_METHOD, cls.UTF8String, selector.UTF8String, 0, nil);
}

// list_hooks — 枚举当前所有动态 hook (含命中次数与启用状态)。
static NSDictionary *tool_list_hooks(NSDictionary *args) {
    (void)args;
    dh_hook_info info[DH_THUNK_COUNT];
    int n = dh_thunk_list(info, DH_THUNK_COUNT);
    NSMutableArray *arr = [NSMutableArray array];
    for (int i = 0; i < n; i++) {
        NSMutableDictionary *h = [@{
            @"slot":    @(info[i].slot),
            @"kind":    info[i].kind == DH_HOOK_METHOD ? @"method"
                     : (info[i].kind == DH_HOOK_INLINE ? @"inline" : @"import"),
            @"name":    info[i].name ? @(info[i].name) : @"",
            @"hits":    @(info[i].hits),
            @"enabled": info[i].enabled ? @YES : @NO,
            @"retired": info[i].retired ? @YES : @NO,
            @"capture_return": info[i].capture_return ? @YES : @NO,
            @"capture_after":  info[i].capture_after ? @YES : @NO,
            @"capture_multi":  info[i].capture_multi[0] ? @(info[i].capture_multi) : @"",
            @"capture_ret_multi": info[i].capture_ret_multi[0] ? @(info[i].capture_ret_multi) : @"",
        } mutableCopy];
        if (info[i].kind == DH_HOOK_METHOD) {
            h[@"declared_args"] = @(info[i].method_arg_count);
            h[@"argument_mapping"] = info[i].method_simple_gpr ? @"simple-gpr" : @"unsupported-signature";
            h[@"stack_snapshot_bytes"] = @(info[i].method_stack_bytes);
        }
        NSDictionary *cap = dh_capture_echo(info[i].capture_ptr_arg, info[i].capture_len_arg,
                                            info[i].capture_max_bytes);
        if (cap) h[@"capture"] = cap;
        [h addEntriesFromDictionary:dh_thunk_metadata(info[i].slot)];
        [arr addObject:h];
    }
    return tool_ok(@{@"processGeneration": DHProcessGeneration(), @"count": @((NSInteger)arr.count), @"capacity": @(DH_THUNK_COUNT), @"hooks": arr});
}

// unhook — 卸载一个 hook。默认软停(停止记录, thunk 仍透明转发); hard=true 硬卸载:
// inline 恢复目标入口原始字节、method 恢复原 IMP, 槽位标记 retired 不再复用。
static NSDictionary *tool_unhook(NSDictionary *args) {
    NSNumber *slot = args[@"slot"];
    if (![slot isKindOfClass:NSNumber.class]) return tool_err(@"slot (number) required");
    if (slot.doubleValue != floor(slot.doubleValue) || slot.doubleValue < 0 || slot.doubleValue >= DH_THUNK_COUNT)
        return tool_err(@"slot must be an integer within the hook bank");
    id hardValue = args[@"hard"];
    if (hardValue && (![hardValue isKindOfClass:NSNumber.class] || ([hardValue doubleValue] != 0 && [hardValue doubleValue] != 1)))
        return tool_err(@"hard must be a boolean");
    BOOL hard = [args[@"hard"] boolValue];
    char errbuf[256] = {0};
    int r = dh_thunk_uninstall(slot.intValue, hard ? 1 : 0, errbuf, sizeof(errbuf));
    if (r == -1) return tool_err([NSString stringWithFormat:@"slot %@ is not an active hook", slot]);
    if (r == -5) return tool_err([NSString stringWithFormat:@"slot %@: %s", slot,
                                  errbuf[0] ? errbuf : "hard unhook unsupported"]);
    if (r != 0) return tool_err([NSString stringWithFormat:@"slot %@ 卸载失败: %s", slot,
                                 errbuf[0] ? errbuf : "unknown"]);
    dh_hook_info info[DH_THUNK_COUNT];
    int n = dh_thunk_list(info, DH_THUNK_COUNT);
    const char *kind = "unknown";
    BOOL retired = NO;
    for (int i = 0; i < n; i++) {
        if (info[i].slot != slot.intValue) continue;
        kind = info[i].kind == DH_HOOK_METHOD ? "method"
             : (info[i].kind == DH_HOOK_INLINE ? "inline" : "import");
        retired = info[i].retired ? YES : NO;
        break;
    }
    BOOL restored = hard && (strcmp(kind, "inline") == 0 || strcmp(kind, "method") == 0);
    NSString *note = hard
        ? (restored
            ? @"原函数入口/IMP 已恢复；槽位 retired，不再复用。Dobby 蹦床保留以避免在途线程 use-after-free，属于有界泄漏。"
            : @"hard unhook 对 fishhook import hook 不适用，已保持软停。")
        : @"recording stopped; the thunk keeps forwarding transparently (slot not reclaimed).";
    return tool_ok(@{@"slot": slot, @"enabled": @NO, @"hard": hard ? @YES : @NO,
                     @"kind": @(kind), @"restored": restored ? @YES : @NO,
                     @"retired": retired ? @YES : @NO, @"note": note});
}


NSDictionary *DHCapabilityHooksExecute(NSString *name, NSDictionary *args) {
    if([name isEqual:@"get_control_trace_state"])return tool_ok(DHControlBackendState());
    if([name isEqual:@"run_control_selftest"]) {
        id force=args[@"force_breakpoints"];
        if(force && (![force isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)force)!=CFBooleanGetTypeID()))return tool_err(@"force_breakpoints must be a boolean");
        return tool_ok(DHControlBackendSelfTestWithBreakpoints([force boolValue]));
    }
    if([name isEqual:@"prepare_control_trace"]) {
        uint64_t address=0;NSString *text=args[@"address"];
        if(![text isKindOfClass:NSString.class] || ![text hasPrefix:@"0x"] || !dh_parse_addr_arg(text,&address) || !address || address%4 || !dh_vm_address_executable(address))return tool_err(@"address must be a current aligned executable 0x function address");
        if(![args[@"native_abi"] isEqual:@"darwin-fixed-gpr"])return tool_err(@"native_abi must explicitly assert darwin-fixed-gpr; special Swift/register ABIs are not supported");
        NSMutableDictionary *declared=[args mutableCopy];declared[@"capture_return"]=@YES;
        dh_hook_options options;NSString *error=nil;
        if(!dh_hook_options_from_args(declared,&options,&error) || !options.abi_declared)return tool_err(error?:@"an explicit fixed GPR abi declaration is required");
        NSDictionary *calibration=DHControlEnsureCalibrated();if(![calibration[@"ok"] boolValue])return tool_err(calibration[@"error"]?:@"owned native control calibration failed");
        NSDictionary *prepared=DHLiveControlPrepare(address,&options);return [prepared[@"ok"] boolValue]?tool_ok(prepared):tool_err(prepared[@"error"]);
    }
    if([name isEqual:@"trace_control_arm"]) {
        for(NSString *key in @[@"slot",@"max_insns",@"max_ms"])
            if(args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || [args[key] doubleValue]!=floor([args[key] doubleValue])))return tool_err(@"slot and budgets must be finite integers");
        if(!args[@"slot"] || [args[@"slot"] doubleValue]<0 || [args[@"slot"] doubleValue]>255 ||
           (args[@"max_insns"] && ([args[@"max_insns"] doubleValue]<1 || [args[@"max_insns"] doubleValue]>8192)) ||
           (args[@"max_ms"] && ([args[@"max_ms"] doubleValue]<1 || [args[@"max_ms"] doubleValue]>10000)))return tool_err(@"control slot or budget out of range");
        uint64_t thread=0;if(args[@"thread_id"] && (![args[@"thread_id"] isKindOfClass:NSString.class] || !dh_parse_addr_arg(args[@"thread_id"],&thread)))return tool_err(@"invalid thread_id");
        NSDictionary *r=DHLiveControlArm([args[@"slot"] intValue],args[@"max_insns"]?[args[@"max_insns"] unsignedIntValue]:4096,args[@"max_ms"]?[args[@"max_ms"] unsignedIntValue]:5000,thread);
        return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if ([name isEqualToString:@"trace_live_arm"]) {
        id normal=args[@"normal_return"];
        if (![normal isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)normal)!=CFBooleanGetTypeID() || ![normal boolValue])
            return tool_err(@"normal_return:true must explicitly assert a known normally returning target");
        for (NSString *key in @[@"slot",@"max_insns",@"max_ms"])
            if (args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || [args[key] doubleValue]!=floor([args[key] doubleValue])))
                return tool_err(@"slot and budgets must be finite integers");
        if ([args[@"slot"] doubleValue]<0 || [args[@"slot"] doubleValue]>255 ||
            (args[@"max_insns"] && ([args[@"max_insns"] doubleValue]<1 || [args[@"max_insns"] doubleValue]>8192)) ||
            (args[@"max_ms"] && ([args[@"max_ms"] doubleValue]<1 || [args[@"max_ms"] doubleValue]>10000))) return tool_err(@"slot or live budget out of range");
        NSInteger slot=[args[@"slot"] integerValue];uint64_t target=0,original=0,thread=0;
        if (!args[@"slot"] || !dh_thunk_live_target((int)slot,&target,&original)) return tool_err(@"slot must be an enabled Inline hook in this process");
        if (args[@"thread_id"] && (![args[@"thread_id"] isKindOfClass:NSString.class] || !dh_parse_addr_arg(args[@"thread_id"],&thread))) return tool_err(@"invalid thread_id");
        NSDictionary *r=DHLiveArm((int)slot,target,original,args[@"max_insns"]?[args[@"max_insns"] unsignedIntValue]:4096,args[@"max_ms"]?[args[@"max_ms"] unsignedIntValue]:5000,thread);
        return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if ([name isEqualToString:@"trace_live_read"] || [name isEqualToString:@"trace_live_cancel"]) {
        if (![args[@"trace_id"] isKindOfClass:NSString.class]) return tool_err(@"trace_id must be a string");
        for (NSString *key in @[@"offset",@"limit"])
            if (args[key] && (![args[key] isKindOfClass:NSNumber.class] || !isfinite([args[key] doubleValue]) || [args[key] doubleValue]!=floor([args[key] doubleValue]) || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || [args[key] doubleValue]<0 || [args[key] doubleValue]>8192)) return tool_err(@"invalid page bounds");
        if (args[@"limit"] && ([args[@"limit"] integerValue]<1 || [args[@"limit"] integerValue]>256)) return tool_err(@"limit must be 1..256");
        NSDictionary *r=[name isEqualToString:@"trace_live_cancel"]?DHLiveCancel(args[@"trace_id"]):DHLiveRead(args[@"trace_id"],[args[@"offset"] unsignedIntValue],args[@"limit"]?[args[@"limit"] unsignedIntValue]:64);
        return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if ([name isEqualToString:@"run_live_selftest"]) return tool_ok(DHLiveBackendSelfTest());
    if ([name isEqualToString:@"run_hook_selftest"]) {
        id flag = args[@"include_c_import"];
        if (flag && (![flag isKindOfClass:NSNumber.class] || ([flag doubleValue] != 0 && [flag doubleValue] != 1)))
            return tool_err(@"include_c_import must be a boolean");
        id native = args[@"include_native_backends"];
        if (native && (![native isKindOfClass:NSNumber.class] || ([native doubleValue] != 0 && [native doubleValue] != 1)))
            return tool_err(@"include_native_backends must be a boolean");
        NSMutableDictionary *result = [DHHookSelfTest([flag boolValue]) mutableCopy];
        if ([native boolValue] && [result[@"pass"] boolValue]) {
            result[@"nativeBackends"] = DHNativeBackendSelfTest();
            result[@"pass"] = result[@"nativeBackends"][@"pass"];
            if (![result[@"pass"] boolValue]) result[@"error"] = result[@"nativeBackends"][@"error"] ?: @"native backend self-test failed";
        }
        return tool_ok(result);
    }
    if ([name isEqualToString:@"hook_import"]) return tool_hook_import(args);
    if ([name isEqualToString:@"hook_method"]) return tool_hook_method(args);
    if ([name isEqualToString:@"hook_inline"]) return tool_hook_inline(args);
    if ([name isEqualToString:@"trace_function"]) return tool_trace_function(args);
    if ([name isEqualToString:@"list_hooks"]) return tool_list_hooks(args);
    if ([name isEqualToString:@"unhook"]) return tool_unhook(args);
    return nil;
}
