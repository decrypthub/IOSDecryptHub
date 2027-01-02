// hooks domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_thunk.h"
#import "dh_native_call.h"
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
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <uuid/uuid.h>

// ===== 动态 hook =====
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

static BOOL dh_hook_options_from_args(NSDictionary *args, dh_hook_options *o, NSString **error) {
    dh_thunk_options_default(o);
    for (NSString *key in @[@"describe_args", @"capture_return", @"capture_after", @"classMethod", @"spill_to_file", @"capture_callstack", @"allow_hot_libc", @"exclude_main_thread"]) {
        id value = args[key];
        if (value && (![value isKindOfClass:NSNumber.class] || ([value doubleValue] != 0 && [value doubleValue] != 1))) {
            *error = [key stringByAppendingString:@" must be a boolean"]; return NO;
        }
    }
    o->describe_args = [args[@"describe_args"] boolValue]; o->capture_return = [args[@"capture_return"] boolValue];
    o->capture_after = [args[@"capture_after"] boolValue]; o->spill_to_file = [args[@"spill_to_file"] boolValue];
    if (args[@"capture_callstack"]) o->disable_callstack = [args[@"capture_callstack"] boolValue] ? 0 : 1;
    o->allow_hot_libc = [args[@"allow_hot_libc"] boolValue];
    o->exclude_main_thread = [args[@"exclude_main_thread"] boolValue] ? 1 : 0;
    id maxDescVal = args[@"describe_max_bytes"] ?: args[@"preview_bytes"];
    if (maxDescVal) {
        double num = [maxDescVal isKindOfClass:NSNumber.class] ? [maxDescVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 1 || num > DH_THUNK_DESCRIBE_MAX) {
            *error = @"describe_max_bytes / preview_bytes must be an integer in 1..65536"; return NO;
        }
        o->describe_max_bytes = (int)num;
    } else if (o->capture_return) o->describe_max_bytes = 4096;
    id depthVal = args[@"describe_depth"];
    if (depthVal) {
        double num = [depthVal isKindOfClass:NSNumber.class] ? [depthVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 0 || num > 3) { *error = @"describe_depth must be an integer in 0..3"; return NO; }
        o->describe_depth = (int)num;
    }
    id maxHitsVal = args[@"max_hits"];
    if (maxHitsVal) {
        double num = [maxHitsVal isKindOfClass:NSNumber.class] ? [maxHitsVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 0 || num > (double)DH_THUNK_MAX_HITS_CAP) {
            *error = @"max_hits must be an integer in 0..1000000 (0 = unlimited, default 10000)"; return NO;
        }
        o->max_hits = (uint64_t)num;
    }
    id sampleVal = args[@"sample_every"];
    if (sampleVal) {
        double num = [sampleVal isKindOfClass:NSNumber.class] ? [sampleVal doubleValue] : NAN;
        if (!isfinite(num) || floor(num) != num || num < 1 || num > 100000) { *error = @"sample_every must be an integer in 1..100000"; return NO; }
        o->sample_every = (unsigned int)num;
    }
    if (args[@"arg_contains"]) {
        id ac = args[@"arg_contains"];
        if (![ac isKindOfClass:NSString.class] || [ac lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(o->arg_contains)) {
            *error = @"arg_contains must be a string shorter than 128 bytes"; return NO;
        }
        strlcpy(o->arg_contains, [ac UTF8String], sizeof(o->arg_contains));
    }
    for (NSString *tk in @[@"thread_name", @"exclude_thread_name"]) {
        id tv = args[tk];
        if (!tv) continue;
        if (![tv isKindOfClass:NSString.class] || [tv lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(o->thread_name)) {
            *error = [tk stringByAppendingString:@" must be a string shorter than 64 bytes"]; return NO;
        }
        strlcpy([tk isEqualToString:@"thread_name"] ? o->thread_name : o->exclude_thread_name, [tv UTF8String], sizeof(o->thread_name));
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
    if (!dh_thunk_parse_extended_options(args, o, error)) return NO;
    if (!maxHitsVal && o->allow_mutation && (o->has_override_return || o->override_arg_mask)) {
        o->max_hits = 0;
    }
    char reason[256] = {0};
    if (dh_thunk_validate_options(o, reason, sizeof(reason))) { *error = @(reason); return NO; }
    return YES;
}

static NSDictionary *dh_install_hook_ex(NSDictionary *args, dh_hook_kind kind, const char *owner,
                                        const char *name, uint64_t address, NSString *label,
                                        BOOL riskyTarget, NSDictionary *extraMeta, NSString *warning) {
    dh_hook_options options; NSString *error = nil;
    if (!dh_hook_options_from_args(args, &options, &error)) return tool_err(error);
    options.risky_target = riskyTarget ? 1 : 0;
    if (kind == DH_HOOK_IMPORT && args[@"image"]) {
        id img = args[@"image"];
        if (![img isKindOfClass:NSString.class] || ![img length] || [img lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(options.target_image)) {
            return tool_err(@"image must be a non-empty string shorter than 128 bytes");
        }
        strlcpy(options.target_image, [img UTF8String], sizeof(options.target_image));
    }
    if (kind == DH_HOOK_METHOD && options.abi_declared) return tool_err(@"method ABI comes from runtime; do not override it with a C declaration");
    char reason[512] = {0};
    int slot = dh_thunk_install_configured(kind, owner, name, address, [args[@"classMethod"] boolValue],
        label.UTF8String, &options, reason, sizeof(reason));
    if (slot <= -10) return tool_err([NSString stringWithFormat:@"symbol already hooked at slot %d; immutable configuration was not changed", -slot - 10]);
    if (slot < 0) return tool_err([NSString stringWithFormat:@"hook install rejected (%d): %s", slot,
        reason[0] ? reason : slot == -5 ? "target already hooked" : slot == -3 ? (kind == DH_HOOK_IMPORT ? "target image not found for rebind_symbols_image" : "method not found") : slot == -2 ? "target/import not found" : "installation unavailable"]);
    NSMutableDictionary *out = [dh_thunk_metadata(slot) mutableCopy];
    out[@"slot"] = @(slot); out[@"enabled"] = @YES;
    out[@"kind"] = kind == DH_HOOK_METHOD ? @"method" : kind == DH_HOOK_INLINE ? @"inline" : @"import";
    if (options.target_image[0]) out[@"target_image"] = @(options.target_image);
    out[@"capture_return"] = @(options.capture_return); out[@"capture_after"] = @(options.capture_after);
    out[@"capture_multi"] = @(options.capture_multi); out[@"capture_ret_multi"] = @(options.capture_ret_multi);
    out[@"describe_max_bytes"] = @(options.describe_max_bytes); out[@"spill_to_file"] = @(options.spill_to_file != 0);
    out[@"capture_callstack"] = @(options.disable_callstack == 0); out[@"max_hits"] = @(options.max_hits);
    out[@"sample_every"] = @(options.sample_every ?: 1);
    if (options.exclude_main_thread) out[@"exclude_main_thread"] = @YES;
    if (options.thread_name[0]) out[@"thread_name"] = @(options.thread_name);
    if (options.exclude_thread_name[0]) out[@"exclude_thread_name"] = @(options.exclude_thread_name);
    if (options.arg_contains[0]) out[@"arg_contains"] = @(options.arg_contains);
    if (options.ptr_arg >= 0) {
        out[@"capture"] = dh_capture_echo(options.ptr_arg, options.len_arg, options.max_bytes);
        out[@"capture_phase"] = options.capture_after ? @"leave" : @"entry";
    }
    if (extraMeta.count) [out addEntriesFromDictionary:extraMeta];
    if (warning.length) out[@"warning"] = warning;
    out[@"note"] = kind == DH_HOOK_INLINE
        ? @"configuration validated before patch publication; soft unhook stops recording only and does NOT restore the 16-byte inline patch (call relaunch_app to clear); v2 events use phase/callId/parentCallId/payload"
        : @"configuration validated before patch publication; v2 events use phase/callId/parentCallId/payload; post supports declared fixed-GPR ABI with bounded stack forwarding, not exception unwinding";
    return tool_ok(out);
}

static NSDictionary *dh_try_hot_update_capture_max_bytes(NSDictionary *args) {
    id slotVal = args[@"update_slot"];
    if (!slotVal) return nil;
    if (![slotVal isKindOfClass:NSNumber.class] || [slotVal doubleValue] != floor([slotVal doubleValue]) ||
        [slotVal doubleValue] < 0 || [slotVal doubleValue] >= DH_THUNK_COUNT)
        return tool_err(@"update_slot must be an integer in 0..255");
    int slot = [slotVal intValue];
    NSDictionary *cm = [args[@"capture_memory"] isKindOfClass:NSDictionary.class] ? args[@"capture_memory"] : nil;
    id mbVal = cm[@"max_bytes"];
    BOOL hasExtra = args[@"describe_args"] || args[@"describe_max_bytes"] || args[@"preview_bytes"] ||
                    args[@"capture_callstack"] || args[@"sample_every"] || args[@"max_hits"] ||
                    args[@"capture_multi"] || args[@"enabled"] || args[@"exclude_main_thread"] ||
                    args[@"thread_name"] || args[@"exclude_thread_name"];
    if (!hasExtra) {
        if (![mbVal isKindOfClass:NSNumber.class] || [mbVal doubleValue] != floor([mbVal doubleValue]) ||
            [mbVal doubleValue] < 1 || [mbVal doubleValue] > DH_THUNK_CAPTURE_MAX)
            return tool_err([NSString stringWithFormat:@"update_slot requires capture_memory.max_bytes (1..%d) or observation options", DH_THUNK_CAPTURE_MAX]);
        char errbuf[256] = {0};
        int prev = dh_thunk_update_capture_max_bytes(slot, [mbVal intValue], errbuf, sizeof(errbuf));
        if (prev < 0) return tool_err(errbuf[0] ? @(errbuf) : @"failed to update capture_memory.max_bytes");
        return tool_ok(@{@"slot": @(slot), @"updated": @YES, @"previous_max_bytes": @(prev), @"max_bytes": mbVal,
                         @"note": @"capture_memory.max_bytes updated atomically in-place without modifying the hook patch or ABI"});
    }
    dh_hook_hot_update upd; memset(&upd, 0, sizeof(upd));
    NSMutableArray<NSString *> *fields = [NSMutableArray array];
    if (mbVal) {
        if (![mbVal isKindOfClass:NSNumber.class] || [mbVal doubleValue] != floor([mbVal doubleValue]) || [mbVal doubleValue] < 1 || [mbVal doubleValue] > DH_THUNK_CAPTURE_MAX)
            return tool_err([NSString stringWithFormat:@"capture_memory.max_bytes must be an integer in 1..%d", DH_THUNK_CAPTURE_MAX]);
        upd.has_max_bytes = 1; upd.max_bytes = [mbVal intValue]; [fields addObject:@"capture_memory.max_bytes"];
    }
    if (args[@"describe_args"]) { upd.has_describe_args = 1; upd.describe_args = [args[@"describe_args"] boolValue] ? 1 : 0; [fields addObject:@"describe_args"]; }
    id dmVal = args[@"describe_max_bytes"] ?: args[@"preview_bytes"];
    if (dmVal) {
        if (![dmVal isKindOfClass:NSNumber.class] || [dmVal doubleValue] != floor([dmVal doubleValue]) || [dmVal doubleValue] < 1 || [dmVal doubleValue] > DH_THUNK_DESCRIBE_MAX) return tool_err(@"describe_max_bytes must be an integer in 1..65536");
        upd.has_describe_max = 1; upd.describe_max_bytes = [dmVal intValue]; [fields addObject:@"describe_max_bytes"];
    }
    if (args[@"capture_callstack"]) { upd.has_capture_callstack = 1; upd.capture_callstack = [args[@"capture_callstack"] boolValue] ? 1 : 0; [fields addObject:@"capture_callstack"]; }
    if (args[@"sample_every"]) {
        id sv = args[@"sample_every"];
        if (![sv isKindOfClass:NSNumber.class] || [sv doubleValue] != floor([sv doubleValue]) || [sv doubleValue] < 1 || [sv doubleValue] > 100000) return tool_err(@"sample_every must be an integer in 1..100000");
        upd.has_sample_every = 1; upd.sample_every = [sv unsignedIntValue]; [fields addObject:@"sample_every"];
    }
    if (args[@"max_hits"]) {
        id mv = args[@"max_hits"];
        if (![mv isKindOfClass:NSNumber.class] || [mv doubleValue] != floor([mv doubleValue]) || [mv doubleValue] < 0 || [mv doubleValue] > (double)DH_THUNK_MAX_HITS_CAP) return tool_err(@"max_hits must be an integer in 0..1000000");
        upd.has_max_hits = 1; upd.max_hits = [mv unsignedLongLongValue]; [fields addObject:@"max_hits"];
    }
    if (args[@"capture_multi"]) {
        id cmStr = args[@"capture_multi"];
        if (![cmStr isKindOfClass:NSString.class] || [cmStr lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(upd.capture_multi)) return tool_err(@"capture_multi must be a string shorter than 96 bytes");
        upd.has_capture_multi = 1; strlcpy(upd.capture_multi, [cmStr UTF8String], sizeof(upd.capture_multi)); [fields addObject:@"capture_multi"];
    }
    if (args[@"exclude_main_thread"]) { upd.has_exclude_main_thread = 1; upd.exclude_main_thread = [args[@"exclude_main_thread"] boolValue] ? 1 : 0; [fields addObject:@"exclude_main_thread"]; }
    for (NSString *tk in @[@"thread_name", @"exclude_thread_name"]) {
        id tv = args[tk]; if (!tv) continue;
        if (![tv isKindOfClass:NSString.class] || [tv lengthOfBytesUsingEncoding:NSUTF8StringEncoding] >= sizeof(upd.thread_name)) return tool_err([tk stringByAppendingString:@" must be a string shorter than 64 bytes"]);
        if ([tk isEqualToString:@"thread_name"]) { upd.has_thread_name = 1; strlcpy(upd.thread_name, [tv UTF8String], sizeof(upd.thread_name)); }
        else { upd.has_exclude_thread_name = 1; strlcpy(upd.exclude_thread_name, [tv UTF8String], sizeof(upd.exclude_thread_name)); }
        [fields addObject:tk];
    }
    if (args[@"enabled"]) { upd.has_enabled = 1; upd.enabled = [args[@"enabled"] boolValue] ? 1 : 0; [fields addObject:@"enabled"]; }
    char errbuf[256] = {0};
    if (dh_thunk_hot_update(slot, &upd, errbuf, sizeof(errbuf)) != 0) return tool_err(errbuf[0] ? @(errbuf) : @"failed to hot-update hook slot");
    return tool_ok(@{@"slot": @(slot), @"updated": @YES, @"updated_fields": fields, @"note": @"hook observation options updated atomically in-place without modifying the patch or ABI"});
}
static NSDictionary *dh_install_hook(NSDictionary *args, dh_hook_kind kind, const char *owner, const char *name, uint64_t address, NSString *label) {
    return dh_install_hook_ex(args, kind, owner, name, address, label, NO, nil, nil);
}
static NSDictionary *tool_hook_import(NSDictionary *args) {
    NSDictionary *hot = dh_try_hot_update_capture_max_bytes(args); if (hot) return hot;
    NSString *name = args[@"symbol"], *label = args[@"label"];
    if (![name isKindOfClass:NSString.class] || !name.length) return tool_err(@"symbol required");
    if (label && ![label isKindOfClass:NSString.class]) return tool_err(@"label must be a string");
    return dh_install_hook(args, DH_HOOK_IMPORT, NULL, name.UTF8String, 0, label);
}

// hook_inline — 对任意函数装只读内联 hook (Dobby)。复用 thunk 表做入口快照 + 尾调用原函数。
// 目标可以是 module+symbol，也可以是绝对地址；对静态链接/模块内自研函数同样有效。
static BOOL dh_parse_thread_id_arg(id raw, uint64_t *out) {
    if (!raw) return NO;
    if ([raw isKindOfClass:NSNumber.class]) {
        if (CFGetTypeID((__bridge CFTypeRef)raw) == CFBooleanGetTypeID()) return NO;
        long long sv = [raw longLongValue]; if (sv < 0) return NO;
        *out = (uint64_t)sv; return YES;
    }
    if ([raw isKindOfClass:NSString.class]) {
        NSString *s = [(NSString *)raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!s.length || [s hasPrefix:@"-"]) return NO;
        const char *c = s.UTF8String; char *end = NULL; errno = 0; unsigned long long v = strtoull(c, &end, 0);
        if (errno == ERANGE || end == c || (end && *end != '\0')) return NO;
        *out = (uint64_t)v; return YES;
    }
    return NO;
}

static BOOL dh_parse_addr_arg(id raw, uint64_t *out) {
    return dh_parse_strict_u64(raw, out);
}

static BOOL dh_find_dyld_image(NSString *query, const struct mach_header_64 **hdrOut,
                               intptr_t *slideOut, NSString **pathOut) {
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

static NSString *dh_macho_uuid_string(const struct mach_header_64 *hdr) {
    if (!hdr || hdr->magic != MH_MAGIC_64 || hdr->sizeofcmds > 1024 * 1024) return nil;
    const uint8_t *p = (const uint8_t *)(hdr + 1), *end = p + hdr->sizeofcmds;
    for (uint32_t i = 0; i < hdr->ncmds && p + sizeof(struct load_command) <= end; i++) {
        const struct load_command *lc = (const struct load_command *)p;
        if (lc->cmdsize < sizeof(*lc) || p + lc->cmdsize > end) break;
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            uuid_string_t text = {0};
            uuid_unparse_lower(((const struct uuid_command *)lc)->uuid, text);
            return @(text);
        }
        p += lc->cmdsize;
    }
    return nil;
}

static BOOL dh_locate_image_section(uint64_t addr, NSString **imagePathOut, uint64_t *loadBaseOut,
                                    intptr_t *slideOut, NSString **sectionOut, BOOL *isStubOut,
                                    NSString **uuidOut) {
    if (imagePathOut) *imagePathOut = nil;
    if (loadBaseOut) *loadBaseOut = 0;
    if (slideOut) *slideOut = 0;
    if (sectionOut) *sectionOut = nil;
    if (isStubOut) *isStubOut = NO;
    if (uuidOut) *uuidOut = nil;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const uint8_t *cmdPtr = (const uint8_t *)(hdr + 1);
        for (uint32_t ci = 0; ci < hdr->ncmds; ci++) {
            const struct load_command *lc = (const struct load_command *)cmdPtr;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                uint64_t segStart = seg->vmaddr + (uint64_t)slide;
                uint64_t segEnd = segStart + seg->vmsize;
                if (addr >= segStart && addr < segEnd) {
                    const char *imgName = _dyld_get_image_name(i);
                    if (imagePathOut) *imagePathOut = imgName ? @(imgName) : @"";
                    if (loadBaseOut) *loadBaseOut = (uint64_t)(uintptr_t)hdr;
                    if (slideOut) *slideOut = slide;
                    if (uuidOut) *uuidOut = dh_macho_uuid_string(hdr);
                    const struct section_64 *sects = (const struct section_64 *)(seg + 1);
                    for (uint32_t si = 0; si < seg->nsects; si++) {
                        uint64_t sStart = sects[si].addr + (uint64_t)slide;
                        uint64_t sEnd = sStart + sects[si].size;
                        if (addr >= sStart && addr < sEnd) {
                            char segName[17] = {0}, sectName[17] = {0};
                            memcpy(segName, sects[si].segname, 16);
                            memcpy(sectName, sects[si].sectname, 16);
                            if (sectionOut) *sectionOut = [NSString stringWithFormat:@"%s,%s", segName, sectName];
                            uint32_t stype = sects[si].flags & SECTION_TYPE;
                            BOOL stub = (stype == S_SYMBOL_STUBS || stype == S_LAZY_SYMBOL_POINTERS ||
                                         strstr(sectName, "stub") != NULL || strstr(sectName, "Stub") != NULL);
                            if (isStubOut) *isStubOut = stub;
                            return YES;
                        }
                    }
                    return YES;
                }
            }
            cmdPtr += lc->cmdsize;
        }
    }
    return NO;
}

static NSDictionary *tool_hook_inline(NSDictionary *args) {
    NSDictionary *hot = dh_try_hot_update_capture_max_bytes(args);
    if (hot) return hot;
    NSString *module = args[@"module"] ?: args[@"image"];
    NSString *symbol = args[@"symbol"], *label = args[@"label"];
    for (id value in @[module ?: @"", symbol ?: @"", label ?: @""])
        if (![value isKindOfClass:NSString.class]) return tool_err(@"module/image/symbol/label must be strings");
    for (NSString *flag in @[@"allow_mid_function", @"allow_external_image", @"allow_stub"]) {
        id v = args[flag];
        if (v && (![v isKindOfClass:NSNumber.class] || ([v doubleValue] != 0 && [v doubleValue] != 1)))
            return tool_err([flag stringByAppendingString:@" must be a boolean"]);
    }
    BOOL allowMid = [args[@"allow_mid_function"] boolValue];
    BOOL allowExt = [args[@"allow_external_image"] boolValue];
    (void)args[@"allow_stub"]; // stub sections are hard-refused before slot allocation to prevent adjacent stub corruption

    uint64_t address = 0;
    BOOL usedRawAddr = NO;
    BOOL usedRvaOrVmaddr = NO;
    if (args[@"rva"] || args[@"vmaddr"]) {
        uint64_t relVal = 0;
        BOOL isVmaddr = (args[@"vmaddr"] != nil);
        if (!dh_parse_addr_arg(isVmaddr ? args[@"vmaddr"] : args[@"rva"], &relVal))
            return tool_err(isVmaddr ? @"invalid vmaddr" : @"invalid rva");
        const struct mach_header_64 *hdr = NULL;
        intptr_t slide = 0;
        NSString *imgPath = nil;
        if (!dh_find_dyld_image(module, &hdr, &slide, &imgPath))
            return tool_err([NSString stringWithFormat:@"image not found for %@: %@", isVmaddr ? @"vmaddr" : @"rva", module ?: @"(main executable)"]);
        address = isVmaddr ? (uint64_t)((int64_t)relVal + slide) : ((uint64_t)(uintptr_t)hdr + relVal);
        usedRvaOrVmaddr = YES;
    } else if (args[@"addr"]) {
        if (!dh_parse_addr_arg(args[@"addr"], &address)) return tool_err(@"invalid address");
        usedRawAddr = YES;
    }
    if (address) address = dh_strip_pac_u64(address);
    if (!address && !symbol.length) return tool_err(@"provide symbol, addr, or rva/vmaddr (+ optional image)");

    uint64_t checkAddr = address;
    if (!checkAddr && symbol.length) {
        uint64_t symAddr = 0;
        if (analysis_resolve_symbol(symbol.UTF8String, &symAddr, NULL, 0) == 0) checkAddr = symAddr;
    }
    if (checkAddr) checkAddr = dh_strip_pac_u64(checkAddr);

    NSMutableDictionary *extra = [NSMutableDictionary dictionary];
    NSMutableArray<NSString *> *warnings = [NSMutableArray array];
    BOOL risky = NO;

    NSString *expectedSymbol = [args[@"expected_symbol"] isKindOfClass:NSString.class] ? args[@"expected_symbol"] : nil;
    NSString *expectedUuid = [args[@"image_uuid"] isKindOfClass:NSString.class] ? args[@"image_uuid"] : nil;
    uint64_t expectedVmaddr = 0;
    BOOL hasExpectedVmaddr = (args[@"expected_vmaddr"] != nil);
    if (hasExpectedVmaddr && !dh_parse_addr_arg(args[@"expected_vmaddr"], &expectedVmaddr)) {
        return tool_err(@"invalid expected_vmaddr");
    }

    if (checkAddr) {
        NSString *imgPath = nil, *section = nil, *imgUuid = nil;
        uint64_t loadBase = 0;
        intptr_t slide = 0;
        BOOL isStub = NO;
        BOOL located = dh_locate_image_section(checkAddr, &imgPath, &loadBase, &slide, &section, &isStub, &imgUuid);
        NSString *bundlePath = [NSBundle mainBundle].bundlePath ?: @"";
        BOOL inAppBundle = located && bundlePath.length > 0 && [imgPath hasPrefix:bundlePath];

        AnalysisAddressInfo ai;
        memset(&ai, 0, sizeof(ai));
        BOOL haveAi = (analysis_address_info(checkAddr, &ai) == 0);

        // #7 ASLR / 镜像身份校验：expected_symbol / image_uuid / expected_vmaddr 不匹配或裸 addr 命中其它函数入口时硬拒绝，强制用 image + vmaddr/rva。
        if (expectedUuid.length) {
            if (!imgUuid.length || [imgUuid caseInsensitiveCompare:expectedUuid] != NSOrderedSame) {
                return tool_err([NSString stringWithFormat:
                    @"refusing inline hook: image_uuid mismatch (expected %@, resolved image '%@' has %@); re-resolve via list_loaded_images",
                    expectedUuid, imgPath.lastPathComponent ?: @"?", imgUuid ?: @"none"]);
            }
        }
        uint64_t actualVmaddr = located ? (uint64_t)((int64_t)checkAddr - slide) : 0;
        if (hasExpectedVmaddr && (!located || actualVmaddr != expectedVmaddr)) {
            return tool_err([NSString stringWithFormat:
                @"refusing inline hook: expected_vmaddr mismatch (expected 0x%llx, resolved 0x%llx at 0x%llx — ASLR shifted); pass image + vmaddr/rva instead of raw addr",
                expectedVmaddr, actualVmaddr, checkAddr]);
        }
        NSString *wantSym = expectedSymbol.length ? expectedSymbol : (usedRawAddr && symbol.length ? symbol : nil);
        if (wantSym.length) {
            NSString *wantNorm = [wantSym hasPrefix:@"_"] ? [wantSym substringFromIndex:1] : wantSym;
            NSString *gotSym = (haveAi && ai.symbol[0]) ? @(ai.symbol) : nil;
            NSString *gotNorm = (gotSym && [gotSym hasPrefix:@"_"]) ? [gotSym substringFromIndex:1] : gotSym;
            if (!gotNorm.length || ![gotNorm isEqualToString:wantNorm]) {
                return tool_err([NSString stringWithFormat:
                    @"refusing inline hook: target 0x%llx resolves to '%@' instead of expected_symbol '%@' (likely stale ASLR address after restart); pass image + vmaddr/rva instead of raw addr",
                    checkAddr, gotSym ?: @"<unsymbolicated>", wantSym]);
            }
        }
        if (usedRawAddr && !expectedSymbol.length && !hasExpectedVmaddr && !expectedUuid.length &&
            haveAi && ai.has_symbol && ai.symbol[0] && label.length) {
            NSString *gotSym = @(ai.symbol);
            NSString *lblNorm = [label hasPrefix:@"_"] ? [label substringFromIndex:1] : label;
            if (([lblNorm hasPrefix:@"sub_"] || [lblNorm hasPrefix:@"-["] || [lblNorm hasPrefix:@"+["]) &&
                ![gotSym isEqualToString:lblNorm]) {
                return tool_err([NSString stringWithFormat:
                    @"refusing raw addr 0x%llx: address resolves to different function '%@' than label '%@' (possible ASLR shift after restart); pass image + vmaddr/rva",
                    checkAddr, gotSym, label]);
            }
        }

        // #1 硬拒绝所有 Mach-O import/ObjC stub：ARM64 __stubs 每项仅 12B，16B inline patch 必然踩坏相邻桩致崩。
        // 拒绝发生在占 slot 之前，绝不留半装状态；同时回显解析出的 stub_target 与 symbol 引导 hook_import。
        if (isStub || (haveAi && ai.is_stub)) {
            NSString *secName = section.length ? section
                : (haveAi && ai.section[0] ? [NSString stringWithFormat:@"%s,%s", ai.segment, ai.section] : @"__stubs");
            NSMutableString *msg = [NSMutableString stringWithFormat:
                @"refusing to inline-hook Mach-O stub in %@ (%@) at 0x%llx (16-byte inline patch corrupts adjacent 12-byte stubs and crashes the app; allow_stub is rejected for stubs)",
                secName, imgPath.lastPathComponent ?: (haveAi && ai.image[0] ? @(ai.image) : @"?"), checkAddr];
            if (haveAi && ai.symbol[0]) {
                [msg appendFormat:@". Resolved symbol: '%s' — use hook_import(symbol=\"%s\")", ai.symbol, ai.symbol];
            }
            if (haveAi && ai.stub_target) {
                [msg appendFormat:@"%s stub_target=0x%llx (or hook_inline with addr=\"0x%llx\", allow_external_image=true)",
                 (haveAi && ai.symbol[0]) ? " or target" : ". Resolved", ai.stub_target, ai.stub_target];
            } else if (!(haveAi && ai.symbol[0])) {
                [msg appendString:@". Use hook_import on the imported symbol or hook the real target implementation instead"];
            }
            return tool_err(msg);
        }
        if (usedRawAddr && !module.length && located && !inAppBundle && !allowExt) {
            return tool_err([NSString stringWithFormat:
                @"refusing raw addr 0x%llx: address belongs to external/system image '%@' outside target app bundle (likely stale pre-ASLR address after restart). Use image + rva/vmaddr, or set allow_external_image:true (required for dyld shared-cache/libsystem functions)",
                checkAddr, imgPath.lastPathComponent ?: imgPath ?: @"unknown"]);
        }

        if (![args[@"allow_vmp_hazard"] boolValue]) {
            char vmpReason[512] = {0};
            if (analysis_check_vmp_dispatcher_hazard(checkAddr, vmpReason, sizeof(vmpReason)) != 0 ||
                analysis_check_inline_prologue_hazard(checkAddr, vmpReason, sizeof(vmpReason)) != 0)
                return tool_err([NSString stringWithFormat:@"refusing high-risk VMP inline hook: %s", vmpReason]);
        }
        if (haveAi) {
            if (ai.has_function && ai.function_start && ai.function_start != ai.normalized_address) {
                uint64_t funcRva = loadBase ? (ai.function_start - loadBase) : 0;
                if (!allowMid) {
                    return tool_err([NSString stringWithFormat:
                        @"refusing mid-function inline hook: 0x%llx is +0x%llx inside %s (function_start=0x%llx, rva=0x%llx). Possible stale ASLR address; pass function_start or image+rva/vmaddr, or set allow_mid_function:true",
                        checkAddr, ai.function_offset, ai.symbol[0] ? ai.symbol : "function", ai.function_start, funcRva]);
                }
                // #5 函数体内 16B Capstone 预检：入口 hook 不受影响；中段若覆写 PC-relative/分支指令或被函数内分支跳入 [addr+4, addr+16) 直接硬拒。
                char midReason[512] = {0};
                if (analysis_check_mid_function_patch(checkAddr, ai.function_start, ai.function_end,
                                                      midReason, sizeof(midReason)) != 0) {
                    return tool_err([NSString stringWithFormat:
                        @"refusing unsafe mid-function inline hook at 0x%llx (+0x%llx inside %s, function_start=0x%llx): %s",
                        checkAddr, ai.function_offset, ai.symbol[0] ? ai.symbol : "function", ai.function_start, midReason]);
                }
                risky = YES;
                [warnings addObject:[NSString stringWithFormat:@"mid-function inline hook (+0x%llx inside %s)", ai.function_offset, ai.symbol]];
            }
            if (usedRawAddr && !ai.has_symbol) {
                risky = YES;
                [warnings addObject:@"raw absolute address without exact symbol; address shifts on app restart (ASLR) — prefer image + rva/vmaddr"];
            }
            if (ai.function_start) extra[@"function_start"] = [NSString stringWithFormat:@"0x%llx", ai.function_start];
            if (ai.symbol[0]) extra[@"resolved_symbol"] = @(ai.symbol);
        } else if (usedRawAddr) {
            risky = YES;
            [warnings addObject:@"raw absolute address could not be matched to a known symbol/function start"];
        }

        if (located) {
            extra[@"resolved_image"] = imgPath.lastPathComponent ?: imgPath;
            extra[@"in_app_bundle"] = @(inAppBundle);
            if (imgUuid.length) extra[@"image_uuid"] = imgUuid;
            if (section.length) extra[@"section"] = section;
            if (loadBase) extra[@"rva"] = [NSString stringWithFormat:@"0x%llx", checkAddr - loadBase];
            extra[@"vmaddr"] = [NSString stringWithFormat:@"0x%llx", (uint64_t)((int64_t)checkAddr - slide)];
        }
        if (usedRvaOrVmaddr) extra[@"address_mode"] = args[@"vmaddr"] ? @"vmaddr" : @"rva";
    }

    NSString *warnText = warnings.count ? [warnings componentsJoinedByString:@"; "] : nil;
    return dh_install_hook_ex(args, DH_HOOK_INLINE, module.UTF8String, symbol.UTF8String, address, label, risky, extra, warnText);
}

static BOOL dh_parse_pc_filter(NSDictionary *args, uint64_t *startPcOut, uint64_t *startsOut, uint64_t *endsOut, unsigned *countOut, uint64_t *onlyPcsOut, unsigned *onlyCountOut, NSString **errorOut) {
    *startPcOut = 0; *countOut = 0; *onlyCountOut = 0;
    if (args[@"start_pc"] && (!dh_parse_addr_arg(args[@"start_pc"], startPcOut) || (*startPcOut = dh_strip_pac_u64(*startPcOut)) == 0)) { *errorOut = @"start_pc must be a non-zero hex string or integer address"; return NO; }
    id rawOnly = args[@"only_at_pcs"];
    if (rawOnly) {
        if (![rawOnly isKindOfClass:NSArray.class]) { *errorOut = @"only_at_pcs must be an array of hex/numeric PCs"; return NO; }
        NSArray *oarr = rawOnly;
        if (oarr.count > 16) { *errorOut = @"only_at_pcs supports at most 16 PCs"; return NO; }
        for (NSUInteger i = 0; i < oarr.count; i++) {
            uint64_t p = 0;
            if (!dh_parse_addr_arg(oarr[i], &p) || (p = dh_strip_pac_u64(p)) == 0) { *errorOut = @"each only_at_pcs entry must be a non-zero hex string or integer address"; return NO; }
            onlyPcsOut[i] = p;
        }
        *onlyCountOut = (unsigned)oarr.count;
    }
    id rawRanges = args[@"pc_ranges"];
    if (!rawRanges) return YES;
    if (![rawRanges isKindOfClass:NSArray.class]) { *errorOut = @"pc_ranges must be an array of {start, end} objects"; return NO; }
    NSArray *arr = rawRanges;
    if (arr.count > 16) { *errorOut = @"pc_ranges supports at most 16 ranges"; return NO; }
    for (NSUInteger i = 0; i < arr.count; i++) {
        id item = arr[i]; uint64_t lo = 0, hi = 0;
        if (![item isKindOfClass:NSDictionary.class] || !dh_parse_addr_arg(item[@"start"], &lo) || !dh_parse_addr_arg(item[@"end"], &hi) || (lo = dh_strip_pac_u64(lo)) >= (hi = dh_strip_pac_u64(hi))) { *errorOut = @"each pc_ranges entry requires valid start < end addresses"; return NO; }
        startsOut[i] = lo; endsOut[i] = hi;
    }
    *countOut = (unsigned)arr.count;
    return YES;
}

static NSDictionary *dh_arm_live_or_control(NSDictionary *args, BOOL isControl) {
    if (!isControl) {
        id normal = args[@"normal_return"];
        if (![normal isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)normal) != CFBooleanGetTypeID() || ![normal boolValue])
            return tool_err(@"normal_return:true must explicitly assert a known normally returning target");
    }
    for (NSString *key in @[@"slot", @"max_insns", @"max_ms", @"skip_insns"])
        if (args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key]) == CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || [args[key] doubleValue] != floor([args[key] doubleValue])))
            return tool_err(@"slot and budgets must be finite integers");
    unsigned maxInsns = args[@"max_insns"] ? [args[@"max_insns"] unsignedIntValue] : 4096;
    unsigned maxMs = args[@"max_ms"] ? [args[@"max_ms"] unsignedIntValue] : 5000;
    uint64_t skipInsns = args[@"skip_insns"] ? [args[@"skip_insns"] unsignedLongLongValue] : 0;
    NSString *optErr = nil;
    if (!DHLiveSetPendingOptions(args, &optErr)) return tool_err(optErr ?: @"invalid trace_mode/extra_modules/extra_ranges");
    @try {
        unsigned maxAllowed = DHLivePendingIsCompact() ? 524288u : 65536u;
        if (!args[@"slot"] || [args[@"slot"] doubleValue] < 0 || [args[@"slot"] doubleValue] > 255 ||
            (args[@"max_insns"] && ([args[@"max_insns"] doubleValue] < 1 || [args[@"max_insns"] doubleValue] > (double)maxAllowed)) ||
            (args[@"max_ms"] && ([args[@"max_ms"] doubleValue] < 1 || [args[@"max_ms"] doubleValue] > 30000)) ||
            (args[@"skip_insns"] && ([args[@"skip_insns"] doubleValue] < 0 || [args[@"skip_insns"] doubleValue] > 5000000)))
            return tool_err(isControl ? @"control slot or budget out of range" : @"slot or live budget out of range");
        uint64_t target = 0, original = 0, thread = 0;
        if (!isControl && !dh_thunk_live_target([args[@"slot"] intValue], &target, &original))
            return tool_err(@"slot must be an enabled Inline hook in this process");
        if (target) target = dh_strip_pac_u64(target);
        if (!isControl && target && !DHLivePendingIsSnapshotOnly() && ![args[@"allow_vmp_hazard"] boolValue]) {
            char vmpReason[512] = {0};
            if (analysis_check_vmp_dispatcher_hazard(target, vmpReason, sizeof(vmpReason)) != 0)
                return tool_err([NSString stringWithFormat:@"refusing QBDI live trace on VMP x30-dispatcher hazard: %s", vmpReason]);
        }
        if (args[@"thread_id"] && !dh_parse_thread_id_arg(args[@"thread_id"], &thread))
            return tool_err(@"invalid thread_id");
        BOOL recordSimd = args[@"record_simd"] ? [args[@"record_simd"] boolValue] : (!DHLivePendingIsCompact() && maxInsns <= 16384);
        BOOL recordMem = args[@"record_mem"] ? [args[@"record_mem"] boolValue] : NO;
        BOOL captureCS = args[@"capture_callstack"] ? [args[@"capture_callstack"] boolValue] : YES;
        uint64_t startPc = 0, rStarts[16] = {0}, rEnds[16] = {0}, onlyPcs[16] = {0}; unsigned rCount = 0, onlyCount = 0; NSString *pcErr = nil;
        if (!dh_parse_pc_filter(args, &startPc, rStarts, rEnds, &rCount, onlyPcs, &onlyCount, &pcErr)) return tool_err(pcErr ?: @"invalid start_pc/pc_ranges/only_at_pcs");
        DHLivePcRange liveRanges[16];
        for (unsigned ri = 0; ri < rCount; ri++) { liveRanges[ri].start = rStarts[ri]; liveRanges[ri].end = rEnds[ri]; }
        NSDictionary *r = isControl
            ? DHLiveControlArmVmp([args[@"slot"] intValue], maxInsns, maxMs, thread, skipInsns, recordSimd, recordMem, captureCS, startPc, rCount ? liveRanges : NULL, rCount, onlyCount ? onlyPcs : NULL, onlyCount)
            : DHLiveArmVmp([args[@"slot"] intValue], target, original, maxInsns, maxMs, thread, skipInsns, recordSimd, recordMem, captureCS, startPc, rCount ? liveRanges : NULL, rCount, onlyCount ? onlyPcs : NULL, onlyCount);
        return [r[@"ok"] boolValue] ? tool_ok(r) : tool_err(r[@"error"]);
    } @finally {
        DHLiveSetPendingOptions(nil, NULL);
    }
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
    if (hasAddr) addr = dh_strip_pac_u64(addr);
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
    NSString *optErr = nil;
    if (!DHQBDITraceSetPendingOptions(args, &optErr)) return tool_err(optErr ?: @"invalid trace_mode/extra_modules/extra_ranges");
    @try {
        int maxInsnsCap = DHQBDITracePendingIsCompact() ? 524288 : 65536;
        int maxInsns = [args[@"max_insns"] isKindOfClass:NSNumber.class] ? [args[@"max_insns"] intValue] : 256;
        int maxMs = [args[@"max_ms"] isKindOfClass:NSNumber.class] ? [args[@"max_ms"] intValue] : 3000;
        if (maxInsns < 1) maxInsns = 1; else if (maxInsns > maxInsnsCap) maxInsns = maxInsnsCap;
        if (maxMs < 50) maxMs = 50; else if (maxMs > 30000) maxMs = 30000;
        NSUInteger sretSize = 0;
        if (args[@"sret_size"]) {
            id sv = args[@"sret_size"];
            if (![sv isKindOfClass:NSNumber.class] || [sv doubleValue] != floor([sv doubleValue]) || [sv doubleValue] < 0 || [sv doubleValue] > 65536) return tool_err(@"sret_size must be an integer in 0..65536");
            sretSize = [sv unsignedIntegerValue];
        }
        uint64_t skipInsns = 0;
        if (args[@"skip_insns"]) {
            id sk = args[@"skip_insns"];
            if (![sk isKindOfClass:NSNumber.class] || [sk doubleValue] != floor([sk doubleValue]) || [sk doubleValue] < 0 || [sk doubleValue] > 5000000) return tool_err(@"skip_insns must be an integer in 0..5000000");
            skipInsns = [sk unsignedLongLongValue];
        }
        BOOL recordRegs = [args[@"record_regs"] boolValue], recordMem = [args[@"record_mem"] boolValue];
        uint64_t startPc = 0, rStarts[16] = {0}, rEnds[16] = {0}, onlyPcs[16] = {0};
        unsigned rCount = 0, onlyCount = 0; NSString *pcErr = nil;
        if (!dh_parse_pc_filter(args, &startPc, rStarts, rEnds, &rCount, onlyPcs, &onlyCount, &pcErr)) return tool_err(pcErr ?: @"invalid start_pc, pc_ranges or only_at_pcs");
        DHTracePcRange traceRanges[16];
        for (unsigned ri = 0; ri < rCount; ri++) { traceRanges[ri].start = rStarts[ri]; traceRanges[ri].end = rEnds[ri]; }

        if (addr && ![args[@"allow_vmp_hazard"] boolValue]) {
            char vmpReason[512] = {0};
            if (analysis_check_vmp_dispatcher_hazard(addr, vmpReason, sizeof(vmpReason)) != 0)
                return tool_err([NSString stringWithFormat:@"refusing QBDI trace_function on VMP x30-dispatcher hazard: %s", vmpReason]);
        }
        NSDictionary *res = DHQBDITraceFunctionVmp(module, symbol, addr, argv, argc, maxInsns, maxMs, args[@"buffers"],
                                                   sretSize, skipInsns, recordRegs, recordMem, startPc, rCount ? traceRanges : NULL, rCount, onlyCount ? onlyPcs : NULL, onlyCount);
        return [res[@"ok"] boolValue] ? tool_ok(res) : tool_err(res[@"error"] ?: @"QBDI trace failed");
    } @finally {
        DHQBDITraceSetPendingOptions(nil, NULL);
    }
}

static NSDictionary *tool_hook_method(NSDictionary *args) {
    NSDictionary *hot = dh_try_hot_update_capture_max_bytes(args); if (hot) return hot;
    NSString *cls = args[@"class"], *selector = args[@"selector"];
    if (![cls isKindOfClass:NSString.class] || !cls.length) return tool_err(@"class required");
    if (![selector isKindOfClass:NSString.class] || !selector.length) return tool_err(@"selector required");
    NSString *label = [args[@"label"] isKindOfClass:NSString.class] ? args[@"label"] : nil;
    return dh_install_hook(args, DH_HOOK_METHOD, cls.UTF8String, selector.UTF8String, 0, label);
}
static NSDictionary *tool_list_hooks(NSDictionary *args) {
    (void)args; dh_hook_info info[DH_THUNK_COUNT]; int n = dh_thunk_list(info, DH_THUNK_COUNT);
    NSMutableArray *arr = [NSMutableArray array];
    for (int i = 0; i < n; i++) {
        NSMutableDictionary *h = [@{
            @"slot": @(info[i].slot), @"kind": info[i].kind == DH_HOOK_METHOD ? @"method" : (info[i].kind == DH_HOOK_INLINE ? @"inline" : @"import"),
            @"name": info[i].name ? @(info[i].name) : @"", @"hits": @(info[i].hits),
            @"hits_since_install": @(info[i].hits_since_install), @"filtered_hits": @(info[i].filtered_hits),
            @"max_hits": @(info[i].max_hits),
            @"sample_every": @(info[i].sample_every ?: 1), @"auto_paused": info[i].auto_paused ? @YES : @NO,
            @"partial": info[i].auto_paused ? @YES : @NO, @"spill_to_file": info[i].spill_to_file ? @YES : @NO,
            @"capture_callstack": info[i].capture_callstack ? @YES : @NO, @"risky_target": info[i].risky_target ? @YES : @NO,
            @"enabled": info[i].enabled ? @YES : @NO, @"retired": info[i].retired ? @YES : @NO,
            @"capture_return": info[i].capture_return ? @YES : @NO, @"capture_after": info[i].capture_after ? @YES : @NO,
            @"capture_multi": info[i].capture_multi[0] ? @(info[i].capture_multi) : @"",
            @"capture_ret_multi": info[i].capture_ret_multi[0] ? @(info[i].capture_ret_multi) : @"",
        } mutableCopy];
        if (info[i].exclude_main_thread) h[@"exclude_main_thread"] = @YES;
        if (info[i].thread_name[0]) h[@"thread_name"] = @(info[i].thread_name);
        if (info[i].exclude_thread_name[0]) h[@"exclude_thread_name"] = @(info[i].exclude_thread_name);
        if (info[i].arg_contains[0]) h[@"arg_contains"] = @(info[i].arg_contains);
        if (info[i].original_imp) h[@"original_imp"] = [NSString stringWithFormat:@"0x%llx", info[i].original_imp];
        if (info[i].target_address) h[@"target_address"] = [NSString stringWithFormat:@"0x%llx", info[i].target_address];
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

static NSDictionary *tool_unhook(NSDictionary *args) {
    NSNumber *slot = args[@"slot"];
    if (![slot isKindOfClass:NSNumber.class]) return tool_err(@"slot (number) required");
    if (slot.doubleValue != floor(slot.doubleValue) || slot.doubleValue < 0 || slot.doubleValue >= DH_THUNK_COUNT)
        return tool_err(@"slot must be an integer within the hook bank");
    id hardValue = args[@"hard"];
    if (hardValue && (![hardValue isKindOfClass:NSNumber.class] || ([hardValue doubleValue] != 0 && [hardValue doubleValue] != 1)))
        return tool_err(@"hard must be a boolean");
    BOOL hard = [args[@"hard"] boolValue]; char errbuf[256] = {0};
    int r = dh_thunk_uninstall(slot.intValue, hard ? 1 : 0, errbuf, sizeof(errbuf));
    if (r == -1) return tool_err([NSString stringWithFormat:@"slot %@ is not an active hook", slot]);
    if (r == -5) return tool_err([NSString stringWithFormat:@"slot %@: %s", slot, errbuf[0] ? errbuf : "hard unhook unsupported"]);
    if (r != 0) return tool_err([NSString stringWithFormat:@"slot %@ 卸载失败: %s", slot, errbuf[0] ? errbuf : "unknown"]);
    dh_hook_info info[DH_THUNK_COUNT];
    int n = dh_thunk_list(info, DH_THUNK_COUNT);
    const char *kind = "unknown";
    BOOL retired = NO;
    BOOL riskyTarget = NO;
    for (int i = 0; i < n; i++) {
        if (info[i].slot != slot.intValue) continue;
        kind = info[i].kind == DH_HOOK_METHOD ? "method"
             : (info[i].kind == DH_HOOK_INLINE ? "inline" : "import");
        retired = info[i].retired ? YES : NO;
        riskyTarget = info[i].risky_target ? YES : NO;
        break;
    }
    BOOL isInline = (strcmp(kind, "inline") == 0);
    BOOL isMethod = (strcmp(kind, "method") == 0);
    BOOL hardSupported = isMethod;
    BOOL restored = hard && isMethod && retired;
    BOOL relaunchRequired = !restored;
    NSString *note = nil;
    if (isInline) {
        note = @"Inline hook recording stopped (soft unhook), but original entry bytes are NOT restored without thread quiescence (hard_unhook_supported=false). Call relaunch_app to completely clear the patch.";
    } else if (isMethod) {
        note = restored
            ? @"Original ObjC IMP restored; slot retired."
            : @"Method hook recording stopped (soft unhook; thunk still forwards). Pass hard:true to restore the original IMP, or relaunch_app to clear.";
    } else {
        note = @"Import hook recording stopped (soft unhook; hard_unhook_supported=false). Call relaunch_app to restore original GOT bindings.";
    }
    NSMutableDictionary *res = [@{
        @"slot": slot, @"enabled": @NO, @"hard": hard ? @YES : @NO, @"kind": @(kind),
        @"hard_unhook_supported": hardSupported ? @YES : @NO, @"restored": restored ? @YES : @NO,
        @"retired": retired ? @YES : @NO, @"relaunch_required_to_clear": relaunchRequired ? @YES : @NO,
        @"note": note,
    } mutableCopy];
    if (isInline && riskyTarget) {
        res[@"warning"] = @"WARNING: This inline hook targeted a non-symbol or non-function-start address. Because the inline patch remains in memory after soft unhook, call relaunch_app immediately to restore clean code.";
        res[@"recommended_action"] = @"relaunch_app";
    }
    return tool_ok(res);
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
        if(![text isKindOfClass:NSString.class] || ![text hasPrefix:@"0x"] || !dh_parse_addr_arg(text,&address))return tool_err(@"address must be a current aligned executable 0x function address");
        address = dh_strip_pac_u64(address);
        if(!address || address%4 || !dh_vm_address_executable(address))return tool_err(@"address must be a current aligned executable 0x function address");
        if(![args[@"native_abi"] isEqual:@"darwin-fixed-gpr"])return tool_err(@"native_abi must explicitly assert darwin-fixed-gpr; special Swift/register ABIs are not supported");
        NSMutableDictionary *declared=[args mutableCopy];declared[@"capture_return"]=@YES;
        dh_hook_options options;NSString *error=nil;
        if(!dh_hook_options_from_args(declared,&options,&error) || !options.abi_declared)return tool_err(error?:@"an explicit fixed GPR abi declaration is required");
        NSDictionary *calibration=DHControlEnsureCalibrated();if(![calibration[@"ok"] boolValue])return tool_err(calibration[@"error"]?:@"owned native control calibration failed");
        NSDictionary *prepared=DHLiveControlPrepare(address,&options);return [prepared[@"ok"] boolValue]?tool_ok(prepared):tool_err(prepared[@"error"]);
    }
    if([name isEqual:@"trace_control_arm"]) return dh_arm_live_or_control(args, YES);
    if([name isEqualToString:@"trace_live_arm"]) return dh_arm_live_or_control(args, NO);
    if ([name isEqualToString:@"trace_live_read"] || [name isEqualToString:@"trace_live_cancel"]) {
        NSString *tid = [args[@"trace_id"] isKindOfClass:NSString.class] ? args[@"trace_id"]
                      : ([args[@"traceId"] isKindOfClass:NSString.class] ? args[@"traceId"] : nil);
        if (!tid.length) return tool_err(@"trace_id must be a string");
        for (NSString *key in @[@"offset",@"limit"])
            if (args[key] && (![args[key] isKindOfClass:NSNumber.class] || !isfinite([args[key] doubleValue]) || [args[key] doubleValue]!=floor([args[key] doubleValue]) || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || [args[key] doubleValue]<0 || [args[key] doubleValue]>524288)) return tool_err(@"invalid page bounds");
        if (args[@"limit"] && ([args[@"limit"] integerValue]<1 || [args[@"limit"] integerValue]>1024)) return tool_err(@"limit must be 1..1024");
        NSDictionary *r=[name isEqualToString:@"trace_live_cancel"]?DHLiveCancel(tid):DHLiveRead(tid,[args[@"offset"] unsignedIntValue],args[@"limit"]?[args[@"limit"] unsignedIntValue]:64);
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
    if ([name isEqualToString:@"native_call"]) return dh_native_call_execute(args);
    if ([name isEqualToString:@"trace_function"]) return tool_trace_function(args);
    if ([name isEqualToString:@"list_hooks"]) return tool_list_hooks(args);
    if ([name isEqualToString:@"unhook"]) return tool_unhook(args);
    return nil;
}
