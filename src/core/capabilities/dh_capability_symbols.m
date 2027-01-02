// symbols domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_symtab.h"
#import "log_store.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>

static void sym_collect_cb(const char *name, void *ctx) {
    if (name) [(__bridge NSMutableArray *)ctx addObject:@(name)];
}

// list_images —— 列出 symtab 镜像索引清单 (list_imports 的 image_index 从这里来)
// 默认只列有导入符号的镜像(= fishhook 可 rebind 候选; 也是 list_imports 有意义的目标),
// 主程序排最前; 可用 query 按名过滤。
static NSDictionary *tool_list_images(NSDictionary *args) {
    NSString *q = [args[@"query"] isKindOfClass:NSString.class] ? [args[@"query"] lowercaseString] : nil;
    int n = dh_symtab_image_count();
    NSMutableArray *arr = [NSMutableArray array];
    for (int i = 0; i < n; i++) {
        char nm[256] = {0}; int isMain = 0;
        dh_symtab_image_name(i, nm, sizeof(nm), &isMain);
        int imports = dh_symtab_imports(i, NULL, 0, NULL, NULL);   // 只计数
        if (imports <= 0) continue;
        NSString *name = @(nm);
        if (q && [name.lowercaseString rangeOfString:q].location == NSNotFound) continue;
        [arr addObject:@{@"idx": @(i), @"name": name, @"main": isMain ? @YES : @NO, @"imports": @(imports)}];
    }
    [arr sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        BOOL am = [a[@"main"] boolValue], bm = [b[@"main"] boolValue];
        if (am != bm) return am ? NSOrderedAscending : NSOrderedDescending;   // 主程序最前
        return [a[@"name"] caseInsensitiveCompare:b[@"name"]];
    }];
    return tool_ok(@{@"count": @(arr.count), @"images": arr});
}

// list_loaded_images —— 完整 dyld 镜像地图，不按 imports 过滤。支持 scope/path/query 过滤与 offset/limit 分页。
static NSDictionary *tool_list_loaded_images(NSDictionary *args) {
    NSString *query = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : nil;
    NSString *pathQuery = [args[@"path"] isKindOfClass:NSString.class] ? args[@"path"] : nil;
    NSString *scope = [args[@"scope"] isKindOfClass:NSString.class] ? args[@"scope"] : nil;
    if (scope && ![@[@"all", @"app", @"external", @"system"] containsObject:scope]) {
        return tool_err(@"scope must be one of: all, app, external, system");
    }
    BOOL includeSystem = ![args[@"include_system"] isKindOfClass:NSNumber.class] ||
                         [args[@"include_system"] boolValue];
    if (scope && ![scope isEqualToString:@"all"]) {
        includeSystem = [scope isEqualToString:@"system"];
    }
    int offset = [args[@"offset"] isKindOfClass:NSNumber.class] ? [args[@"offset"] intValue] : 0;
    int limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] intValue] : 200;
    if (offset < 0) return tool_err(@"offset must be >= 0");
    if (limit <= 0 || limit > 500) limit = 200;

    AnalysisLoadedImage *rows = calloc((size_t)limit, sizeof(AnalysisLoadedImage));
    if (!rows) return tool_err(@"out of memory");
    int total = 0;
    int n = analysis_list_loaded_images(query.length ? query.UTF8String : NULL,
                                        pathQuery.length ? pathQuery.UTF8String : NULL,
                                        scope.length ? scope.UTF8String : NULL,
                                        includeSystem ? 1 : 0, offset, limit,
                                        rows, limit, &total);
    if (n < 0) { free(rows); return tool_err(@"failed to enumerate loaded images"); }

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (int i = 0; i < n; i++) {
        AnalysisLoadedImage *r = &rows[i];
        NSMutableArray *ranges = [NSMutableArray array];
        uint64_t executableBytes = 0;
        for (unsigned int ri = 0; ri < r->executable_range_count; ri++) {
            uint64_t lo = r->executable_ranges[ri].start, hi = r->executable_ranges[ri].end;
            executableBytes += hi - lo;
            [ranges addObject:@{@"segment": @(r->executable_ranges[ri].segment),
                @"start": [NSString stringWithFormat:@"0x%llx", lo],
                @"end": [NSString stringWithFormat:@"0x%llx", hi]}];
        }
        [arr addObject:@{
            @"dyld_index": @(r->dyld_index),
            @"name": @(r->name),
            @"path": @(r->path),
            @"scope": @(r->scope),
            @"main": r->is_main ? @YES : @NO,
            @"uuid": r->uuid[0] ? (id)@(r->uuid) : (id)[NSNull null],
            @"load_address": [NSString stringWithFormat:@"0x%llx", r->load_address],
            @"slide": [NSString stringWithFormat:@"%lld", r->slide],
            @"text_start": r->text_start ? (id)[NSString stringWithFormat:@"0x%llx", r->text_start] : (id)[NSNull null],
            @"text_end": r->text_end ? (id)[NSString stringWithFormat:@"0x%llx", r->text_end] : (id)[NSNull null],
            @"text_size": @(r->text_end > r->text_start ? r->text_end - r->text_start : 0),
            @"text_bounds_kind": @"executable-envelope",
            @"executable_ranges": ranges,
            @"executable_ranges_complete": @(!r->executable_ranges_truncated),
            @"executable_bytes": @(executableBytes),
            @"filetype": @(r->filetype),
            @"encrypted": r->cryptid ? @YES : @NO,
            @"cryptid": @(r->cryptid),
            @"cryptsize": @(r->cryptsize),
        }];
    }
    free(rows);
    BOOL hasMore = (offset + n) < total;
    return tool_ok(@{
        @"total": @(total), @"offset": @(offset), @"limit": @(limit), @"shown": @(n),
        @"has_more": hasMore ? @YES : @NO,
        @"next_offset": hasMore ? (id)@(offset + n) : (id)[NSNull null],
        @"scope": scope ?: @"all",
        @"include_system": includeSystem ? @YES : @NO, @"images": arr,
    });
}

// list_imports —— 真正遍历某镜像的导入符号（支持 image_index 或 image 名过滤 + offset/limit 分页）
static NSDictionary *tool_list_imports(NSDictionary *args) {
    int total_images = dh_symtab_image_count();
    int idx = -1;
    NSNumber *idxNum = args[@"image_index"];
    NSString *imgQuery = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    if ([idxNum isKindOfClass:NSNumber.class]) {
        idx = idxNum.intValue;
        if (idx < 0 || idx >= total_images)
            return tool_err([NSString stringWithFormat:@"image_index out of range (0..%d)", total_images - 1]);
    } else if (imgQuery.length > 0) {
        NSString *lq = imgQuery.lowercaseString;
        int partialIdx = -1;
        for (int i = 0; i < total_images; i++) {
            char nm[256] = {0}; int isMain = 0;
            dh_symtab_image_name(i, nm, sizeof(nm), &isMain);
            NSString *name = @(nm);
            if ([name.lowercaseString isEqualToString:lq]) { idx = i; break; }
            if (partialIdx < 0 && [name.lowercaseString rangeOfString:lq].location != NSNotFound) partialIdx = i;
        }
        if (idx < 0) idx = partialIdx;
        if (idx < 0) return tool_err([NSString stringWithFormat:@"image not found: %@", imgQuery]);
    } else {
        return tool_err(@"missing 'image_index' or 'image'");
    }

    NSString *q = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : nil;
    int offset = [args[@"offset"] isKindOfClass:NSNumber.class] ? [args[@"offset"] intValue] : 0;
    if (offset < 0) return tool_err(@"offset must be >= 0");
    int limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] intValue] : 500;
    if (limit <= 0 || limit > 5000) limit = 500;

    char nm[256] = {0}; int isMain = 0;
    dh_symtab_image_name(idx, nm, sizeof(nm), &isMain);

    NSMutableArray *syms = [NSMutableArray array];
    const char *qc = (q.length ? q.UTF8String : NULL);
    int total = dh_symtab_imports_paged(idx, qc, offset, limit, sym_collect_cb, (__bridge void *)syms);
    BOOL hasMore = (offset + (int)syms.count) < total;

    return tool_ok(@{
        @"image_index": @(idx),
        @"image": @(nm),
        @"main": isMain ? @YES : @NO,
        @"total": @(total),
        @"offset": @(offset),
        @"limit": @(limit),
        @"shown": @(syms.count),
        @"has_more": hasMore ? @YES : @NO,
        @"next_offset": hasMore ? (id)@(offset + (int)syms.count) : (id)[NSNull null],
        @"symbols": syms,
    });
}

// disassemble_function —— 中间地址先归一到包含函数入口；无 FUNCTION_STARTS 才退回 ret 启发式。
static NSDictionary *tool_resolve_symbol(NSDictionary *args) {
    NSString *name = [args[@"symbol"] isKindOfClass:NSString.class] ? args[@"symbol"] : nil;
    if (name.length == 0) return tool_err(@"missing 'symbol'");
    uint64_t addr = 0; char img[256] = {0};
    if (analysis_resolve_symbol(name.UTF8String, &addr, img, sizeof(img)) != 0)
        return tool_err([NSString stringWithFormat:@"symbol not found: %@", name]);
    return tool_ok(@{
        @"name": name,
        @"symbol": name,
        @"address": [NSString stringWithFormat:@"0x%llx", addr],
        @"image": @(img),
    });
}

static NSDictionary *tool_symbolicate(NSDictionary *args) {
    NSString *addrStr = args[@"address"];
    if (![addrStr isKindOfClass:NSString.class]) return tool_err(@"missing 'address'");
    uint64_t addr = 0;
    if (!dh_parse_strict_u64(addrStr, &addr)) return tool_err(@"invalid 'address'");
    AnalysisAddressInfo info;
    if (analysis_address_info(addr, &info) != 0)
        return tool_ok(@{@"address": [NSString stringWithFormat:@"0x%llx", addr], @"found": @NO, @"kind": @"unknown"});
    BOOL found = info.symbol[0] != '\0';
    NSMutableDictionary *result = [@{
        @"address": [NSString stringWithFormat:@"0x%llx", addr],
        @"normalized_address": [NSString stringWithFormat:@"0x%llx", info.normalized_address],
        @"pointer_normalized": (info.normalized_address != addr) ? @YES : @NO,
        @"address_mapped": info.address_mapped ? @YES : @NO,
        @"kind": info.address_kind[0] ? @(info.address_kind) : @"unknown",
        @"segment": info.segment[0] ? (id)@(info.segment) : (id)[NSNull null],
        @"section": info.section[0] ? (id)@(info.section) : (id)[NSNull null],
        @"found": @(found),
        @"has_symbol": info.has_symbol ? @YES : @NO,
        @"symbol": found ? (id)@(info.symbol) : (id)[NSNull null],
        @"symbol_source": @(info.symbol_source),
        @"confidence": @(info.confidence),
        @"offset": @(info.symbol_offset),
        @"display": found ? (id)[NSString stringWithFormat:@"%s+0x%llx", info.symbol, info.symbol_offset] : (id)[NSNull null],
        @"image": info.image[0] ? (id)@(info.image) : (id)[NSNull null],
    } mutableCopy];
    if (info.is_stub) {
        result[@"stub_start"] = [NSString stringWithFormat:@"0x%llx", info.function_start];
        result[@"stub_end"] = [NSString stringWithFormat:@"0x%llx", info.function_end];
        result[@"stub_size"] = @(info.stub_size);
        if (info.stub_target) {
            result[@"stub_target"] = [NSString stringWithFormat:@"0x%llx", info.stub_target];
        }
    }
    if (info.has_function) {
        result[@"function_start"] = [NSString stringWithFormat:@"0x%llx", info.function_start];
        result[@"function_end"] = [NSString stringWithFormat:@"0x%llx", info.function_end];
        result[@"function_vmaddr"] = [NSString stringWithFormat:@"0x%llx", info.function_vmaddr];
        result[@"function_offset"] = @(info.function_offset);
        result[@"function_size"] = @(info.function_end - info.function_start);
    }
    return tool_ok(result);
}

static NSDictionary *tool_get_macho_info(NSDictionary *args) {
    AnalysisMachoImage imgs[64];
    int n = analysis_list_macho_images(imgs, 64);
    if (n < 0) return tool_err(@"failed to list mach-o images");

    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:n];
    int encrypted = 0;
    for (int i = 0; i < n; i++) {
        AnalysisMachoImage *m = &imgs[i];
        if (m->encrypted) encrypted++;
        [arr addObject:@{
            @"name": @(m->name),
            @"kind": @(m->kind),
            @"load_address": [NSString stringWithFormat:@"0x%llx", m->load_address],
            @"encrypted": m->encrypted ? @YES : @NO,
            @"cryptid": @(m->cryptid),
            @"cryptsize": @(m->cryptsize),
        }];
    }
    return tool_ok(@{@"count": @(n), @"encrypted_count": @(encrypted), @"images": arr});
}


NSDictionary *DHCapabilitySymbolsExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"resolve_symbol"]) return tool_resolve_symbol(args);
    if ([name isEqualToString:@"symbolicate"]) return tool_symbolicate(args);
    if ([name isEqualToString:@"list_images"]) return tool_list_images(args);
    if ([name isEqualToString:@"list_loaded_images"]) return tool_list_loaded_images(args);
    if ([name isEqualToString:@"list_imports"]) return tool_list_imports(args);
    if ([name isEqualToString:@"get_macho_info"]) return tool_get_macho_info(args);
    return nil;
}
