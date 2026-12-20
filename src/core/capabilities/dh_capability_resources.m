// resources domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "dh_files.h"
#import "dump_manager.h"
#import "hook_keychain.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>

static NSDictionary *tool_list_keychain_items(NSDictionary *args) {
    NSInteger limit = [args[@"limit"] respondsToSelector:@selector(integerValue)]
        ? [args[@"limit"] integerValue] : 200;
    return tool_ok(dh_keychain_items(limit));
}

// get_stats —— 取证总览: 事件计数 / 捕获开关 / 进程 / 健康 / 落盘量 / 噪声
static NSDictionary *tool_list_files(NSDictionary *args) {
    NSString *path = [args[@"path"] isKindOfClass:NSString.class] ? args[@"path"] : nil;
    NSError *err = nil;
    NSDictionary *d = dh_files_list_dict(path, &err);
    if (!d) return tool_err(err.localizedDescription ?: @"list failed");
    return tool_ok(d);
}

// read_file —— 沙箱文件读取 (支持 offset 分片、auto/base64/hex 编码)
static NSDictionary *tool_read_file(NSDictionary *args) {
    NSString *path = args[@"path"];
    if (![path isKindOfClass:NSString.class]) return tool_err(@"missing 'path'");
    NSString *encoding = [args[@"encoding"] isKindOfClass:NSString.class] ? args[@"encoding"] : @"auto";
    NSNumber *offsetN = [args[@"offset"] isKindOfClass:NSNumber.class] ? args[@"offset"] : nil;
    if (offsetN && offsetN.longLongValue < 0) return tool_err(@"offset must be >= 0");
    NSUInteger offset = offsetN ? (NSUInteger)offsetN.unsignedLongLongValue : 0;
    BOOL rawMode = [encoding isEqualToString:@"base64"] || [encoding isEqualToString:@"hex"];
    NSUInteger defaultLimit = rawMode ? 262144 : 4096;
    NSUInteger limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? (NSUInteger)[args[@"limit"] unsignedLongLongValue] : defaultLimit;
    NSError *err = nil;
    NSDictionary *d = dh_files_read_dict(path, offset, limit, encoding, &err);
    if (!d) return tool_err(err.localizedDescription ?: @"read failed");
    return tool_ok(d);
}

// dump_status —— 可砸壳镜像清单 + 当前砸壳任务状态
static NSDictionary *tool_dump_status(NSDictionary *args) {
    return tool_ok(@{
        @"dump_images": [[DHDumpManager shared] listImagesDict] ?: @{},
        @"task_status": [[DHDumpManager shared] statusDict] ?: @{},
    });
}

// start_dump —— 触发砸壳 (异步, 轮询 dump_status)
static NSDictionary *tool_start_dump(NSDictionary *args) {
    NSString *mode = [args[@"mode"] isKindOfClass:NSString.class] ? args[@"mode"] : @"bin";
    if (![[DHDumpManager shared] startDump:mode])
        return tool_err(@"dump already running or invalid mode (use 'bin' or 'ipa')");
    NSString *bp = [[NSBundle mainBundle] bundlePath];
    NSString *base = [[bp lastPathComponent] stringByDeletingPathExtension];
    if (!base.length) base = @"app";
    NSString *outDir = NSTemporaryDirectory() ?: @"";
    NSString *expectedName = [mode isEqualToString:@"ipa"]
        ? [NSString stringWithFormat:@"%@.ipa", base]
        : [NSString stringWithFormat:@"%@-decrypted.zip", base];
    return tool_ok(@{
        @"started": @YES,
        @"mode": mode,
        @"output_dir": outDir,
        @"expected_file": [outDir stringByAppendingPathComponent:expectedName],
        @"note": @"poll dump_status for progress",
    });
}


NSDictionary *DHCapabilityResourcesExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"list_files"]) return tool_list_files(args);
    if ([name isEqualToString:@"read_file"]) return tool_read_file(args);
    if ([name isEqualToString:@"dump_status"]) return tool_dump_status(args);
    if ([name isEqualToString:@"list_keychain_items"]) return tool_list_keychain_items(args);
    if ([name isEqualToString:@"start_dump"]) return tool_start_dump(args);
    return nil;
}
