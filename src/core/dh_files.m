// dh_files.m — 见 dh_files.h
#import "dh_files.h"
#import "dh_health.h"
#import "log_store.h"

static NSArray<NSString *> *kTopDirs(void) {
    return @[ @"Documents", @"Library", @"tmp" ];
}

static NSString *dh_files_container(void) {
    return NSHomeDirectory();
}

// 若传入当前 App 沙盒容器内的绝对路径（含 /var/... 或 /private/var/...），剥离容器前缀还原为相对路径；
// 非当前容器的绝对路径原样返回，交由后续白名单校验拒绝。
static NSString *dh_files_strip_container_prefix(NSString *path) {
    if (![path hasPrefix:@"/"]) return path;
    NSString *stdRoot = [dh_files_container() stringByStandardizingPath];
    if (stdRoot.length == 0) return path;
    NSString *realRoot = [stdRoot stringByResolvingSymlinksInPath];
    NSMutableArray<NSString *> *roots = [NSMutableArray arrayWithCapacity:4];
    void (^addRoot)(NSString *) = ^(NSString *r) {
        if (!r.length) return;
        while (r.length > 1 && [r hasSuffix:@"/"]) r = [r substringToIndex:r.length - 1];
        if (![roots containsObject:r]) [roots addObject:r];
    };
    addRoot(stdRoot);
    addRoot(realRoot);
    if ([stdRoot hasPrefix:@"/var/"]) addRoot([@"/private" stringByAppendingString:stdRoot]);
    else if ([stdRoot hasPrefix:@"/private/var/"]) addRoot([stdRoot substringFromIndex:8]);
    if ([realRoot hasPrefix:@"/var/"]) addRoot([@"/private" stringByAppendingString:realRoot]);
    else if ([realRoot hasPrefix:@"/private/var/"]) addRoot([realRoot substringFromIndex:8]);

    NSString *stdPath = [path stringByStandardizingPath];
    for (NSString *candidate in @[path, stdPath]) {
        for (NSString *root in roots) {
            if ([candidate isEqualToString:root]) return @"";
            NSString *prefix = [root stringByAppendingString:@"/"];
            if ([candidate hasPrefix:prefix]) {
                return [candidate substringFromIndex:prefix.length];
            }
        }
    }
    return path;
}

// 规范化相对路径: 识别当前 App 容器内绝对路径、去首尾空白与 /, 拒绝 .. 与 NUL
static NSString * _Nullable dh_files_norm_rel(NSString * _Nullable rel) {
    if (!rel || rel.length == 0) return @"";
    NSString *p = [rel stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (p.length == 0) return @"";
    if ([p containsString:@".."] || [p rangeOfString:@"\0"].location != NSNotFound) return nil;
    p = dh_files_strip_container_prefix(p);
    while ([p hasPrefix:@"/"]) p = [p substringFromIndex:1];
    if (p.length == 0) return @"";
    if ([p containsString:@".."] || [p rangeOfString:@"\0"].location != NSNotFound) return nil;
    return p;
}

static NSString * _Nullable dh_files_match_bundle_info_plist(NSString *rawPath) {
    if (![rawPath isKindOfClass:NSString.class] || rawPath.length == 0) return nil;
    NSString *trimmed = [rawPath stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed containsString:@".."] || [trimmed rangeOfString:@"\0"].location != NSNotFound) return nil;
    NSString *bundlePath = [[[NSBundle mainBundle] bundlePath] stringByStandardizingPath];
    if (!bundlePath.length) return nil;
    NSString *infoAbs = [[bundlePath stringByAppendingPathComponent:@"Info.plist"] stringByStandardizingPath];
    NSString *rel = dh_files_norm_rel(trimmed);
    if ([rel isEqualToString:@"Info.plist"] || [rel isEqualToString:@"bundle/Info.plist"]) {
        return infoAbs;
    }
    if ([trimmed hasPrefix:@"/"]) {
        NSString *cand = [trimmed stringByResolvingSymlinksInPath];
        NSString *realInfo = [infoAbs stringByResolvingSymlinksInPath];
        if ([cand isEqualToString:realInfo] || [trimmed.stringByStandardizingPath isEqualToString:infoAbs]) {
            return infoAbs;
        }
    }
    return nil;
}

static NSString * _Nullable dh_files_resolve_abs(NSString *rel, BOOL mustExist, BOOL mustBeDir, NSError **err) {
    if (!mustBeDir) {
        NSString *bundleInfo = dh_files_match_bundle_info_plist(rel);
        if (bundleInfo) {
            if (mustExist && ![[NSFileManager defaultManager] fileExistsAtPath:bundleInfo]) {
                if (err) *err = [NSError errorWithDomain:@"dh_files" code:404 userInfo:@{NSLocalizedDescriptionKey: @"Info.plist 不存在"}];
                return nil;
            }
            return bundleInfo;
        }
    }
    rel = dh_files_norm_rel(rel);
    if (!rel) {
        if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"非法路径"}];
        return nil;
    }
    NSString *root = [dh_files_container() stringByStandardizingPath];
    NSString *abs;
    if (rel.length == 0) {
        abs = root;
    } else {
        NSString *top = [[rel componentsSeparatedByString:@"/"] firstObject];
        if (![kTopDirs() containsObject:top]) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:403
                                            userInfo:@{NSLocalizedDescriptionKey: @"仅允许访问 Documents / Library / tmp 或当前 App 的只读 Info.plist"}];
            return nil;
        }
        abs = [[root stringByAppendingPathComponent:rel] stringByStandardizingPath];
    }
    NSString *rootSlash = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
    if (![abs isEqualToString:root] && ![abs hasPrefix:rootSlash]) {
        if (err) *err = [NSError errorWithDomain:@"dh_files" code:403 userInfo:@{NSLocalizedDescriptionKey: @"路径越界"}];
        return nil;
    }
    BOOL isDir = NO;
    BOOL exists = [[NSFileManager defaultManager] fileExistsAtPath:abs isDirectory:&isDir];
    if (mustExist && !exists) {
        if (err) *err = [NSError errorWithDomain:@"dh_files" code:404 userInfo:@{NSLocalizedDescriptionKey: @"不存在"}];
        return nil;
    }
    if (mustBeDir && exists && !isDir) {
        if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"不是目录"}];
        return nil;
    }
    return abs;
}

static NSString *dh_files_parent_rel(NSString *rel) {
    rel = dh_files_norm_rel(rel) ?: @"";
    if (rel.length == 0) return @"";
    NSRange r = [rel rangeOfString:@"/" options:NSBackwardsSearch];
    if (r.location == NSNotFound) return @"";
    return [rel substringToIndex:r.location];
}

static BOOL dh_files_looks_binary(NSData *d) {
    const unsigned char *b = d.bytes;
    NSUInteger n = MIN(d.length, 8192);
    for (NSUInteger i = 0; i < n; i++) if (b[i] == 0) return YES;
    return NO;
}

static BOOL dh_files_text_ext(NSString *name) {
    NSString *ext = [[name pathExtension] lowercaseString];
    static NSSet *exts;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        exts = [NSSet setWithArray:@[@"txt",@"log",@"json",@"xml",@"plist",@"md",@"conf",@"cfg",@"ini",
                                     @"csv",@"html",@"htm",@"js",@"m",@"h",@"mm",@"swift",@"py",@"sh",
                                     @"c",@"cpp",@"cc",@"hpp",@"yaml",@"yml",@"properties",@"strings"]];
    });
    return ext.length && [exts containsObject:ext];
}

NSDictionary *dh_files_list_dict(NSString *relPath, NSError **err) {
    int saved = dh_in_hook; dh_in_hook = 1;
    NSDictionary *out = nil;
    @try {
        NSString *rel = dh_files_norm_rel(relPath) ?: @"";
        if (rel.length == 0) {
            NSMutableArray *entries = [NSMutableArray array];
            NSString *root = dh_files_container();
            for (NSString *name in kTopDirs()) {
                NSString *p = [root stringByAppendingPathComponent:name];
                BOOL isDir = NO;
                if ([[NSFileManager defaultManager] fileExistsAtPath:p isDirectory:&isDir] && isDir)
                    [entries addObject:@{ @"name": name, @"type": @"dir" }];
            }
            out = @{ @"path": @"", @"parent": [NSNull null], @"entries": entries };
        } else {
            NSString *abs = dh_files_resolve_abs(rel, YES, YES, err);
            if (!abs) return nil;
            NSError *le = nil;
            NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:abs error:&le];
            if (!names) {
                if (err) *err = le ?: [NSError errorWithDomain:@"dh_files" code:500 userInfo:@{NSLocalizedDescriptionKey: @"读取目录失败"}];
                return nil;
            }
            names = [names sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
            NSMutableArray *entries = [NSMutableArray arrayWithCapacity:names.count];
            NSFileManager *fm = [NSFileManager defaultManager];
            for (NSString *name in names) {
                NSString *fp = [abs stringByAppendingPathComponent:name];
                BOOL isDir = NO;
                if (![fm fileExistsAtPath:fp isDirectory:&isDir]) continue;
                NSMutableDictionary *e = [@{ @"name": name, @"type": isDir ? @"dir" : @"file" } mutableCopy];
                if (!isDir) {
                    NSDictionary *a = [fm attributesOfItemAtPath:fp error:nil];
                    if (a) {
                        e[@"size"] = a[NSFileSize] ?: @0;
                        NSDate *mt = a[NSFileModificationDate];
                        if (mt) e[@"mtime"] = @((long long)[mt timeIntervalSince1970]);
                    }
                }
                [entries addObject:e];
            }
            [entries sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
                BOOL ad = [a[@"type"] isEqualToString:@"dir"], bd = [b[@"type"] isEqualToString:@"dir"];
                if (ad != bd) return ad ? NSOrderedAscending : NSOrderedDescending;
                return [a[@"name"] localizedCaseInsensitiveCompare:b[@"name"]];
            }];
            NSString *parent = dh_files_parent_rel(rel);
            out = @{
                @"path":   rel,
                @"parent": parent.length ? parent : [NSNull null],
                @"entries": entries,
            };
        }
    } @finally {
        dh_in_hook = saved;
    }
    return out;
}

NSDictionary *dh_files_preview_dict(NSString *relPath, NSUInteger limit, NSError **err) {
    return dh_files_read_dict(relPath, 0, limit, @"auto", err);
}

NSDictionary *dh_files_read_dict(NSString *relPath, NSUInteger offset, NSUInteger limit,
                                 NSString *encoding, NSError **err) {
    NSString *enc = encoding.length ? encoding : @"auto";
    BOOL rawMode = [enc isEqualToString:@"base64"] || [enc isEqualToString:@"hex"];
    if (!rawMode && ![enc isEqualToString:@"auto"]) {
        if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"encoding 仅支持 auto / base64 / hex"}];
        return nil;
    }
    if (limit == 0) limit = rawMode ? 262144 : 65536;
    // base64 encodes 4/3 (~1.33 MiB for 1 MiB raw, safely under 4 MiB transport limit); hex encodes 2x.
    NSUInteger maxCap = [enc isEqualToString:@"base64"] ? (1024 * 1024) : (512 * 1024);
    if (limit > maxCap) limit = maxCap;

    int saved = dh_in_hook; dh_in_hook = 1;
    NSDictionary *out = nil;
    @try {
        NSString *rel = dh_files_norm_rel(relPath);
        if (!rel) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"invalid path: path traversal ('..') or NUL byte is not allowed"}];
            return nil;
        }
        if (rel.length == 0) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"缺少 path"}];
            return nil;
        }
        NSString *abs = dh_files_resolve_abs(relPath, YES, NO, err);
        if (!abs) return nil;
        BOOL isDir = NO;
        if ([[NSFileManager defaultManager] fileExistsAtPath:abs isDirectory:&isDir] && isDir) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"不能预览目录"}];
            return nil;
        }
        NSData *data = [NSData dataWithContentsOfFile:abs options:NSDataReadingMappedIfSafe error:err];
        if (!data) return nil;
        unsigned long long total = (unsigned long long)data.length;
        if (offset > data.length) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"offset 超过文件长度"}];
            return nil;
        }
        NSUInteger avail = data.length - offset;
        NSUInteger take = MIN(avail, limit);
        BOOL truncated = (offset + take) < data.length;
        NSData *slice = take ? [data subdataWithRange:NSMakeRange(offset, take)] : [NSData data];

        if (rawMode) {
            NSMutableDictionary *rawOut = [@{
                @"path":      rel,
                @"size":      @(total),
                @"offset":    @(offset),
                @"bytes":     @(take),
                @"truncated": @(truncated),
                @"format":    enc,
                @"encoding":  enc,
            } mutableCopy];
            if ([enc isEqualToString:@"base64"]) {
                rawOut[@"base64"] = [slice base64EncodedStringWithOptions:0] ?: @"";
            } else {
                rawOut[@"hex"] = DHHexFromData(slice);
            }
            if (truncated) rawOut[@"next_offset"] = @(offset + take);
            out = rawOut;
            return out;
        }

        NSString *name = [rel lastPathComponent];
        NSString *text = nil;
        NSString *format = @"text";
        // 二进制 plist (如 iOS App 的 Info.plist) 自动转成可读 XML 文本预览。
        if (offset == 0 && [[name pathExtension].lowercaseString isEqualToString:@"plist"] &&
            data.length >= 8 && memcmp(data.bytes, "bplist00", 8) == 0) {
            id plistObj = [NSPropertyListSerialization propertyListWithData:data
                                                                    options:NSPropertyListImmutable
                                                                     format:NULL
                                                                      error:nil];
            if (plistObj) {
                NSData *xmlData = [NSPropertyListSerialization dataWithPropertyList:plistObj
                                                                             format:NSPropertyListXMLFormat_v1_0
                                                                            options:0
                                                                              error:nil];
                if (xmlData.length) {
                    BOOL xmlTrunc = xmlData.length > limit;
                    NSUInteger xmlLen = xmlTrunc ? limit : xmlData.length;
                    for (NSUInteger trim = 0; trim < 4 && xmlLen > trim && !text; trim++) {
                        NSData *xmlSlice = [xmlData subdataWithRange:NSMakeRange(0, xmlLen - trim)];
                        text = [[NSString alloc] initWithData:xmlSlice encoding:NSUTF8StringEncoding];
                    }
                    if (text) {
                        format = @"plist_xml";
                        truncated = xmlTrunc;
                    }
                }
            }
        }
        if (!text) {
            BOOL asText = !dh_files_looks_binary(slice) || dh_files_text_ext(name);
            if (asText) {
                text = [[NSString alloc] initWithData:slice encoding:NSUTF8StringEncoding];
                if (!text && truncated && slice.length > 0) {
                    for (NSUInteger trim = 1; trim < 4 && slice.length > trim && !text; trim++) {
                        NSData *trimmed = [slice subdataWithRange:NSMakeRange(0, slice.length - trim)];
                        text = [[NSString alloc] initWithData:trimmed encoding:NSUTF8StringEncoding];
                    }
                }
            }
        }
        if (!text) {
            format = @"hex";
            text = DHHexDumpFromData(slice);
            if (!text.length) text = @"";
        }
        NSMutableDictionary *res = [@{
            @"path":      rel,
            @"size":      @(total),
            @"offset":    @(offset),
            @"bytes":     @(take),
            @"truncated": @(truncated),
            @"format":    format,
            @"text":      text,
        } mutableCopy];
        if (truncated && ![format isEqualToString:@"plist_xml"]) {
            res[@"next_offset"] = @(offset + take);
        }
        out = res;
    } @finally {
        dh_in_hook = saved;
    }
    return out;
}

NSString *dh_files_resolve_file(NSString *relPath, NSError **err) {
    int saved = dh_in_hook; dh_in_hook = 1;
    NSString *abs = nil;
    @try {
        NSString *rel = dh_files_norm_rel(relPath);
        if (!rel) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"invalid path: path traversal ('..') or NUL byte is not allowed"}];
            return nil;
        }
        if (rel.length == 0) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"缺少 path"}];
            return nil;
        }
        abs = dh_files_resolve_abs(rel, YES, NO, err);
        if (!abs) return nil;
        BOOL isDir = NO;
        if ([[NSFileManager defaultManager] fileExistsAtPath:abs isDirectory:&isDir] && isDir) {
            if (err) *err = [NSError errorWithDomain:@"dh_files" code:400 userInfo:@{NSLocalizedDescriptionKey: @"不能下载目录"}];
            return nil;
        }
    } @finally {
        dh_in_hook = saved;
    }
    return abs;
}
